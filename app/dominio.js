// Endereço e certificado da própria Sonda: apontar um nome (DNS) para o IP desta máquina e gerar o
// certificado HTTPS, próprio (autoassinado) ou gratuito (Let's Encrypt, validado pelo DNS).
// Tudo com o Node puro: certificado e pedido de assinatura montados em ASN.1, cliente ACME, atualização
// dinâmica de DNS (RFC 2136, com TSIG) e API da Cloudflare.
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, createHash, createHmac, randomBytes, X509Certificate } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { isIPv4 } from 'node:net';
import dgram from 'node:dgram';
import os from 'node:os';

const b64u = b => Buffer.from(b).toString('base64url');

// ---------- ASN.1 (DER) ----------
function comprimento(n) {
  if (n < 128) return Buffer.from([n]);
  const h = n.toString(16); const b = Buffer.from(h.length % 2 ? '0' + h : h, 'hex');
  return Buffer.concat([Buffer.from([0x80 | b.length]), b]);
}
const tlv = (tag, ...partes) => { const c = Buffer.concat(partes); return Buffer.concat([Buffer.from([tag]), comprimento(c.length), c]); };
const seq = (...p) => tlv(0x30, ...p);
const conj = (...p) => tlv(0x31, ...p);
// Inteiro DER: sem zeros sobrando na frente (o certificado fica inválido) e com um zero se o primeiro bit estiver ligado.
const inteiro = b => { let i = 0; while (i < b.length - 1 && b[i] === 0 && !(b[i + 1] & 0x80)) i++; b = b.subarray(i); return tlv(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b); };
const bits = b => tlv(0x03, Buffer.from([0]), b);
const octetos = b => tlv(0x04, b);
const utf8 = s => tlv(0x0c, Buffer.from(s, 'utf8'));
const ctx = (n, b) => tlv(0xa0 | n, b);
function oid(s) {
  const n = s.split('.').map(Number); const out = [40 * n[0] + n[1]];
  for (const v of n.slice(2)) {
    const b = []; let x = v;
    do { b.unshift(x & 0x7f); x = Math.floor(x / 128); } while (x);
    for (let i = 0; i < b.length - 1; i++) b[i] |= 0x80;
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
const tempo = d => d.getUTCFullYear() < 2050
  ? tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'))
  : tlv(0x18, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z'));
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const nomeX500 = cn => seq(conj(seq(oid('2.5.4.3'), utf8(cn))));
// Nomes alternativos: DNS (tag [2]) e IP (tag [7]).
const san = nomes => seq(oid('2.5.29.17'), octetos(seq(...nomes.map(n => isIPv4(n)
  ? tlv(0x87, Buffer.from(n.split('.').map(Number)))
  : tlv(0x82, Buffer.from(n, 'ascii'))))));
const usoServidor = seq(oid('2.5.29.37'), octetos(seq(oid('1.3.6.1.5.5.7.3.1'))));
const pem = (tipo, der) => `-----BEGIN ${tipo}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${tipo}-----\n`;
const assinar = (chave, dados) => sign('sha256', dados, { key: chave, dsaEncoding: 'der' });

export const novaChave = () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
export const chavePem = k => k.export({ type: 'pkcs8', format: 'pem' });
const lerChave = p => createPrivateKey(p);

// Certificado autoassinado (o "próprio"). O navegador avisa, mas a conexão é cifrada.
export function autoassinado(nomes, dias = 825) {
  const chave = novaChave();
  const serial = randomBytes(16); serial[0] = (serial[0] & 0x7f) | 0x40;
  const agora = new Date(Date.now() - 3600e3);
  const tbs = seq(ctx(0, inteiro(Buffer.from([2]))), inteiro(serial), ECDSA_SHA256, nomeX500(nomes[0]),
    seq(tempo(agora), tempo(new Date(agora.getTime() + dias * 864e5))), nomeX500(nomes[0]),
    createPublicKey(chave).export({ type: 'spki', format: 'der' }), ctx(3, seq(san(nomes), usoServidor)));
  return { cert: pem('CERTIFICATE', seq(tbs, ECDSA_SHA256, bits(assinar(chave, tbs)))), chave: chavePem(chave) };
}

// Pedido de assinatura (CSR, PKCS#10) com os nomes no subjectAltName: é o que o Let's Encrypt assina.
export function pedidoAssinatura(chave, nomes) {
  const info = seq(inteiro(Buffer.from([0])), nomeX500(nomes[0]), createPublicKey(chave).export({ type: 'spki', format: 'der' }),
    ctx(0, seq(oid('1.2.840.113549.1.9.14'), conj(seq(san(nomes))))));
  return seq(info, ECDSA_SHA256, bits(assinar(chave, info)));
}

// Resumo de um certificado PEM (o primeiro da cadeia).
export function lerCertificado(texto) {
  const c = new X509Certificate(texto);
  return {
    emissor: /CN=([^\n,]+)/.exec(c.issuer)?.[1] || c.issuer, nomes: (c.subjectAltName || '').split(', ').map(x => x.replace(/^(DNS|IP Address):/, '')),
    validoDe: new Date(c.validFrom).toISOString(), validoAte: new Date(c.validTo).toISOString(), autoassinado: c.issuer === c.subject,
  };
}

// ---------- Nome DNS ----------
const RE_NOME = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
export const nomeValido = n => RE_NOME.test(n) && !/^\d+$/.test(n.split('.').at(-1));
// Domínios que só existem na rede interna: nenhuma autoridade pública emite certificado para eles.
export const soInterno = n => /\.(local|lan|corp|internal|intranet|home|localdomain|private|test|example|invalid|localhost)$/.test(n);

function nomeWire(nome) {
  const partes = nome.replace(/\.$/, '').split('.').filter(Boolean);
  return Buffer.concat([...partes.map(p => Buffer.concat([Buffer.from([p.length]), Buffer.from(p, 'ascii')])), Buffer.from([0])]);
}
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const TIPOS = { A: 1, TXT: 16, SOA: 6 };
function rdata(tipo, valor) {
  if (tipo === 'A') return Buffer.from(valor.split('.').map(Number));
  const t = Buffer.from(valor, 'utf8'); const partes = [];
  for (let i = 0; i < t.length || !partes.length; i += 255) partes.push(t.subarray(i, i + 255)); // TXT: textos de até 255 bytes
  return Buffer.concat(partes.map(x => Buffer.concat([Buffer.from([x.length]), x])));
}
const registro = (nome, tipo, classe, ttl, dados) => Buffer.concat([nomeWire(nome), u16(tipo), u16(classe), u32(ttl), u16(dados.length), dados]);

// Assina a mensagem com TSIG (RFC 8945). A chave vem em base64, como o "secret" do BIND / tsig-keygen.
export function assinarTsig(msg, { nome, segredo, algoritmo = 'hmac-sha256' }, agora = Math.floor(Date.now() / 1000)) {
  const hash = { 'hmac-sha256': 'sha256', 'hmac-sha512': 'sha512', 'hmac-sha1': 'sha1' }[algoritmo];
  if (!hash) throw new Error('Algoritmo TSIG não suportado: ' + algoritmo);
  const chaveN = nome.toLowerCase(); const alg = algoritmo + '.';
  const tempoAssinado = Buffer.alloc(6); tempoAssinado.writeUIntBE(agora, 0, 6);
  const variaveis = Buffer.concat([nomeWire(chaveN), u16(255), u32(0), nomeWire(alg), tempoAssinado, u16(300), u16(0), u16(0)]);
  const mac = createHmac(hash, Buffer.from(segredo, 'base64')).update(msg).update(variaveis).digest();
  const dados = Buffer.concat([nomeWire(alg), tempoAssinado, u16(300), u16(mac.length), mac, msg.subarray(0, 2), u16(0), u16(0)]);
  const assinada = Buffer.concat([msg, registro(chaveN, 250, 255, 0, dados)]);
  assinada.writeUInt16BE(msg.readUInt16BE(10) + 1, 10); // ARCOUNT + 1
  return assinada;
}

// Mensagem de atualização dinâmica (RFC 2136): apaga o conjunto (ou um valor) e/ou acrescenta um registro.
export function mensagemAtualizacao(zona, mudancas, id = randomBytes(2).readUInt16BE()) {
  const corpo = mudancas.map(m => m.acao === 'trocar'
    ? Buffer.concat([registro(m.nome, TIPOS[m.tipo], 255, 0, Buffer.alloc(0)), registro(m.nome, TIPOS[m.tipo], 1, m.ttl ?? 300, rdata(m.tipo, m.valor))])
    : m.acao === 'incluir' ? registro(m.nome, TIPOS[m.tipo], 1, m.ttl ?? 60, rdata(m.tipo, m.valor))
      : registro(m.nome, TIPOS[m.tipo], 254, 0, rdata(m.tipo, m.valor))); // remover um valor: classe NONE
  const qtd = mudancas.reduce((t, m) => t + (m.acao === 'trocar' ? 2 : 1), 0);
  return Buffer.concat([u16(id), u16(5 << 11), u16(1), u16(0), u16(qtd), u16(0), nomeWire(zona), u16(TIPOS.SOA), u16(1), ...corpo]);
}

const RCODE = {
  1: 'mensagem mal formada (FORMERR)', 2: 'falha no servidor DNS (SERVFAIL)', 3: 'a zona não existe (NXDOMAIN)', 4: 'o servidor não aceita atualização dinâmica (NOTIMP)',
  5: 'o servidor recusou (REFUSED). A zona precisa aceitar atualização dinâmica: no DNS do Windows, em Propriedades da zona → Atualizações dinâmicas, escolha "Não seguras e seguras"; no BIND, libere com allow-update ou update-policy para a chave TSIG',
  9: 'a chave TSIG não foi aceita (NOTAUTH). Confira o nome, o segredo e o algoritmo da chave', 10: 'o nome está fora da zona (NOTZONE)',
};
function enviarUdp(servidor, msg, porta = 53, ms = 6000) {
  return new Promise((ok, erro) => {
    const s = dgram.createSocket('udp4');
    const fim = setTimeout(() => { s.close(); erro(new Error(`O servidor DNS ${servidor} não respondeu.`)); }, ms);
    s.on('message', r => { if (r.readUInt16BE(0) !== msg.readUInt16BE(0)) return; clearTimeout(fim); s.close(); ok(r); });
    s.on('error', e => { clearTimeout(fim); s.close(); erro(e); });
    s.send(msg, porta, servidor);
  });
}

// Servidor DNS da empresa (Windows Server DNS, BIND...): atualização dinâmica direto no IP dele.
export function dnsDaEmpresa({ servidor, porta = 53, zona = '', tsig = null }) {
  const resolver = new Resolver({ timeout: 4000, tries: 2 }); resolver.setServers([porta === 53 ? servidor : `${servidor}:${porta}`]);
  async function zonaDe(nome) {
    if (zona) return zona;
    const partes = nome.split('.');
    for (let i = 0; i < partes.length - 1; i++) {
      const candidata = partes.slice(i).join('.');
      try { await resolver.resolveSoa(candidata); return candidata; } catch { /* sobe um nível */ }
    }
    throw new Error(`Não achei a zona de ${nome} no servidor DNS ${servidor}. Informe a zona (por exemplo, empresa.com.br).`);
  }
  async function enviar(nome, mudancas) {
    const z = await zonaDe(nome);
    let msg = mensagemAtualizacao(z, mudancas);
    if (tsig) msg = assinarTsig(msg, tsig);
    const r = await enviarUdp(servidor, msg, porta);
    const rcode = r.readUInt16BE(2) & 0xf;
    if (rcode) throw new Error(`Servidor DNS ${servidor}: ${RCODE[rcode] || 'erro ' + rcode}.`);
  }
  return {
    descricao: `servidor DNS ${servidor}`,
    apontar: (nome, ip) => enviar(nome, [{ acao: 'trocar', nome, tipo: 'A', valor: ip }]),
    incluirTxt: async (nome, valor) => { await enviar(nome, [{ acao: 'incluir', nome, tipo: 'TXT', valor }]); return valor; },
    removerTxt: (nome, valor) => enviar(nome, [{ acao: 'remover', nome, tipo: 'TXT', valor }]),
  };
}

// Cloudflare: token de API com permissão "Zone → DNS → Edit" só na zona do domínio.
export function cloudflare({ token, api = process.env.SONDA_API_CLOUDFLARE || 'https://api.cloudflare.com/client/v4' }) {
  async function cf(caminho, metodo = 'GET', corpo) {
    const r = await fetch(api + caminho, { method: metodo, headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: corpo && JSON.stringify(corpo), signal: AbortSignal.timeout(30000) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.success === false) throw new Error('Cloudflare: ' + (j.errors?.map(e => e.message).join('; ') || `HTTP ${r.status}`) + (r.status === 403 || r.status === 401 ? '. Confira se o token tem a permissão Zone → DNS → Edit nesta zona.' : ''));
    return j.result;
  }
  const zonas = new Map();
  async function zonaDe(nome) {
    const partes = nome.split('.');
    for (let i = 0; i < partes.length - 1; i++) {
      const candidata = partes.slice(i).join('.');
      if (zonas.has(candidata)) return zonas.get(candidata);
      const r = await cf('/zones?name=' + encodeURIComponent(candidata));
      if (r?.length) { zonas.set(candidata, r[0].id); return r[0].id; }
    }
    throw new Error(`Cloudflare: o token não enxerga nenhuma zona de ${nome}.`);
  }
  return {
    descricao: 'Cloudflare',
    async apontar(nome, ip, proxied = false) {
      const z = await zonaDe(nome);
      const existentes = await cf(`/zones/${z}/dns_records?type=A&name=${encodeURIComponent(nome)}`);
      const dados = { type: 'A', name: nome, content: ip, ttl: proxied ? 1 : 300, proxied };
      if (existentes?.length) await cf(`/zones/${z}/dns_records/${existentes[0].id}`, 'PUT', dados);
      else await cf(`/zones/${z}/dns_records`, 'POST', dados);
    },
    async incluirTxt(nome, valor) {
      const z = await zonaDe(nome);
      return (await cf(`/zones/${z}/dns_records`, 'POST', { type: 'TXT', name: nome, content: valor, ttl: 60 })).id;
    },
    async removerTxt(nome, id) { const z = await zonaDe(nome); await cf(`/zones/${z}/dns_records/${id}`, 'DELETE'); },
  };
}

// Consulta direto num servidor DNS (o da empresa ou um público).
export async function consultar(servidores, nome, tipo) {
  const r = new Resolver({ timeout: 4000, tries: 2 }); r.setServers(servidores);
  try { return tipo === 'TXT' ? (await r.resolveTxt(nome)).map(p => p.join('')) : await r.resolve4(nome); } catch { return []; }
}
export const DNS_PUBLICOS = ['1.1.1.1', '8.8.8.8'];

// IPs desta máquina (para escolher qual o nome vai apontar).
export const ipsDaMaquina = () => Object.entries(os.networkInterfaces()).flatMap(([rede, l]) => (l || [])
  .filter(x => x.family === 'IPv4' && !x.internal && !x.address.startsWith('169.254.')).map(x => ({ ip: x.address, rede })));

// ---------- ACME (Let's Encrypt) ----------
export const ACME = {
  producao: 'https://acme-v02.api.letsencrypt.org/directory',
  teste: 'https://acme-staging-v02.api.letsencrypt.org/directory',
};
const espera = ms => new Promise(r => setTimeout(r, ms));

// Pedido de certificado em duas etapas, para dar certo também com o DNS manual:
// 1) iniciar(): cria a conta e o pedido e devolve os registros TXT que precisam existir;
// 2) concluir(): avisa o Let's Encrypt, espera a validação e baixa o certificado.
export async function pedirCertificado({ diretorio = ACME.producao, email, chaveConta, nomes }) {
  const conta = lerChave(chaveConta);
  const jwk = (({ crv, kty, x, y }) => ({ crv, kty, x, y }))(conta.export({ format: 'jwk' }));
  const impressao = b64u(createHash('sha256').update(JSON.stringify(jwk)).digest());
  const dir = await (await fetch(diretorio, { signal: AbortSignal.timeout(30000) })).json();
  let nonce = null; let kid = null;
  async function novoNonce() { nonce = (await fetch(dir.newNonce, { method: 'HEAD', signal: AbortSignal.timeout(30000) })).headers.get('replay-nonce'); }
  async function post(url, payload, tentativa = 0) {
    if (!nonce) await novoNonce();
    const protegido = b64u(JSON.stringify({ alg: 'ES256', nonce, url, ...(kid ? { kid } : { jwk }) }));
    const carga = payload === null ? '' : b64u(JSON.stringify(payload));
    const assinatura = b64u(sign('sha256', Buffer.from(protegido + '.' + carga), { key: conta, dsaEncoding: 'ieee-p1363' }));
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/jose+json' }, body: JSON.stringify({ protected: protegido, payload: carga, signature: assinatura }), signal: AbortSignal.timeout(60000) });
    nonce = r.headers.get('replay-nonce');
    const tipo = r.headers.get('content-type') || '';
    const corpo = tipo.includes('json') ? await r.json() : await r.text();
    if (!r.ok) {
      if (corpo?.type?.endsWith(':badNonce') && tentativa < 3) return post(url, payload, tentativa + 1);
      throw new Error("Let's Encrypt: " + (corpo?.detail || `HTTP ${r.status}`));
    }
    return { corpo, local: r.headers.get('location') };
  }
  kid = (await post(dir.newAccount, { termsOfServiceAgreed: true, ...(email && { contact: ['mailto:' + email] }) })).local;
  const pedido = await post(dir.newOrder, { identifiers: nomes.map(value => ({ type: 'dns', value })) });
  const urlPedido = pedido.local;
  const desafios = [];
  for (const urlAut of pedido.corpo.authorizations) {
    const aut = (await post(urlAut, null)).corpo;
    if (aut.status === 'valid') continue;
    const d = aut.challenges.find(c => c.type === 'dns-01');
    if (!d) throw new Error("Let's Encrypt não ofereceu validação por DNS.");
    const valor = b64u(createHash('sha256').update(d.token + '.' + impressao).digest());
    desafios.push({ urlAut, urlDesafio: d.url, nome: '_acme-challenge.' + aut.identifier.value.replace(/^\*\./, ''), valor });
  }
  return {
    registros: desafios.map(({ nome, valor }) => ({ nome, valor })),
    async concluir(aoProgredir = () => {}) {
      for (const d of desafios) {
        aoProgredir(`Validando ${d.nome.replace('_acme-challenge.', '')}`);
        await post(d.urlDesafio, {});
        for (let i = 0; ; i++) {
          const aut = (await post(d.urlAut, null)).corpo;
          if (aut.status === 'valid') break;
          if (aut.status === 'invalid') {
            const det = aut.challenges.find(c => c.type === 'dns-01')?.error?.detail;
            throw new Error("Let's Encrypt não validou o domínio" + (det ? ': ' + det : '.'));
          }
          if (i > 60) throw new Error("Let's Encrypt demorou demais para validar.");
          await espera(2000);
        }
      }
      aoProgredir('Emitindo o certificado');
      const chave = novaChave();
      let ordem = (await post(pedido.corpo.finalize, { csr: b64u(pedidoAssinatura(chave, nomes)) })).corpo;
      for (let i = 0; ordem.status !== 'valid'; i++) {
        if (ordem.status === 'invalid' || i > 60) throw new Error("Let's Encrypt não emitiu o certificado.");
        await espera(2000);
        ordem = (await post(urlPedido, null)).corpo;
      }
      const cert = (await post(ordem.certificate, null)).corpo;
      return { cert, chave: chavePem(chave) };
    },
  };
}

// Espera o TXT aparecer nos servidores que o Let's Encrypt consulta (até ~5 minutos).
export async function esperarTxt(servidores, registros, aoProgredir = () => {}, limite = 300000) {
  const inicio = Date.now();
  for (;;) {
    const faltam = [];
    for (const r of registros) if (!(await consultar(servidores, r.nome, 'TXT')).includes(r.valor)) faltam.push(r.nome);
    if (!faltam.length) return true;
    if (Date.now() - inicio > limite) return false;
    aoProgredir(`Esperando o DNS publicar ${faltam[0]}`);
    await espera(10000);
  }
}

// ---------- Estado e tarefas (o que a tela Endereço e HTTPS usa) ----------
// dados/dominio.json guarda a configuração; segredos (token da Cloudflare, chave TSIG, conta ACME) vão cifrados.
// O certificado em uso fica em dados/tls-sonda/ e tem prioridade sobre o "https" do config.json do instalador.
import { readFileSync as lerSync, existsSync } from 'node:fs';
import { writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { DIR, cifrar, decifrar, auditar, trocarArquivo } from './banco.js';

const ARQ = join(DIR, 'dominio.json');
const PASTA_TLS = join(DIR, 'tls-sonda');
export const PORTAS_PROXY_CLOUDFLARE = [443, 2053, 2083, 2087, 2096, 8443];
export const conf = (() => { try { return JSON.parse(lerSync(ARQ, 'utf8')); } catch { return {}; } })();
const salvar = () => writeFile(ARQ + '.tmp', JSON.stringify(conf, null, 1), { mode: 0o600 }).then(() => trocarArquivo(ARQ + '.tmp', ARQ));
// Tarefa em andamento (apontar, gerar, renovar): a tela mostra a fase e se atualiza sozinha.
export const tarefa = { rodando: false, fase: '', erro: '', ok: '', registros: null, pedido: null };

export function tlsAtual() {
  if (!conf.certificado?.ativo) return null;
  try { return { cert: lerSync(join(PASTA_TLS, 'cert.pem'), 'utf8'), key: lerSync(join(PASTA_TLS, 'chave.pem'), 'utf8') }; } catch { return null; }
}
let aoTrocar = () => {};
export const quandoTrocarCertificado = fn => { aoTrocar = fn; };

async function instalarCertificado({ cert, chave }, tipo, quem) {
  await mkdir(PASTA_TLS, { recursive: true, mode: 0o700 });
  await writeFile(join(PASTA_TLS, 'chave.pem.tmp'), chave, { mode: 0o600 }); await trocarArquivo(join(PASTA_TLS, 'chave.pem.tmp'), join(PASTA_TLS, 'chave.pem'));
  await writeFile(join(PASTA_TLS, 'cert.pem.tmp'), cert, { mode: 0o600 }); await trocarArquivo(join(PASTA_TLS, 'cert.pem.tmp'), join(PASTA_TLS, 'cert.pem'));
  conf.certificado = { ativo: true, tipo, ...lerCertificado(cert), em: new Date().toISOString() };
  await salvar();
  auditar(quem, 'certificado_instalado', `${{ proprio: 'Próprio', gratuito: "Let's Encrypt", cloudflare: 'Próprio, atrás do proxy da Cloudflare' }[tipo]}: ${conf.certificado.nomes.join(', ')} (vale até ${conf.certificado.validoAte.slice(0, 10)})`);
  aoTrocar({ cert, key: chave });
}

const provedor = tipo => {
  if (tipo === 'cloudflare') { if (!conf.cfToken) throw new Error('Informe o token da Cloudflare.'); return cloudflare({ token: decifrar(conf.cfToken) }); }
  if (tipo === 'empresa') {
    const d = conf.dns || {};
    return dnsDaEmpresa({ servidor: d.servidor, porta: d.porta || 53, zona: d.zona, tsig: d.tsigNome ? { nome: d.tsigNome, segredo: decifrar(d.tsigSegredo), algoritmo: d.tsigAlg } : null });
  }
  return null; // manual
};
export const ipEscolhido = () => conf.ipAuto === true ? (ipsDaMaquina()[0]?.ip || conf.ip) : conf.ip;

// Salva o que veio da tela (sem executar nada).
export async function configurar(novo) {
  const segredo = (v, atual) => v === undefined ? atual : v ? cifrar(v) : atual;
  conf.nome = novo.nome; conf.ip = novo.ip; conf.ipAuto = novo.ipAuto;
  conf.cfToken = segredo(novo.cfToken, conf.cfToken);
  conf.dns = { tipo: novo.dnsTipo, servidor: novo.dnsServidor, porta: novo.dnsPorta || 53, zona: novo.dnsZona, tsigNome: novo.tsigNome, tsigAlg: novo.tsigAlg,
    tsigSegredo: novo.tsigNome ? segredo(novo.tsigSegredo, conf.dns?.tsigSegredo) : undefined };
  conf.cert = { tipo: novo.certTipo, email: novo.email, validacao: novo.validacao, teste: novo.teste };
  await salvar();
}

function emSegundoPlano(nome, fn) {
  if (tarefa.rodando) throw new Error('Já existe uma tarefa em andamento. Espere terminar.');
  Object.assign(tarefa, { rodando: true, fase: nome, erro: '', ok: '', registros: null });
  fn(f => { tarefa.fase = f; }).then(ok => { tarefa.ok = ok || ''; }, e => { tarefa.erro = e.message; })
    .finally(() => { tarefa.rodando = false; tarefa.fase = ''; });
}

// Cria ou atualiza o registro A do nome apontando para o IP desta máquina.
export async function apontarAgora(quem) {
  const ip = ipEscolhido(); const p = provedor(conf.dns?.tipo);
  if (!p) throw new Error('No modo manual, quem cria o registro é você. Depois use Conferir.');
  const proxy = conf.cert?.tipo === 'cloudflare';
  await (proxy ? p.apontar(conf.nome, ip, true) : p.apontar(conf.nome, ip));
  conf.apontado = { ip, em: new Date().toISOString(), proxy }; await salvar();
  auditar(quem, 'dns_apontado', `${conf.nome} → ${ip} (${p.descricao}${proxy ? ', proxy da Cloudflare ligado' : ''})`);
  return `${conf.nome} agora aponta para ${ip}${proxy ? ' pelo proxy da Cloudflare' : ''}.`;
}
export const apontar = quem => emSegundoPlano('Atualizando o DNS', async f => { f(`Criando o registro de ${conf.nome}`); return apontarAgora(quem); });

// O que os servidores DNS respondem hoje para o nome.
export async function conferir() {
  const empresa = conf.dns?.servidor ? await consultar([conf.dns.servidor], conf.nome, 'A') : null;
  const publico = await consultar(DNS_PUBLICOS, conf.nome, 'A');
  return { empresa, publico, esperado: ipEscolhido() };
}

const nomesCertificado = () => [...new Set([conf.nome, os.hostname().toLowerCase(), 'localhost', ipEscolhido()].filter(Boolean))];
async function fluxoProprio(tipo, quem, f) {
  f('Gerando o certificado próprio');
  await instalarCertificado(autoassinado(nomesCertificado().filter(n => isIPv4(n) || nomeValido(n) || n === 'localhost')), tipo, quem);
  if (tipo === 'cloudflare') { f('Ligando o proxy da Cloudflare'); await apontarAgora(quem); }
  return tipo === 'cloudflare' ? 'Certificado próprio instalado e proxy da Cloudflare ligado. Na Cloudflare, deixe o modo SSL/TLS em "Full".' : 'Certificado próprio instalado. O navegador vai avisar que ele não é reconhecido: é esperado.';
}

// Let's Encrypt validado pelo DNS. Com Cloudflare ou DNS da empresa, vai sozinho até o fim;
// no manual, para em "aguardando" mostrando os TXT, e segue com continuarGratuito().
async function contaAcme() {
  if (!conf.contaAcme) { conf.contaAcme = cifrar(chavePem(novaChave())); await salvar(); }
  return decifrar(conf.contaAcme);
}
const diretorioAcme = () => process.env.SONDA_ACME || (conf.cert?.teste ? ACME.teste : ACME.producao);
const servidoresValidacao = () => (process.env.SONDA_DNS_VALIDACAO || '').split(',').filter(Boolean).length ? process.env.SONDA_DNS_VALIDACAO.split(',') : DNS_PUBLICOS;

async function fluxoGratuito(quem, f) {
    f("Pedindo o certificado ao Let's Encrypt");
    const pedido = await pedirCertificado({ diretorio: diretorioAcme(), email: conf.cert?.email, chaveConta: await contaAcme(), nomes: [conf.nome] });
    const p = provedor(conf.cert?.validacao);
    if (!p) { tarefa.pedido = pedido; tarefa.registros = pedido.registros; tarefa.aguardando = true; return ''; }
    return concluirPedido(pedido, p, f, quem);
}
// Salvar e aplicar: aponta o nome (se o DNS for automático) e gera o certificado escolhido.
export const aplicarTudo = quem => emSegundoPlano('Aplicando', async f => {
  const m = [];
  if (conf.dns?.tipo !== 'manual' && conf.cert?.tipo !== 'cloudflare') { f(`Apontando ${conf.nome}`); m.push(await apontarAgora(quem)); }
  m.push(conf.cert?.tipo === 'gratuito' ? await fluxoGratuito(quem, f) : await fluxoProprio(conf.cert?.tipo || 'proprio', quem, f));
  return m.filter(Boolean).join(' ');
});
export const gerarCertificado = quem => emSegundoPlano('Gerando o certificado', f => conf.cert?.tipo === 'gratuito' ? fluxoGratuito(quem, f) : fluxoProprio(conf.cert?.tipo || 'proprio', quem, f));
async function concluirPedido(pedido, p, f, quem) {
  const criados = [];
  try {
    if (p) for (const r of pedido.registros) { f(`Criando o TXT ${r.nome}`); criados.push([r.nome, await p.incluirTxt(r.nome, r.valor)]); }
    if (!await esperarTxt(servidoresValidacao(), pedido.registros, f, p ? 300000 : 120000)) {
      throw new Error(`O registro TXT ${pedido.registros[0].nome} ainda não aparece no DNS público. ${p ? 'Confira se a zona é a pública.' : 'Confira se ele foi criado no DNS público do domínio e tente de novo em alguns minutos.'}`);
    }
    const r = await pedido.concluir(f);
    await instalarCertificado(r, 'gratuito', quem);
    return `Certificado do Let's Encrypt instalado. Vale até ${new Date(conf.certificado.validoAte).toLocaleDateString('pt-BR')} e é renovado sozinho${p ? '' : ' (no modo manual, a Sonda avisa quando for a hora de renovar)'}.`;
  } catch (e) {
    auditar(quem, 'certificado_falhou', e.message.slice(0, 200)); throw e;
  } finally {
    for (const [nome, id] of criados) await p.removerTxt(nome, id).catch(() => {});
  }
}
export function continuarGratuito(quem) {
  const pedido = tarefa.pedido;
  if (!pedido) throw new Error('O pedido expirou. Comece de novo.');
  tarefa.aguardando = false; tarefa.pedido = null;
  emSegundoPlano('Conferindo o TXT', f => concluirPedido(pedido, null, f, quem));
}
export const cancelarManual = () => { Object.assign(tarefa, { aguardando: false, pedido: null, registros: null }); };

// Rotina: renova o gratuito com menos de 30 dias e reaponta o DNS se o IP da máquina mudou.
export async function rotina() {
  if (tarefa.rodando || tarefa.aguardando || !conf.nome) return;
  const c = conf.certificado;
  const dias = c?.validoAte ? (new Date(c.validoAte) - Date.now()) / 864e5 : null;
  if (c?.tipo === 'gratuito' && dias !== null && dias < 30 && conf.cert?.validacao !== 'manual') { gerarCertificado('sonda'); return; }
  if (conf.apontado && conf.dns?.tipo !== 'manual' && conf.ipAuto === true && ipEscolhido() && ipEscolhido() !== conf.apontado.ip) apontar('sonda');
}
export const renovacaoManualPendente = () => conf.certificado?.tipo === 'gratuito' && conf.cert?.validacao === 'manual'
  && (new Date(conf.certificado.validoAte) - Date.now()) / 864e5 < 30;
export const temCertificadoProprioAtivo = () => existsSync(join(PASTA_TLS, 'cert.pem')) && !!conf.certificado?.ativo;
