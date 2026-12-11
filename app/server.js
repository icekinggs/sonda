// Sonda: sistema web de varredura de aplicações. Roda igual no Windows e no Linux (só precisa do Node 20+).
import http from 'node:http';
import https from 'node:https';
import { readFile, writeFile, unlink } from 'node:fs/promises';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, randomUUID, timingSafeEqual, createHash, createPublicKey, verify as verificarAssinatura } from 'node:crypto';
import { varrer, CATALOGO, PERFIS, acharNavegador, certificadoDe, descobrirNomes, DOMINIO_OK } from './scanner.js';
import * as atu from './atualizacao.js';

const REINICIAR = 75; // combinado com o iniciar.js: "reinicie com a versão nova"
import * as db from './banco.js';
import * as P from './paginas.js';
import net, { isIPv4 } from 'node:net';
// Endereço e HTTPS (dominio.js). Import dinâmico: se um atualizador antigo não baixou o arquivo,
// o sistema sobe mesmo assim, busca o que falta no GitHub e reinicia.
let D = null;
try { D = await import('./dominio.js'); } catch (e) { if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e; }
// Avisos por e-mail, Teams e Telegram (avisos.js), pelo mesmo motivo.
let A = null;
try { A = await import('./avisos.js'); } catch (e) { if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e; }
// Chamados no Jira, GLPI e Azure DevOps (chamados.js), pelo mesmo motivo.
let CH = null;
try { CH = await import('./chamados.js'); } catch (e) { if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e; }

// Nuclei que o instalador baixa para ./bin (ou o do PATH)
const nucleiLocal = join(import.meta.dirname, 'bin', process.platform === 'win32' ? 'nuclei.exe' : 'nuclei');
if (!process.env.NUCLEI_BIN && existsSync(nucleiLocal)) process.env.NUCLEI_BIN = nucleiLocal;

const HTTPS = !!db.config.https;
const ARQ_TOKEN = join(db.DIR, 'codigo-instalacao.txt');
let tokenInstalacao = null;
// Acabou de restaurar um backup (a troca foi feita em banco.js): registra na auditoria que veio no backup.
const ARQ_RESTAURADO = join(db.DIR, 'restaurado.json');
const restaurou = existsSync(ARQ_RESTAURADO);
if (restaurou) {
  try {
    const r = JSON.parse(await readFile(ARQ_RESTAURADO, 'utf8'));
    db.auditar(r.quem || 'sonda', 'backup_restaurado', `Backup de ${new Date(r.criadoEm).toLocaleString('pt-BR')} restaurado. Os dados que estavam aqui foram guardados em ${r.anteriores}.`, r.ip || '');
  } catch { /* arquivo estranho: só apaga */ }
  await unlink(ARQ_RESTAURADO).catch(() => {});
}
if (!db.usuarios.length) {
  tokenInstalacao = randomBytes(9).toString('base64url');
  await writeFile(ARQ_TOKEN, tokenInstalacao + '\n', { mode: 0o600 });
}

const SEG = {
  'content-security-policy': "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'cache-control': 'no-store',
  'cross-origin-opener-policy': 'same-origin', ...(HTTPS && { 'strict-transport-security': 'max-age=31536000' }),
};
const COOKIE = HTTPS ? '__Host-sonda' : 'sonda';
const responder = (res, status, corpo, h = {}) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...SEG, ...h }); res.end(corpo); };
const ir = (res, para, h = {}) => responder(res, 303, '', { location: para, ...h });
const AVISOS = {
  link_revogado: 'Link revogado: ele para de abrir na hora.', senha: 'Senha alterada.', sistema: 'Sistema salvo.', removido: 'Sistema removido.', cancelada: 'Varredura cancelada.',
  excluida: 'Varredura excluída.', endereco: 'Configuração salva. Acompanhe abaixo.', continuando: 'Conferindo o TXT e pedindo o certificado.', tratada: 'Tratamento da falha salvo.', retestada: 'Teste de novo concluído. Veja o resultado na falha.', chamado: 'Chamado aberto. A falha ficou Em correção, com o número do chamado.', alterado: 'Usuário alterado.', instalado: 'Administrador criado. Entre com o usuário e a senha que você escolheu.', restaurado: 'Backup restaurado. Entre com um usuário e senha do backup.', revogada: 'Chave revogada. O pipeline que a usava para de funcionar na hora.',
};

// Sessões: a chave é o hash do cookie (quem lê o arquivo não consegue entrar com ele). Ficam gravadas ao sair,
// então reiniciar para atualizar não derruba ninguém. Depois de restaurar um backup, todo mundo entra de novo.
const sessoes = new Map();
const ARQ_SESSOES = join(db.DIR, 'sessoes.json');
const hashSessao = t => createHash('sha256').update(t).digest('hex');
try {
  if (!restaurou && existsSync(ARQ_SESSOES)) {
    const agora = Date.now();
    for (const [k, x] of Object.entries(JSON.parse(readFileSync(ARQ_SESSOES, 'utf8'))))
      if (/^[a-f0-9]{64}$/.test(k) && x?.expira > agora && typeof x.usuarioId === 'string' && /^[a-f0-9]{32}$/.test(x.csrf)) sessoes.set(k, { usuarioId: x.usuarioId, csrf: x.csrf, expira: x.expira });
  }
} catch { /* arquivo estranho: todo mundo entra de novo */ }
function gravarSessoes() {
  const agora = Date.now(); const vivas = {};
  for (const [k, x] of sessoes) if (x.expira > agora) vivas[k] = { usuarioId: x.usuarioId, csrf: x.csrf, expira: x.expira };
  try { writeFileSync(ARQ_SESSOES, JSON.stringify(vivas), { mode: 0o600 }); } catch { /* sem gravar: só pedem login de novo */ }
}
process.on('exit', gravarSessoes);
const tentativas = new Map();
const emAndamento = new Map(); // id da varredura → AbortController
const retestando = new Set(); // varredura+falha sendo testadas de novo
const AGENDA = { u: { id: 'agenda', login: 'agenda', nome: 'Agenda automática' } };
const nomes = () => ({ agenda: AGENDA.u.nome, retencao: 'Retenção automática', ...Object.fromEntries((db.preferencias.integracoes || []).map(t => ['api:' + t.id, 'Integração ' + t.nome])), ...Object.fromEntries((db.preferencias.compartilhados || []).map(l => ['link:' + l.id, 'Link de relatório'])), ...Object.fromEntries(db.usuarios.map(u => [u.id, u.nome])) });
// IP de quem acessa. Atrás do proxy da Cloudflare, a conexão vem dela e o IP real chega no cabeçalho
// CF-Connecting-IP. Só confia nesse cabeçalho se a conexão vier mesmo dos endereços da Cloudflare:
// de qualquer outro lugar ele poderia ser forjado para escapar do bloqueio de login.
const CLOUDFLARE = {
  v4: ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'],
  v6: ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'],
};
function redes(v4, v6) {
  const b = new net.BlockList();
  for (const [lista, tipo] of [[v4, 'ipv4'], [v6, 'ipv6']]) for (const c of lista) { const [ip, n] = String(c).split('/'); b.addSubnet(ip, Number(n), tipo); }
  return b;
}
let redesCloudflare = redes(CLOUDFLARE.v4, CLOUDFLARE.v6);
// A Cloudflare publica a lista; atualiza uma vez por dia (se falhar, fica a lista acima).
async function atualizarIpsCloudflare() {
  try {
    const j = await (await fetch('https://api.cloudflare.com/client/v4/ips', { signal: AbortSignal.timeout(20000) })).json();
    if (j.success && j.result?.ipv4_cidrs?.length) redesCloudflare = redes(j.result.ipv4_cidrs, j.result.ipv6_cidrs || []);
  } catch { /* sem internet agora: mantém a lista atual */ }
}
const daCloudflare = ip => !!ip && net.isIP(ip) > 0 && redesCloudflare.check(ip, net.isIP(ip) === 4 ? 'ipv4' : 'ipv6');
const enderecoDireto = req => req.socket.remoteAddress?.replace(/^::ffff:/, '') || '';
const LOCAL = ip => ip === '127.0.0.1' || ip === '::1';
const ipDe = req => {
  const direto = enderecoDireto(req);
  const real = String(req.headers['cf-connecting-ip'] || '').trim();
  return real && net.isIP(real) && daCloudflare(direto) ? real : direto;
};

function sessaoDe(req) {
  const t = new RegExp(`(?:^|;\\s*)${COOKIE}=([a-f0-9]{64})`).exec(req.headers.cookie || '')?.[1];
  const k = t && hashSessao(t);
  const s = k && sessoes.get(k);
  if (!s || s.expira < Date.now()) return null;
  const u = db.usuarios.find(x => x.id === s.usuarioId);
  if (!u?.ativo) { sessoes.delete(k); return null; } // desativar o usuário derruba a sessão na hora
  return { ...s, token: k, u };
}
function abrirSessao(res, u, aviso, outroCookie, viaPagina = false) {
  const token = randomBytes(32).toString('hex');
  sessoes.set(hashSessao(token), { usuarioId: u.id, csrf: randomBytes(16).toString('hex'), expira: Date.now() + 8 * 3600e3 });
  const cookie = `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${HTTPS ? '; Secure' : ''}`;
  const h = { 'set-cookie': outroCookie ? [cookie, outroCookie] : cookie };
  // Voltando de outro site (login da empresa), o navegador não manda o cookie Strict num redirecionamento:
  // uma página nossa que segue sozinha para o início resolve.
  if (viaPagina) return responder(res, 200, P.telaEntrando(), h);
  ir(res, aviso ? '/?ok=' + aviso : '/', h);
}
// Login completo (senha e, se ligada, o código): zera as tentativas e registra.
async function entrou(res, u, ip, login, outroCookie, detalhe = '', viaPagina = false) {
  tentativas.delete('u:' + login);
  u.ultimoAcesso = new Date().toISOString(); await db.salvarUsuarios();
  db.auditar(u.login, 'login', detalhe, ip);
  return abrirSessao(res, u, null, outroCookie, viaPagina);
}

// ---------- Entrar com a conta da empresa (OpenID Connect: Microsoft Entra ID, Google, Keycloak, Okta...) ----------
// Fluxo de código com PKCE. O token de identidade é conferido aqui: assinatura (chaves públicas do provedor),
// emissor, destinatário (o client ID), validade e nonce. A pessoa entra se o e-mail for de um usuário da Sonda.
const COOKIE_SSO = HTTPS ? '__Secure-sonda-sso' : 'sonda-sso';
const ssoPendentes = new Map(); // state → { verificador, nonce, expira }
let oidcCache = null;
const b64url = b => Buffer.from(b).toString('base64url');
const EMISSORES = { microsoft: t => `https://login.microsoftonline.com/${t}/v2.0`, google: () => 'https://accounts.google.com' };
const cfgSso = () => { const x = db.preferencias.sso; return x?.ativo && x.clientId && x.segredo ? x : null; };
async function oidc(emissor, renovarChaves = false) {
  if (!oidcCache || oidcCache.emissor !== emissor || Date.now() - oidcCache.em > 3600e3) {
    const r = await fetch(emissor.replace(/\/$/, '') + '/.well-known/openid-configuration', { signal: AbortSignal.timeout(15000) });
    if (!r.ok) throw new Error(`o provedor respondeu HTTP ${r.status} na configuração (${emissor})`);
    const conf = await r.json();
    if (conf.issuer !== emissor) throw new Error(`o provedor diz que o emissor é ${conf.issuer}, e não ${emissor}`);
    oidcCache = { emissor, em: Date.now(), conf, chaves: null };
  }
  if (!oidcCache.chaves || renovarChaves) oidcCache.chaves = (await (await fetch(oidcCache.conf.jwks_uri, { signal: AbortSignal.timeout(15000) })).json()).keys || [];
  return oidcCache;
}
async function conferirIdToken(token, cfg, nonce) {
  const partes = String(token || '').split('.');
  if (partes.length !== 3) throw new Error('o provedor não mandou o token de identidade');
  const cab = JSON.parse(Buffer.from(partes[0], 'base64url')); const c = JSON.parse(Buffer.from(partes[1], 'base64url'));
  if (!['RS256', 'ES256'].includes(cab.alg)) throw new Error(`assinatura ${cab.alg} não aceita`);
  let o = await oidc(cfg.emissor);
  let jwk = o.chaves.find(k => k.kid === cab.kid);
  if (!jwk) { o = await oidc(cfg.emissor, true); jwk = o.chaves.find(k => k.kid === cab.kid); } // o provedor trocou as chaves
  if (!jwk) throw new Error('a chave que assinou o token não está publicada pelo provedor');
  const ok = verificarAssinatura('sha256', Buffer.from(partes[0] + '.' + partes[1]), cab.alg === 'ES256' ? { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' } : createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(partes[2], 'base64url'));
  if (!ok) throw new Error('a assinatura do token não confere');
  const agora = Date.now() / 1000;
  const aud = [].concat(c.aud);
  if (c.iss !== o.conf.issuer) throw new Error('o token veio de outro emissor');
  if (!aud.includes(cfg.clientId) || (aud.length > 1 && c.azp !== cfg.clientId)) throw new Error('o token foi emitido para outro aplicativo');
  if (!(c.exp > agora - 60) || c.iat > agora + 300) throw new Error('o token está vencido (confira o relógio do servidor)');
  if (c.nonce !== nonce) throw new Error('o token não é deste login (nonce diferente)');
  return c;
}
// Segunda etapa do login: quem acertou a senha e ainda precisa digitar o código.
const etapas = new Map();
const COOKIE_ETAPA = HTTPS ? '__Secure-sonda-etapa' : 'sonda-etapa';
// Limite de tentativas por IP e por usuário: 8 erros em 15 minutos bloqueiam.
function bloqueado(...chaves) {
  const agora = Date.now();
  return chaves.some(k => (tentativas.get(k) || []).filter(t => agora - t < 15 * 60e3).length >= 8);
}
const errou = (...chaves) => chaves.forEach(k => tentativas.set(k, [...(tentativas.get(k) || []), Date.now()].slice(-20)));

// Envio de arquivo (só a restauração de backup usa): multipart/form-data. Os arquivos ficam em f.arquivos.
const MAX_BACKUP = Number(process.env.SONDA_BACKUP_MAX_MB || 512) * 1024 * 1024;
async function lerMultipart(req, max) {
  const m = /boundary=(?:"([^"]{1,70})"|([^;\s]{1,70}))/i.exec(req.headers['content-type'] || '');
  if (!m) throw Object.assign(new Error('sem boundary'), { status: 400 });
  const partes = []; let total = 0;
  for await (const p of req) { total += p.length; if (total > max) throw Object.assign(new Error('grande'), { status: 413 }); partes.push(p); }
  const corpo = Buffer.concat(partes); const separador = Buffer.from('\r\n--' + (m[1] || m[2]));
  const campos = new URLSearchParams(); campos.arquivos = {};
  let i = corpo.indexOf(separador.subarray(2));
  while (i >= 0) {
    let ini = i + separador.length - 2;
    if (corpo[ini] === 0x2d && corpo[ini + 1] === 0x2d) break; // "--": fim
    ini += 2;
    const fimCab = corpo.indexOf('\r\n\r\n', ini); if (fimCab < 0) break;
    const prox = corpo.indexOf(separador, fimCab + 4); if (prox < 0) break;
    const cab = corpo.subarray(ini, fimCab).toString('utf8');
    const nome = /\bname="([^"]{1,40})"/i.exec(cab)?.[1];
    const dados = corpo.subarray(fimCab + 4, prox);
    if (nome && /\bfilename="/i.test(cab)) campos.arquivos[nome] = dados;
    else if (nome) { if (dados.length > 65536) throw Object.assign(new Error('grande'), { status: 413 }); campos.append(nome, dados.toString('utf8')); }
    i = prox + 2;
  }
  return campos;
}
async function lerForm(req, comArquivo = false) {
  if (/^multipart\/form-data/i.test(req.headers['content-type'] || '')) return lerMultipart(req, comArquivo ? MAX_BACKUP : 65536);
  let corpo = '';
  for await (const p of req) { corpo += p; if (corpo.length > 65536) throw Object.assign(new Error('grande'), { status: 413 }); }
  return new URLSearchParams(corpo);
}
const senhaProvisoria = () => randomBytes(12).toString('base64url');
// Texto de uma linha só, sem caracteres de controle (nota do tratamento de falha).
const umaLinha = (t, max) => String(t || '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
const ESTADOS_FALHA = ['aberta', 'em_correcao', 'risco_aceito', 'falso_positivo'];
const NOME_ESTADO = { aberta: 'aberta', em_correcao: 'em correção', risco_aceito: 'risco aceito', falso_positivo: 'falso positivo' };
const LOGIN_OK = /^[a-zA-Z0-9._-]{3,40}$/;
// Nome da empresa: texto livre, sem quebras de linha nem caracteres de controle.
const nomeEmpresa = t => String(t || '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 60);
// Endereço de sistema: http(s), sem usuário/senha, sem ?query nem #; sem barra no fim (https://host/portal).
function urlSistema(texto) {
  let u; try { u = new URL((texto || '').trim()); } catch { return null; }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password) return null;
  u.search = ''; u.hash = '';
  return u.href.replace(/\/+$/, '');
}
const dentroDoSistema = (url, base) => {
  const u = new URL(url); const b = new URL(base);
  return u.origin === b.origin && (u.pathname === b.pathname || u.pathname.startsWith(b.pathname.replace(/\/$/, '') + '/'));
};
const loginDe = s => s.login && { url: s.login.url, usuario: s.login.usuario, senha: db.decifrar(s.login.senha), totp: s.login.totp ? db.decifrar(s.login.totp) : null, navegador: !!s.login.navegador };
// Segredo do app autenticador do usuário de teste: base32, ou o endereço otpauth:// do QR code.
function segredoTotp(t) {
  let x = String(t || '').trim();
  if (/^otpauth:\/\//i.test(x)) { try { x = new URL(x).searchParams.get('secret') || ''; } catch { return null; } }
  x = x.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  return /^[A-Z2-7]{16,128}$/.test(x) ? x : null;
}
// Configuração dos chamados com os segredos abertos (só na hora de usar).
// ---------- Chamados: abrir para uma falha (à mão ou sozinho) e comentar quando ela some ----------
const destinoFalha = (v, fid) => `/varreduras/${v.id}#f-${String(fid).toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`;
// Devolve o chamado aberto, ou null se já havia um (ou outro pedido está abrindo). Lança erro se o sistema de chamados recusar.
async function abrirChamadoDaFalha(v, fid, quem, ip, base, automatico = false) {
  const cfg = CH && cfgChamados(); if (!cfg) throw new Error('Nenhum sistema de chamados configurado.');
  const itens = v.achados.filter(a => a.id === fid); if (!itens.length) return null;
  const mapa = db.tratamentos[v.sistemaId] ||= {};
  if (mapa[fid]?.chamado || abrindoChamado.has(v.sistemaId + fid)) return null;
  abrindoChamado.add(v.sistemaId + fid);
  try {
    const info = P.agrupar(itens)[0].info; const sis = db.sistemas.find(x => x.id === v.sistemaId);
    const destino = destinoFalha(v, fid);
    const texto = [
      `Falha encontrada pela Sonda no sistema ${v.sistema}${sis ? ` (${sis.url})` : ''}, na varredura de ${new Date(v.inicio).toLocaleDateString('pt-BR')}.`,
      `Gravidade: ${P.ROTULO[info.sev] || info.sev}`, '',
      'O risco:', info.risco, '', 'Como corrigir:', info.correcao, '',
      `Onde (${itens.length} ${itens.length === 1 ? 'local' : 'locais'}):`, ...itens.slice(0, 15).map(a => '- ' + a.url), ...(itens.length > 15 ? [`- e mais ${itens.length - 15}`] : []),
      ...(base ? ['', `Relatório completo: ${base}${destino}`] : []),
      '', 'Depois de corrigir, use "Testar de novo só esta falha" no relatório da Sonda.',
      ...(automatico ? ['', 'Chamado aberto automaticamente pela Sonda.'] : []),
    ].join('\n');
    let r;
    try { r = await CH.abrirChamado(cfg, { titulo: `[Sonda] ${v.sistema}: ${info.titulo}`.slice(0, 250), texto, sev: info.sev }); }
    catch (e) { db.auditar(quem.login, 'chamado_falhou', `${v.sistema}: ${e.message}`, ip); throw e; }
    mapa[fid] = { estado: 'em_correcao', nota: `Chamado ${r.chave}`, por: quem.login, nome: quem.nome, em: new Date().toISOString(), chamado: { tipo: cfg.tipo, chave: r.chave, url: r.url, ...(automatico && { automatico: true }) } };
    await db.salvarTratamentos();
    db.auditar(quem.login, 'chamado_aberto', `${v.sistema}: ${info.titulo} → ${CH.TIPOS[cfg.tipo]} ${r.chave}${automatico ? ' (automático)' : ''}`, ip);
    return r;
  } finally { abrindoChamado.delete(v.sistemaId + fid); }
}
// Fim de varredura: abre chamado para as falhas novas (se ligado) e comenta nos chamados das falhas que sumiram.
const MAX_CHAMADOS_AUTO = 10;
async function chamadosDoFim(v) {
  const ch = db.preferencias.chamados; const cfg = CH && cfgChamados();
  if (!cfg || v.situacao !== 'concluída' || !v.sistemaId || P.emManutencao(sistemaDe(v.sistemaId))) return;
  const base = db.preferencias.avisos?.endereco || '';
  const quem = { login: 'sonda', nome: 'Sonda (automático)' };
  if (ch.auto?.ativo) {
    const novas = P.novasDaVarredura(v, ch.auto.minimo || 'alta').filter(n => !db.tratamentos[v.sistemaId]?.[n.id]);
    for (const n of novas.slice(0, MAX_CHAMADOS_AUTO)) await abrirChamadoDaFalha(v, n.id, quem, '', base, true).catch(() => {});
    if (novas.length > MAX_CHAMADOS_AUTO) db.auditar('sonda', 'chamado_falhou', `${v.sistema}: ${novas.length} falhas novas; abri chamado só para as ${MAX_CHAMADOS_AUTO} mais graves`);
  }
  for (const fid of P.sumiramNaVarredura(v)) await comentarSumiu(v, fid, `na varredura de ${new Date(v.inicio).toLocaleString('pt-BR')}`);
}
// Comenta no chamado da falha que não apareceu mais (uma vez só), se a opção estiver ligada.
async function comentarSumiu(v, fid, quando) {
  const cfg = CH && cfgChamados(); if (!cfg || !db.preferencias.chamados?.auto?.comentar) return;
  const x = db.tratamentos[v.sistemaId]?.[fid]?.chamado; if (!x || x.sumiuEm || x.tipo !== cfg.tipo) return;
  const base = db.preferencias.avisos?.endereco || '';
  try {
    await CH.comentarChamado(cfg, x.chave, `A Sonda não encontrou mais esta falha ${quando}.${base ? ` Relatório: ${base}/varreduras/${v.id}` : ''}\nSe a correção foi feita, o chamado pode ser fechado.`);
    x.sumiuEm = new Date().toISOString(); await db.salvarTratamentos();
    db.auditar('sonda', 'chamado_comentado', `${v.sistema}: ${CH.TIPOS[cfg.tipo]} ${x.chave}: a falha não apareceu mais`);
  } catch (e) { db.auditar('sonda', 'chamado_falhou', `${v.sistema}: comentar ${x.chave}: ${e.message}`); }
}
const cfgChamados = () => { const x = db.preferencias.chamados; return x?.tipo ? { ...x, token: db.decifrar(x.token), appToken: x.appToken ? db.decifrar(x.appToken) : '' } : null; };
const abrindoChamado = new Set();
const loginDe2 = s => s.login && s.login2 && { usuario: s.login2.usuario, senha: db.decifrar(s.login2.senha) };

// ---------- Avisos ----------
const NOME_CANAL = { email: 'E-mail', teams: 'Teams', telegram: 'Telegram', slack: 'Slack', webhook: 'Webhook' };
const dataHora = iso => new Date(iso).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(',', '');
// Manda a mensagem pelos canais ligados (ou só pelo canal "so", no teste). Guarda o resultado de cada canal.
async function avisar(msg, so = null) {
  const av = db.preferencias.avisos;
  if (!A || !av) return;
  const envios = {
    email: () => A.enviarEmail({ ...av.email, senha: av.email.senha ? db.decifrar(av.email.senha) : '' }, msg),
    teams: () => A.enviarTeams(db.decifrar(av.teams.url), msg),
    telegram: () => A.enviarTelegram({ token: db.decifrar(av.telegram.token), chat: av.telegram.chat }, msg),
    slack: () => A.enviarSlack(db.decifrar(av.slack.url), msg),
    webhook: () => A.enviarWebhook({ url: db.decifrar(av.webhook.url), segredo: av.webhook.segredo ? db.decifrar(av.webhook.segredo) : '' }, msg),
  };
  av.estado ||= {};
  for (const canal of Object.keys(envios)) {
    if (so ? so !== canal : !av[canal]?.ativo) continue;
    if (canal === 'email' && !so && !av.email.para) continue; // e-mail ligado só para os responsáveis dos sistemas
    const em = new Date().toISOString();
    try { await envios[canal](); av.estado[canal] = { em, ok: true }; } catch (e) {
      const detalhe = (e instanceof TypeError ? 'Canal sem configuração completa.' : e.message).slice(0, 300);
      av.estado[canal] = { em, ok: false, detalhe };
      if (!so) db.auditar('sonda', 'aviso_falhou', `${NOME_CANAL[canal]}: ${detalhe}`);
    }
  }
  await db.salvarPreferencias();
}
// Responsável pelo sistema: recebe por e-mail só o que é daquele sistema. Usa o servidor de e-mail da tela Avisos.
// Quem já está nos destinatários gerais não recebe duas vezes.
async function avisarResponsavel(sis, msg) {
  const av = db.preferencias.avisos; const r = sis?.responsavel;
  if (!A || !av?.email?.ativo || !r?.emails?.length || P.emManutencao(sis)) return;
  const gerais = new Set(String(av.email.para || '').toLowerCase().split(/[,;\s]+/).filter(Boolean));
  const para = r.emails.filter(e => !gerais.has(e.toLowerCase()));
  if (!para.length) return;
  const em = new Date().toISOString();
  try {
    await A.enviarEmail({ ...av.email, senha: av.email.senha ? db.decifrar(av.email.senha) : '', para: para.join(', ') }, msg);
    r.ultimo = { em, ok: true };
  } catch (e) {
    const detalhe = (e instanceof TypeError ? 'E-mail sem configuração completa.' : e.message).slice(0, 300);
    r.ultimo = { em, ok: false, detalhe };
    db.auditar('sonda', 'aviso_falhou', `Responsável por ${sis.nome}: ${detalhe}`);
  }
  await db.salvarSistemas();
}
const sistemaDe = id => db.sistemas.find(s => s.id === id);
const linkEvolucao = (av, sis) => av.endereco ? `${av.endereco}/evolucao/${sis.id}` : '';
// Fim de uma varredura: falhas novas (agendadas, ou todas se o admin quis) e agendada que não deu certo.
function avisarFim(v) {
  const av = db.preferencias.avisos;
  if (!A || !av) return;
  const link = av.endereco ? `${av.endereco}/varreduras/${v.id}` : '';
  const quando = `Varredura ${v.agendada ? 'agendada' : 'manual'} de ${dataHora(v.inicio)}.`;
  let msg = null;
  if (v.agendada && (v.situacao === 'falhou' || (v.situacao === 'concluída' && v.paginas === 0))) {
    msg = { titulo: `${v.sistema}: a varredura agendada não conseguiu testar`, linhas: [v.erro ? `Motivo: ${v.erro}` : 'Nenhuma página respondeu. O sistema pode estar fora do ar ou bloqueando a Sonda.', quando], link };
  } else if (v.situacao === 'concluída' && (v.agendada || av.manuais)) {
    const novas = P.novasDaVarredura(v, av.minimo || 'alta');
    if (novas.length) msg = {
      titulo: `${v.sistema}: ${novas.length === 1 ? '1 falha nova' : `${novas.length} falhas novas`}`,
      linhas: [...novas.slice(0, 15).map(n => `• [${n.sev}] ${n.titulo}${n.paginas > 1 ? ` (${n.paginas} páginas)` : ''}`), ...(novas.length > 15 ? [`… e mais ${novas.length - 15}.`] : []), quando], link,
    };
  }
  if (msg && !P.emManutencao(sistemaDe(v.sistemaId))) {
    avisar(msg).catch(e => console.error('Aviso:', e.message));
    avisarResponsavel(sistemaDe(v.sistemaId), msg).catch(e => console.error('Aviso:', e.message));
  }
}
// Resumo das falhas atrasadas: toda segunda às 8h.
const RESUMO = { freq: 'semanal', dia: 1, hora: '08:00' };
function resumoSemanal(agora) {
  const av = db.preferencias.avisos;
  if (!A || !av?.atrasadas || !av.desde) return;
  if (P.proximaExecucao(RESUMO, new Date(av.ultimoResumo || av.desde)) > agora) return;
  av.ultimoResumo = agora.toISOString();
  const lista = P.atrasadasPorSistema(db.sistemas.filter(s => !P.emManutencao(s, agora)));
  if (!lista.length) { db.salvarPreferencias(); return; }
  const total = lista.reduce((t, s) => t + s.itens.length, 0);
  avisar({
    titulo: `Falhas atrasadas: ${total} em ${lista.length === 1 ? '1 sistema' : `${lista.length} sistemas`}`,
    linhas: lista.flatMap(s => [`${s.sistema}:`, ...s.itens.slice(0, 10).map(i => `• [${i.sev}] ${i.titulo} (atrasada há ${i.dias} ${i.dias === 1 ? 'dia' : 'dias'})`)]),
    link: av.endereco ? `${av.endereco}/` : '',
  }).catch(e => console.error('Aviso:', e.message));
  // Cada responsável recebe só as do seu sistema.
  for (const x of lista) {
    const sis = sistemaDe(x.sistemaId);
    if (sis?.responsavel) avisarResponsavel(sis, {
      titulo: `${sis.nome}: ${x.itens.length === 1 ? '1 falha atrasada' : `${x.itens.length} falhas atrasadas`}`,
      linhas: [...x.itens.slice(0, 15).map(i => `• [${i.sev}] ${i.titulo} (atrasada há ${i.dias} ${i.dias === 1 ? 'dia' : 'dias'})`), ...(x.itens.length > 15 ? [`… e mais ${x.itens.length - 15}.`] : []), 'Estas falhas passaram do prazo de correção combinado.'],
      link: av.endereco ? `${av.endereco}/varreduras/${x.varredura}` : '',
    }).catch(e => console.error('Aviso:', e.message));
  }
}

// Resumo executivo: dia 1 de cada mês às 8h, com os últimos 30 dias.
const MENSAL = { freq: 'mensal', dia: 1, hora: '08:00' };
function resumoMensal(agora) {
  const av = db.preferencias.avisos;
  if (!A || !av?.executivo || !av.desde) return;
  if (P.proximaExecucao(MENSAL, new Date(av.ultimoExecutivo || av.desde)) > agora) return;
  av.ultimoExecutivo = agora.toISOString(); db.salvarPreferencias();
  const todas = lista();
  const r = P.resumoExecutivo(db.sistemas, todas, 30);
  if (!r.com.length) return;
  avisar({ ...P.textoExecutivo(r), link: av.endereco ? `${av.endereco}/executivo` : '' }).catch(e => console.error('Aviso:', e.message));
  // Cada responsável recebe o resumo só do seu sistema.
  for (const sis of db.sistemas.filter(x => x.responsavel)) {
    const rs = P.resumoExecutivo([sis], todas, 30);
    if (rs.com.length) avisarResponsavel(sis, { ...P.textoExecutivo(rs, sis.nome), link: linkEvolucao(av, sis) }).catch(e => console.error('Aviso:', e.message));
  }
}

// Certificados HTTPS: uma vez por dia (a partir das 8h) confere os sistemas cadastrados e a própria Sonda.
// Avisa ao entrar em cada faixa (30, 15, 7 e 1 dia, e vencido), uma vez por faixa. Certificado renovado zera a contagem.
const FAIXAS_CERT = [30, 15, 7, 1, 0];
let conferindoCert = false;
// Descoberta de nomes do domínio (crt.sh). Roda em segundo plano: pode levar minutos num domínio grande.
let descobrindo = null;
const dominioSugerido = () => {
  const conta = new Map();
  for (const s of db.sistemas) {
    let h; try { h = new URL(s.url).hostname; } catch { continue; }
    if (net.isIP(h) || !h.includes('.')) continue;
    const p = h.split('.'); const n = /^(com|gov|org|net|edu|mil|art|jus|leg|mp|coop)$/.test(p.at(-2)) && p.at(-1).length === 2 ? 3 : 2;
    const d = p.slice(-n).join('.'); conta.set(d, (conta.get(d) || 0) + 1);
  }
  return [...conta].sort((a, b) => b[1] - a[1])[0]?.[0] || '';
};
async function descobrir(dominio, quem, ip = '') {
  if (descobrindo) return;
  descobrindo = { dominio, desde: new Date().toISOString() };
  const ant = db.preferencias.descoberta || {};
  try {
    const nomes = await descobrirNomes(dominio);
    const antes = ant.dominio === dominio && ant.nomes ? new Set(ant.nomes.map(x => x.nome)) : null;
    const novos = antes ? nomes.filter(x => !antes.has(x.nome)) : [];
    for (const x of novos) x.novo = true;
    const tomadasAntes = new Set((ant.dominio === dominio ? ant.nomes || [] : []).filter(x => x.tomada).map(x => x.nome));
    const tomadasNovas = nomes.filter(x => x.tomada && !tomadasAntes.has(x.nome));
    db.preferencias.descoberta = { ...ant, dominio, em: new Date().toISOString(), nomes, erro: undefined };
    db.auditar(quem, 'descoberta', `${dominio}: ${nomes.length} nomes${antes ? `, ${novos.length} novos` : ''}`, ip);
    if (tomadasNovas.length) db.auditar(quem, 'descoberta', `${dominio}: ${plural(tomadasNovas.length, 'nome pode ser tomado', 'nomes podem ser tomados')} (${tomadasNovas.map(x => x.nome).join(', ').slice(0, 300)})`, ip);
    if (quem === 'agenda' && tomadasNovas.length) {
      const av = db.preferencias.avisos;
      avisar({ titulo: `${dominio}: ${plural(tomadasNovas.length, 'subdomínio pode ser tomado', 'subdomínios podem ser tomados')}`, linhas: [...tomadasNovas.slice(0, 15).map(x => `• ${x.tomada.motivo}`), 'Qualquer pessoa pode criar o serviço com esse nome e responder pela empresa. Apague o registro CNAME no DNS.'], link: av?.endereco ? `${av.endereco}/sistemas/descobrir` : '' }).catch(() => {});
    }
    const naoCadastrados = novos.filter(x => x.ip && !hostCadastrado(x.nome));
    if (quem === 'agenda' && naoCadastrados.length) {
      const av = db.preferencias.avisos;
      avisar({ titulo: `${plural(naoCadastrados.length, 'nome novo', 'nomes novos')} em ${dominio}`, linhas: [...naoCadastrados.slice(0, 15).map(x => `${x.nome} (${x.ip})${x.atencao ? ': parece ambiente de teste ou administração' : ''}`), 'Ganharam certificado HTTPS público e não estão cadastrados na Sonda. Confira se devem existir e cadastre para testar.'], link: av?.endereco ? `${av.endereco}/sistemas/descobrir` : '' }).catch(() => {});
    }
  } catch (e) {
    db.preferencias.descoberta = { ...ant, dominio, erro: e.message, erroEm: new Date().toISOString() };
  } finally { descobrindo = null; await db.salvarPreferencias(); }
}
const plural = (n, um, varios) => `${n} ${n === 1 ? um : varios}`;
const hostCadastrado = h => db.sistemas.some(s => { try { return new URL(s.url).hostname === h; } catch { return false; } });
function descobertaSemanal(agora) {
  const d = db.preferencias.descoberta;
  if (!d?.avisar || !d.dominio || descobrindo) return;
  if (agora - new Date(d.em || d.erroEm || 0) < 7 * 864e5) return;
  descobrir(d.dominio, 'agenda').catch(e => console.error('Descoberta:', e.message));
}

async function conferirCertificados(agora) {
  const av = db.preferencias.avisos;
  if (!A || !av || av.certificados === false || conferindoCert) return;
  const hoje = agora.toLocaleDateString('sv-SE');
  if (av.ultimaConferenciaCert === hoje || agora.getHours() < Number(process.env.SONDA_CERT_HORA ?? 8)) return;
  conferindoCert = true;
  try {
    av.ultimaConferenciaCert = hoje;
    const alvos = new Map();
    for (const s of db.sistemas) {
      if (P.emManutencao(s, agora)) continue; // em manutenção: confere quando voltar
      try {
        const u = new URL(s.url); if (u.protocol !== 'https:') continue;
        if (!alvos.has(u.origin)) alvos.set(u.origin, { nome: s.nome, sistemas: [] });
        alvos.get(u.origin).sistemas.push(s);
      } catch { /* endereço inválido */ }
    }
    if (servidor.setSecureContext) alvos.set(`https://127.0.0.1:${db.config.porta}`, { nome: 'A própria Sonda', sistemas: [] });
    av.certAvisados ||= {};
    const linhas = []; const deResponsavel = [];
    for (const [origem, { nome, sistemas }] of alvos) {
      const c = await certificadoDe(origem).catch(() => null);
      if (!c?.venceIso) continue; // fora do ar agora: tenta amanhã, sem alarme
      const ant = av.certAvisados[origem];
      const faixa = FAIXAS_CERT.filter(f => c.dias <= f).at(-1);
      if (faixa === undefined) { delete av.certAvisados[origem]; continue; }
      if (ant && ant.vence === c.venceIso && ant.faixa <= faixa) continue;
      av.certAvisados[origem] = { faixa, vence: c.venceIso };
      const onde = origem.startsWith('https://127.0.0.1') ? nome : `${nome} (${new URL(origem).host})`;
      const quando = c.dias < 0 ? `venceu em ${c.vence}` : c.dias === 0 ? `vence hoje, ${c.vence}` : `vence em ${c.dias === 1 ? '1 dia' : `${c.dias} dias`}, ${c.vence}`;
      linhas.push(`• ${onde}: ${quando}`);
      for (const sis of sistemas) if (sis.responsavel) deResponsavel.push({ sis, quando, host: new URL(origem).host });
    }
    await db.salvarPreferencias();
    if (linhas.length) {
      db.auditar('sonda', 'certificado_vencendo', linhas.map(l => l.slice(2)).join('; ').slice(0, 500));
      await avisar({ titulo: linhas.length === 1 ? 'Certificado HTTPS perto de vencer' : `${linhas.length} certificados HTTPS perto de vencer`, linhas: [...linhas, 'Quando vence, o navegador bloqueia o site para os usuários. Renove antes.'], link: av.endereco ? `${av.endereco}/sistemas` : '' });
      for (const { sis, quando, host } of deResponsavel) {
        await avisarResponsavel(sis, { titulo: `${sis.nome}: certificado HTTPS perto de vencer`, linhas: [`O certificado de ${host} ${quando}.`, 'Quando vence, o navegador bloqueia o site para os usuários. Renove antes.'], link: linkEvolucao(av, sis) });
      }
    }
  } finally { conferindoCert = false; }
}

// ---------- Backup ----------
// Restauração: confere o backup inteiro, deixa os arquivos prontos e reinicia. A troca acontece na subida (banco.js).
// Devolve a mensagem de erro, ou o resumo do backup.
async function restaurarBackup(buf, senha, quem, ip) {
  if (!buf?.length) return 'Escolha o arquivo do backup (termina em .sonda-backup).';
  if (emAndamento.size) return 'Há varreduras rodando. Espere terminarem, ou cancele, antes de restaurar.';
  if (!atu.rodandoComInicializador()) return 'A restauração precisa reiniciar a Sonda, e ela não está rodando como serviço. Inicie pelo serviço (ou com "npm start") e tente de novo.';
  let r; try { r = await db.abrirBackup(buf, senha); } catch (e) { return e.message; }
  await db.prepararRestauracao(r, { quem, ip, criadoEm: r.cab.criadoEm, versao: r.cab.versao || '' });
  db.auditar(quem, 'backup_restauracao', `Backup de ${dataHora(r.cab.criadoEm)}: ${r.usuarios} usuários, ${r.varreduras} varreduras. A Sonda reinicia com estes dados.`, ip);
  setTimeout(() => process.exit(REINICIAR), 800);
  return { criadoEm: r.cab.criadoEm, empresa: r.cab.empresa, usuarios: r.usuarios, varreduras: r.varreduras };
}
// Backup automático: todo dia no horário escolhido, guarda em dados/backups e apaga os mais antigos.
let fazendoBackup = false;
async function backupAutomatico(agora, forcar = false) {
  const b = db.preferencias.backup;
  if (!b?.senha || fazendoBackup) return;
  if (!forcar && (!b.ativo || P.proximaExecucao({ freq: 'diaria', hora: b.hora }, new Date(b.ultimaTentativa || b.desde)) > agora)) return;
  fazendoBackup = true;
  b.ultimaTentativa = agora.toISOString();
  try {
    const buf = await db.gerarBackup(db.decifrar(b.senha), { versao: atu.versaoAtual.numero || '', automatico: true });
    const nome = await db.guardarBackup(buf, agora, b.manter);
    b.ultimo = { em: new Date().toISOString(), ok: true, nome, tamanho: buf.length };
  } catch (e) {
    b.ultimo = { em: new Date().toISOString(), ok: false, detalhe: e.message.slice(0, 300) };
    db.auditar('sonda', 'backup_falhou', b.ultimo.detalhe);
    avisar({ titulo: 'Sonda: o backup automático falhou', linhas: [`Motivo: ${b.ultimo.detalhe}`, 'Confira o espaço em disco do servidor e a tela Backup.'], link: db.preferencias.avisos?.endereco ? `${db.preferencias.avisos.endereco}/backup` : '' }).catch(() => {});
  } finally { fazendoBackup = false; await db.salvarPreferencias(); }
}

// ---------- Agenda ----------
// Confere a cada meio minuto. Se a Sonda estava desligada na hora, roda assim que voltar (uma vez só).
function verificarAgenda() {
  const agora = new Date();
  // Varredura que entrou no horário proibido do sistema: para sozinha.
  for (const [id, controle] of emAndamento) {
    const v = db.varreduras.get(id); const sis = v && db.sistemas.find(s => s.id === v.sistemaId);
    if (sis && (P.bloqueadoEm(sis, agora) || P.emManutencao(sis, agora)) && !controle.signal.aborted) { v.motivo = P.emManutencao(sis, agora) ? 'manutencao' : 'horario'; controle.abort(); }
  }
  for (const sis of db.sistemas) {
    const a = sis.agenda;
    if (!a || P.proximaDoSistema(sis) > agora) continue;
    if (P.impedimento(sis, agora)) continue; // espera o horário proibido ou a manutenção acabar
    if ([...db.varreduras.values()].some(v => v.sistemaId === sis.id && v.situacao === 'rodando')) continue; // espera a que está rodando
    if (emAndamento.size >= db.config.maxSimultaneas) break; // tenta de novo na próxima volta
    a.ultima = agora.toISOString(); db.salvarSistemas();
    const r = iniciarVarredura(AGENDA, new URLSearchParams({ sistema: sis.id, caminho: '', max: String(a.max || 80), post: a.post ? '1' : '' }), '', true);
    if (typeof r === 'string') {
      const msg = { titulo: `${sis.nome}: a varredura agendada não começou`, linhas: [r] };
      avisar(msg).catch(() => {}); avisarResponsavel(sis, msg).catch(() => {});
    }
  }
  resumoSemanal(agora);
  resumoMensal(agora);
  conferirCertificados(agora).catch(e => console.error('Certificados:', e.message));
  backupAutomatico(agora).catch(e => console.error('Backup:', e.message));
  descobertaSemanal(agora);
}

function iniciarVarredura(c, f, ip, agendada = false) {
  const sis = db.sistemas.find(s => s.id === f.get('sistema'));
  if (!sis) return 'Escolha um sistema cadastrado.';
  const caminho = (f.get('caminho') || '').trim();
  let alvo; try { alvo = new URL(caminho.replace(/^\/+/, ''), sis.url + '/').href; } catch { return 'Caminho inválido.'; }
  if (!dentroDoSistema(alvo, sis.url)) { db.auditar(c.u.login, 'varredura_recusada', alvo, ip); return 'O caminho precisa ficar dentro do endereço do sistema.'; }
  if (P.impedimento(sis)) return P.impedimento(sis);
  const cabecalhos = {};
  for (const linha of (f.get('cabecalhos') || '').split(/\r?\n/)) {
    if (!linha.trim()) continue;
    const m = /^([A-Za-z0-9-]+):\s*(.+)$/.exec(linha.trim());
    if (!m) return `Cabeçalho inválido: "${linha.slice(0, 40)}". Use o formato Nome: valor.`;
    cabecalhos[m[1]] = m[2];
  }
  if (emAndamento.size >= db.config.maxSimultaneas) return `Já há ${emAndamento.size} varreduras rodando (limite ${db.config.maxSimultaneas}). Espere uma terminar.`;

  const perfil = PERFIS[f.get('perfil')] ? f.get('perfil') : PERFIS[sis.perfil] ? sis.perfil : 'padrao'; const pf = PERFIS[perfil];
  const usarLogin = !Object.keys(cabecalhos).length && sis.login;
  const v = { id: randomUUID(), sistema: sis.nome, sistemaId: sis.id, alvo, usuarioId: c.u.id, inicio: new Date().toISOString(), situacao: 'rodando', fase: 'Começando', achados: [], logado: !!usarLogin || Object.keys(cabecalhos).length > 0, perfil, ...(agendada ? { agendada: true } : {}) };
  const controle = new AbortController();
  db.varreduras.set(v.id, v); emAndamento.set(v.id, controle); db.salvarVarredura(v);
  db.auditar(c.u.login, 'varredura_iniciada', `${sis.nome}: ${alvo}${v.logado ? ' (com login)' : ''}`, ip);
  const max = Math.min(Math.max(pf.max || parseInt(f.get('max'), 10) || 80, 1), 500);
  varrer({
    perfil, alvo, base: sis.url, login: usarLogin ? loginDe(sis) : null, login2: usarLogin ? loginDe2(sis) : null, openapi: sis.openapi || null, navegador: sis.navegador ? true : 'auto',
    cabecalhos, maxPaginas: max, testarPost: pf.post ?? f.get('post') === '1', testarForca: pf.forca === false ? false : f.get('forca') === '1', inseguro: !!sis.inseguro, sinal: controle.signal,
    aoProgredir: (fase, achados) => { v.fase = fase; v.achados = achados; },
  }).then(r => Object.assign(v, r, { situacao: 'concluída' }),
    e => Object.assign(v, controle.signal.aborted ? { situacao: 'cancelada' } : { situacao: 'falhou', erro: e.message }))
    .finally(() => { emAndamento.delete(v.id); v.fim = new Date().toISOString(); delete v.fase; db.salvarVarredura(v); avisarFim(v); chamadosDoFim(v).catch(e => console.error('Chamados:', e.message)); });
  return v;
}

// Arquivos estáticos: lista fechada, lidos uma vez na subida.
const ESTATICOS = {
  '/estilo.css': ['estilo.css', 'text/css; charset=utf-8'],
  '/fontes/ibm-plex-sans-var.woff2': ['fontes/ibm-plex-sans-var.woff2', 'font/woff2'],
  '/fontes/ibm-plex-mono-400.woff2': ['fontes/ibm-plex-mono-400.woff2', 'font/woff2'],
  '/fontes/ibm-plex-mono-500.woff2': ['fontes/ibm-plex-mono-500.woff2', 'font/woff2'],
};
// As fontes podem faltar (versão vinda de atualizador antigo): o CSS cai para as fontes do sistema.
for (const [k, e] of Object.entries(ESTATICOS)) {
  const dados = await readFile(join(import.meta.dirname, e[0])).catch(err => { if (!e[0].startsWith('fontes/')) throw err; });
  if (dados) e.push(dados); else delete ESTATICOS[k];
}
const lista = () => [...db.varreduras.values()].sort((a, b) => b.inicio.localeCompare(a.inicio));
const uuidOuVazio = x => /^[0-9a-f-]{36}$/.test(x || '') ? x : '';

// API para o pipeline (CI/CD): entra com a chave de integração no cabeçalho Authorization: Bearer.
// Não usa cookie, então não precisa de CSRF. A chave só começa varreduras e lê resultados do que pode varrer.
const baseDe = req => `${HTTPS ? 'https' : 'http'}://${/^[A-Za-z0-9.:[\]-]{1,260}$/.test(req.headers.host || '') ? req.headers.host : 'localhost'}`;
async function api(req, res, url, caminho, ip) {
  const json = (st, o, h = {}) => { res.writeHead(st, { ...SEG, 'content-type': 'application/json; charset=utf-8', ...h }); res.end(JSON.stringify(o, null, 2)); };
  if (bloqueado('api:' + ip)) return json(429, { erro: 'Muitas tentativas com chave errada. Espere 15 minutos.' });
  const chave = /^Bearer\s+(sonda_[A-Za-z0-9_-]{43})\s*$/.exec(req.headers.authorization || '')?.[1];
  const h = chave ? Buffer.from(hashSessao(chave)) : null;
  const t = h && (db.preferencias.integracoes || []).find(x => timingSafeEqual(Buffer.from(x.hash), h));
  if (!t) {
    errou('api:' + ip);
    if (req.headers.authorization) db.auditar('api', 'login_falhou', 'chave de integração inválida ou revogada', ip);
    return json(401, { erro: 'Chave de integração inválida ou revogada. Mande no cabeçalho Authorization: Bearer sonda_...' }, { 'www-authenticate': 'Bearer' });
  }
  const agora = new Date();
  if (!t.ultimoUso || agora - new Date(t.ultimoUso) > 5 * 60e3) { t.ultimoUso = agora.toISOString(); db.salvarPreferencias(); }
  const pode = sid => !t.sistemaId || t.sistemaId === sid;
  const base = baseDe(req);
  if (caminho === '/api/sistemas' && req.method === 'GET') return json(200, db.sistemas.filter(x => pode(x.id)).map(x => ({ id: x.id, nome: x.nome, url: x.url })));
  if (caminho === '/api/varreduras' && req.method === 'POST') {
    let corpo = '';
    for await (const p of req) { corpo += p; if (corpo.length > 65536) return json(413, { erro: 'Corpo grande demais.' }); }
    let d; try { d = /json/i.test(req.headers['content-type'] || '') ? JSON.parse(corpo || '{}') : Object.fromEntries(new URLSearchParams(corpo)); } catch { return json(400, { erro: 'JSON inválido.' }); }
    if (!d || typeof d !== 'object') return json(400, { erro: 'Mande {"sistema": "nome ou id"}.' });
    const quero = String(d.sistema || '').trim().toLowerCase();
    const sis = db.sistemas.find(x => x.id === quero) || db.sistemas.find(x => x.nome.toLowerCase() === quero);
    if (!sis || !pode(sis.id)) return json(404, { erro: quero ? 'Sistema não encontrado, ou esta chave não pode varrê-lo.' : 'Diga qual sistema: {"sistema": "nome ou id"}.' });
    const u = { id: 'api:' + t.id, login: 'api:' + t.nome.replace(/\s+/g, '-').toLowerCase().slice(0, 40), nome: 'Integração ' + t.nome };
    const v = iniciarVarredura({ u }, new URLSearchParams({ sistema: sis.id, caminho: String(d.caminho || ''), max: String(d.max || ''), perfil: String(d.perfil || '') }), ip);
    if (typeof v === 'string') return json(409, { erro: v });
    return json(201, P.resultadoApi(v, '', base), { location: `/api/varreduras/${v.id}` });
  }
  const m = /^\/api\/varreduras\/([0-9a-f-]{36})(\/sarif)?$/.exec(caminho);
  const v = m && db.varreduras.get(m[1]);
  if (m && req.method === 'GET') {
    if (!v || !pode(v.sistemaId)) return json(404, { erro: 'Varredura não encontrada.' });
    if (m[2]) return json(200, P.sarifDe(v, base), { 'content-type': 'application/sarif+json; charset=utf-8', 'content-disposition': `attachment; filename="sonda-${v.id}.sarif"` });
    const falharEm = { critica: 'crítica', media: 'média' }[url.searchParams.get('falharEm')] || url.searchParams.get('falharEm') || '';
    if (falharEm && !['crítica', 'alta', 'média', 'baixa'].includes(falharEm)) return json(400, { erro: 'falharEm aceita: crítica, alta, média ou baixa.' });
    return json(200, P.resultadoApi(v, falharEm, base));
  }
  return json(404, { erro: 'Rota não encontrada. Use GET /api/sistemas, POST /api/varreduras, GET /api/varreduras/<id> e GET /api/varreduras/<id>/sarif.' });
}

async function rotear(req, res) {
  const url = new URL(req.url, 'http://x');
  const caminho = url.pathname; const ip = ipDe(req);
  const est = ESTATICOS[caminho];
  if (est) return responder(res, 200, est[2], { 'content-type': est[1], 'cache-control': 'max-age=3600' });

  // Primeiro acesso: cria o administrador com o código impresso no servidor.
  if (tokenInstalacao) {
    // Instalação nova que já teve Sonda: restaura o backup em vez de criar o administrador.
    if (caminho === '/instalar/restaurar' && req.method === 'POST') {
      const f = await lerForm(req, true);
      const erro = (m, st = 400) => responder(res, st, P.telaInstalar({ erroRestaurar: m }, ARQ_TOKEN));
      if (bloqueado(ip)) return erro('Muitas tentativas. Espere 15 minutos.', 429);
      const t = Buffer.from(f.get('token')?.trim() || ''); const certo = Buffer.from(tokenInstalacao);
      if (t.length !== certo.length || !timingSafeEqual(t, certo)) { errou(ip); return erro('Código de instalação incorreto.'); }
      const r = await restaurarBackup(f.arquivos?.arquivo, f.get('senhaBackup') || '', 'instalacao', ip);
      if (typeof r === 'string') { errou(ip); return erro(r); }
      return responder(res, 200, P.telaRestaurando(r));
    }
    if (caminho !== '/instalar') return ir(res, '/instalar');
    if (req.method !== 'POST') return responder(res, 200, P.telaInstalar({}, ARQ_TOKEN));
    const f = await lerForm(req);
    const erro = c => responder(res, 400, P.telaInstalar({ erro: c, nome: f.get('nome'), login: f.get('login'), empresa: f.get('empresa') }, ARQ_TOKEN));
    if (bloqueado(ip)) return erro('Muitas tentativas. Espere 15 minutos.');
    const t = Buffer.from(f.get('token')?.trim() || ''); const certo = Buffer.from(tokenInstalacao);
    if (t.length !== certo.length || !timingSafeEqual(t, certo)) { errou(ip); return erro('Código de instalação incorreto.'); }
    const login = (f.get('login') || '').trim().toLowerCase(); const nome = (f.get('nome') || '').trim().slice(0, 80);
    if (!nome || !LOGIN_OK.test(login)) return erro('Preencha nome e um usuário com 3 a 40 letras, números, ponto, hífen ou sublinhado.');
    if ((f.get('senha') || '').length < 12) return erro('A senha precisa ter pelo menos 12 caracteres.');
    if (f.get('senha') !== f.get('senha2')) return erro('As senhas não conferem.');
    db.usuarios.push({ id: randomUUID(), nome, login, papel: 'admin', ativo: true, trocarSenha: false, notasVistas: atu.versaoAtual.commit, criadoEm: new Date().toISOString(), ...await db.hashSenha(f.get('senha')) });
    await db.salvarUsuarios();
    db.preferencias.empresa = nomeEmpresa(f.get('empresa')); await db.salvarPreferencias();
    tokenInstalacao = null; await unlink(ARQ_TOKEN).catch(() => {});
    db.auditar(login, 'instalar', '', ip);
    return ir(res, '/login?ok=instalado');
  }

  // Quem já está logado e volta para a entrada (botão voltar do navegador ou do mouse) segue direto para a visão geral.
  if ((caminho === '/login' || caminho === '/login/codigo') && req.method !== 'POST' && sessaoDe(req)) return ir(res, '/');
  if (caminho === '/login') {
    if (req.method !== 'POST') return responder(res, 200, P.telaLogin({ aviso: AVISOS[url.searchParams.get('ok')], sso: cfgSso() }));
    const f = await lerForm(req);
    const login = (f.get('login') || '').trim().toLowerCase();
    if (bloqueado(ip, 'u:' + login)) return responder(res, 429, P.telaLogin({ erro: 'Muitas tentativas. Espere 15 minutos.', login }));
    const u = db.usuarios.find(x => x.login === login);
    if (!await db.confereSenha(f.get('senha') || '', u) || !u.ativo) {
      errou(ip, 'u:' + login); db.auditar(login.slice(0, 40), 'login_falhou', !login ? 'usuário em branco' : !u ? 'usuário não existe' : !u.ativo ? 'conta desativada' : 'senha incorreta', ip);
      return responder(res, 401, P.telaLogin({ erro: 'Usuário ou senha incorretos.', login }));
    }
    // Com duas etapas ligadas, a senha certa só leva à tela do código (vale 5 minutos).
    if (u.duasEtapas?.ativo) {
      const t = randomBytes(32).toString('hex');
      for (const [k, x] of etapas) if (x.expira < Date.now()) etapas.delete(k);
      etapas.set(t, { usuarioId: u.id, expira: Date.now() + 5 * 60e3, erros: 0 });
      return responder(res, 200, P.telaCodigo({}), { 'set-cookie': `${COOKIE_ETAPA}=${t}; HttpOnly; SameSite=Strict; Path=/login; Max-Age=300${HTTPS ? '; Secure' : ''}` });
    }
    return entrou(res, u, ip, login);
  }
  if (caminho === '/login/empresa') {
    const cfg = cfgSso(); if (!cfg) return ir(res, '/login');
    try {
      const o = await oidc(cfg.emissor);
      const state = randomBytes(24).toString('base64url'); const verificador = randomBytes(32).toString('base64url'); const nonce = randomBytes(16).toString('base64url');
      for (const [k, x] of ssoPendentes) if (x.expira < Date.now()) ssoPendentes.delete(k);
      if (ssoPendentes.size > 500) return responder(res, 429, P.telaLogin({ erro: 'Muitos logins pela conta da empresa ao mesmo tempo. Tente de novo em alguns minutos.' }));
      ssoPendentes.set(state, { verificador, nonce, expira: Date.now() + 10 * 60e3 });
      const destino = new URL(o.conf.authorization_endpoint);
      for (const [k, v] of Object.entries({ client_id: cfg.clientId, response_type: 'code', redirect_uri: cfg.retorno, scope: 'openid email profile', state, nonce,
        code_challenge: b64url(createHash('sha256').update(verificador).digest()), code_challenge_method: 'S256', prompt: 'select_account' })) destino.searchParams.set(k, v);
      return ir(res, destino.href, { 'set-cookie': `${COOKIE_SSO}=${state}; HttpOnly; SameSite=Lax; Path=/login/empresa; Max-Age=600${HTTPS ? '; Secure' : ''}` });
    } catch (e) {
      db.auditar('sso', 'login_falhou', `conta da empresa: ${e.message}`, ip);
      return responder(res, 502, P.telaLogin({ erro: `Não consegui falar com o provedor de login da empresa: ${e.message}. Use usuário e senha, ou avise o administrador.` }));
    }
  }
  if (caminho === '/login/empresa/retorno') {
    const cfg = cfgSso(); if (!cfg) return ir(res, '/login');
    const limpar = `${COOKIE_SSO}=; Max-Age=0; Path=/login/empresa${HTTPS ? '; Secure' : ''}`;
    const falhou = (motivo, quem = 'sso', mostrar = 'Não deu para entrar com a conta da empresa.') => { db.auditar(quem.slice(0, 80), 'login_falhou', `conta da empresa: ${motivo}`, ip); return responder(res, 401, P.telaLogin({ erro: mostrar }), { 'set-cookie': limpar }); };
    const state = url.searchParams.get('state') || ''; const doCookie = new RegExp(`(?:^|;\\s*)${COOKIE_SSO}=([A-Za-z0-9_-]{32})`).exec(req.headers.cookie || '')?.[1];
    const pend = ssoPendentes.get(state); ssoPendentes.delete(state);
    if (bloqueado(ip)) return responder(res, 429, P.telaLogin({ erro: 'Muitas tentativas. Espere 15 minutos.' }));
    if (!pend || pend.expira < Date.now() || doCookie !== state) { errou(ip); return falhou('retorno sem login começado neste navegador (state)', 'sso', 'O login pela conta da empresa expirou ou começou em outra aba. Tente de novo.'); }
    if (url.searchParams.get('error')) return falhou(`o provedor recusou: ${umaLinha(url.searchParams.get('error_description') || url.searchParams.get('error'), 200)}`, 'sso', 'O login pela conta da empresa foi cancelado ou recusado pelo provedor.');
    let c;
    try {
      const o = await oidc(cfg.emissor);
      const r = await fetch(o.conf.token_endpoint, { method: 'POST', signal: AbortSignal.timeout(15000), headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: new URLSearchParams({ grant_type: 'authorization_code', code: url.searchParams.get('code') || '', redirect_uri: cfg.retorno, client_id: cfg.clientId, client_secret: db.decifrar(cfg.segredo), code_verifier: pend.verificador }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(`o provedor não trocou o código (${umaLinha(j.error_description || j.error || 'HTTP ' + r.status, 200)})`);
      c = await conferirIdToken(j.id_token, cfg, pend.nonce);
    } catch (e) { errou(ip); return falhou(e.message); }
    const email = String(c.email || c.preferred_username || c.upn || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return falhou('o provedor não informou o e-mail');
    if (cfg.provedor === 'google' && c.email_verified !== true) return falhou(`${email}: e-mail não verificado no Google`, email);
    const dominio = email.split('@')[1];
    if (cfg.dominios?.length && !cfg.dominios.includes(dominio)) return falhou(`${email}: domínio fora da lista permitida`, email, `A conta ${email} não é de um domínio liberado para entrar na Sonda.`);
    let u = db.usuarios.find(x => x.email === email);
    if (!u && cfg.criar && cfg.dominios?.length) {
      let login = email.split('@')[0].toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 36) || 'usuario'; if (login.length < 3) login += '_sso';
      const base = login; for (let i = 2; db.usuarios.some(x => x.login === login); i++) login = `${base}${i}`;
      u = { id: randomUUID(), nome: umaLinha(c.name, 80) || email, login, email, papel: 'analista', ativo: true, trocarSenha: false, sso: true, notasVistas: atu.versaoAtual.commit, criadoEm: new Date().toISOString(), ...await db.hashSenha(randomBytes(24).toString('base64url')) };
      db.usuarios.push(u); await db.salvarUsuarios();
      db.auditar(login, 'usuario_criado', `${login} (analista), criado no primeiro login pela conta da empresa (${email})`, ip);
    }
    if (!u) return falhou(`${email}: não é e-mail de nenhum usuário da Sonda`, email, `A conta ${email} não tem acesso à Sonda. Peça a um administrador para cadastrar esse e-mail no seu usuário.`);
    if (!u.ativo) return falhou(`${email}: conta desativada`, u.login, 'Sua conta na Sonda está desativada.');
    // Ainda com a senha provisória: quem entra pela conta da empresa não precisa dela. Ela deixa de valer
    // (não fica uma senha esquecida circulando); se a pessoa quiser senha, o administrador redefine.
    if (u.trocarSenha) { Object.assign(u, await db.hashSenha(randomBytes(24).toString('base64url')), { trocarSenha: false, sso: true }); delete u.senhaProvisoriaEm; await db.salvarUsuarios(); }
    if (u.duasEtapas?.ativo) { // a verificação em duas etapas da Sonda continua valendo
      const t = randomBytes(32).toString('hex');
      etapas.set(t, { usuarioId: u.id, expira: Date.now() + 5 * 60e3, erros: 0 });
      return responder(res, 200, P.telaCodigo({}), { 'set-cookie': [limpar, `${COOKIE_ETAPA}=${t}; HttpOnly; SameSite=Lax; Path=/login; Max-Age=300${HTTPS ? '; Secure' : ''}`] });
    }
    return entrou(res, u, ip, u.login, limpar, `pela conta da empresa (${email})`, true);
  }
  if (caminho === '/login/codigo') {
    if (req.method !== 'POST') return ir(res, '/login');
    const t = new RegExp(`(?:^|;\\s*)${COOKIE_ETAPA}=([a-f0-9]{64})`).exec(req.headers.cookie || '')?.[1];
    const e = t && etapas.get(t); const u = e && e.expira > Date.now() && db.usuarios.find(x => x.id === e.usuarioId);
    if (!u?.ativo || !u.duasEtapas?.ativo) { if (t) etapas.delete(t); return responder(res, 401, P.telaLogin({ erro: 'O tempo para digitar o código acabou. Entre de novo.' })); }
    const f = await lerForm(req);
    if (bloqueado(ip, 'u:' + u.login)) { etapas.delete(t); return responder(res, 429, P.telaLogin({ erro: 'Muitas tentativas. Espere 15 minutos.', login: u.login })); }
    const codigo = String(f.get('codigo') || '').trim().slice(0, 20);
    const de = u.duasEtapas;
    const passo = db.conferirCodigo(db.decifrar(de.segredo), codigo, de.ultimo || 0);
    const resto = passo ? null : db.usarRecuperacao(de.recuperacao, codigo);
    if (!passo && !resto) {
      errou(ip, 'u:' + u.login); db.auditar(u.login, 'login_falhou', 'código de verificação incorreto', ip);
      if (++e.erros >= 5) { etapas.delete(t); return responder(res, 401, P.telaLogin({ erro: 'Código errado muitas vezes. Entre de novo.', login: u.login })); }
      return responder(res, 401, P.telaCodigo({ erro: 'Código incorreto. Confira no app e digite o que está aparecendo agora.' }));
    }
    etapas.delete(t);
    if (passo) de.ultimo = passo;
    else { de.recuperacao = resto; db.auditar(u.login, 'codigo_recuperacao_usado', `Sobraram ${resto.length}`, ip); }
    return entrou(res, u, ip, u.login, `${COOKIE_ETAPA}=; Max-Age=0; Path=/login${HTTPS ? '; Secure' : ''}`, passo ? 'com verificação em duas etapas' : 'com código de recuperação');
  }

  if (caminho === '/api' || caminho.startsWith('/api/')) return api(req, res, url, caminho, ip);
  // Link de relatório compartilhado (sem conta): /r/<token>. Só GET; token guardado como hash.
  const mr = /^\/r\/([A-Za-z0-9_-]{20,64})$/.exec(caminho);
  if (mr || caminho.startsWith('/r/')) {
    const negar = () => responder(res, 404, P.telaErro({}, 404, 'Link inválido ou vencido', 'Peça um link novo a quem enviou.'), { 'cache-control': 'no-store', 'x-robots-tag': 'noindex' });
    if (req.method !== 'GET' || !mr) return negar();
    if (bloqueado(ip)) return responder(res, 429, 'Muitas tentativas. Espere 15 minutos.', { 'content-type': 'text/plain; charset=utf-8' });
    const h = createHash('sha256').update(mr[1]).digest();
    const x = (db.preferencias.compartilhados || []).find(l => timingSafeEqual(Buffer.from(l.hash, 'hex'), h));
    const v = x && new Date(x.expira) > new Date() && db.varreduras.get(x.varreduraId);
    if (!v) { errou(ip); return negar(); }
    x.acessos = (x.acessos || 0) + 1; x.ultimoAcesso = new Date().toISOString(); db.salvarPreferencias();
    db.auditar('link:' + x.id, 'link_aberto', `${v.sistema}: varredura de ${new Date(v.inicio).toLocaleDateString('pt-BR')} (link criado por ${x.por})`, ip);
    return responder(res, 200, P.telaImpressao({}, v, '', { sistema: null, anterior: null, compartilhado: x }), { 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow', 'referrer-policy': 'no-referrer' });
  }

  const s = sessaoDe(req);
  if (!s) return ir(res, '/login');
  const c = { u: s.u, csrf: s.csrf, aviso: AVISOS[url.searchParams.get('ok')], caminho: url.pathname + url.search,
    alertaCertificado: s.u.papel === 'admin' && D?.renovacaoManualPendente() ? D.conf.certificado.validoAte : null };
  let f = null;
  if (req.method === 'POST') {
    f = await lerForm(req, caminho === '/backup/restaurar' && s.u.papel === 'admin');
    const enviado = Buffer.from(f.get('csrf') || ''); const certo = Buffer.from(s.csrf);
    if (enviado.length !== certo.length || !timingSafeEqual(enviado, certo)) return responder(res, 403, P.telaErro(c, 403, 'Requisição inválida.', 'O formulário expirou ou veio de outra página. Recarregue a página e tente de novo.'));
  }

  if (caminho === '/sair' && f) {
    sessoes.delete(s.token); db.auditar(s.u.login, 'sair', '', ip);
    return ir(res, '/login', { 'set-cookie': `${COOKIE}=; Max-Age=0; Path=/${HTTPS ? '; Secure' : ''}` });
  }
  // Fechou a nota de atualização: não mostra de novo para esta pessoa nesta versão.
  if (caminho === '/novidades/visto' && f) {
    s.u.notasVistas = atu.versaoAtual.commit; await db.salvarUsuarios();
    const volta = f.get('volta') || '/';
    return ir(res, /^\/(?![/\\])/.test(volta) ? volta : '/'); // só caminho interno (evita redirecionar para outro site)
  }
  if (caminho === '/conta') {
    if (!f) return responder(res, 200, P.telaConta(c));
    if (!await db.confereSenha(f.get('atual') || '', s.u)) return responder(res, 400, P.telaConta({ ...c, erro: 'Senha atual incorreta.' }));
    if ((f.get('senha') || '').length < 12) return responder(res, 400, P.telaConta({ ...c, erro: 'A nova senha precisa ter pelo menos 12 caracteres.' }));
    if (f.get('senha') !== f.get('senha2')) return responder(res, 400, P.telaConta({ ...c, erro: 'As senhas não conferem.' }));
    if (f.get('senha') === f.get('atual')) return responder(res, 400, P.telaConta({ ...c, erro: 'A nova senha precisa ser diferente da atual.' }));
    Object.assign(s.u, await db.hashSenha(f.get('senha')), { trocarSenha: false });
    await db.salvarUsuarios();
    for (const [t, x] of sessoes) if (x.usuarioId === s.u.id && t !== s.token) sessoes.delete(t); // derruba outras sessões
    db.auditar(s.u.login, 'senha_trocada', '', ip);
    return ir(res, '/?ok=senha');
  }
  if (s.u.trocarSenha) return ir(res, '/conta');
  // Verificação em duas etapas da própria conta: ligar (QR + primeiro código), gerar novos códigos de recuperação, desligar.
  if (caminho === '/conta/duas-etapas') {
    const exigida = !!db.preferencias.exigirDuasEtapas;
    const viva = sessoes.get(s.token);
    const tela = (extra = {}, status = 200) => {
      const de = s.u.duasEtapas;
      if (!de?.ativo) viva.novoSegredo ||= db.novoSegredo();
      const conta = s.u.login; const emissor = db.preferencias.empresa ? `Sonda (${db.preferencias.empresa})` : 'Sonda';
      return responder(res, status, P.telaDuasEtapas({ ...c, ...extra }, { ativo: !!de?.ativo, desde: de?.desde, restantes: de?.recuperacao?.length ?? 0, exigida,
        segredo: de?.ativo ? '' : viva.novoSegredo, qr: de?.ativo ? '' : db.qrSvg(db.enderecoApp({ segredo: viva.novoSegredo, conta, emissor }), 'QR code para o app autenticador') }));
    };
    if (!f) return tela();
    const acao = f.get('acao');
    const senhaOk = async () => db.confereSenha(f.get('senha') || '', s.u);
    if (acao === 'ligar' && !s.u.duasEtapas?.ativo) {
      const passo = db.conferirCodigo(viva.novoSegredo, f.get('codigo'));
      if (!passo) return tela({ erro: 'O código não confere. Confira se o relógio do celular está certo e digite o código que aparece agora no app.' }, 400);
      const r = db.novosCodigosRecuperacao();
      s.u.duasEtapas = { ativo: true, segredo: db.cifrar(viva.novoSegredo), desde: new Date().toISOString(), ultimo: passo, recuperacao: r.hashes };
      delete viva.novoSegredo;
      await db.salvarUsuarios();
      for (const [t, x] of sessoes) if (x.usuarioId === s.u.id && t !== s.token) sessoes.delete(t);
      db.auditar(s.u.login, 'duas_etapas_ligada', '', ip);
      return tela({ codigos: r.codigos, aviso: 'Verificação em duas etapas ligada.' });
    }
    if (acao === 'codigos' && s.u.duasEtapas?.ativo) {
      if (!await senhaOk()) return tela({ erro: 'Senha incorreta.' }, 400);
      const r = db.novosCodigosRecuperacao();
      s.u.duasEtapas.recuperacao = r.hashes; await db.salvarUsuarios();
      db.auditar(s.u.login, 'codigos_recuperacao_gerados', '', ip);
      return tela({ codigos: r.codigos, aviso: 'Códigos novos gerados. Os antigos não valem mais.' });
    }
    if (acao === 'desligar' && s.u.duasEtapas?.ativo) {
      if (exigida) return tela({ erro: 'O administrador exige a verificação em duas etapas para todos. Para trocar de celular, peça para ele desligar a sua e ligue de novo.' }, 400);
      if (!await senhaOk()) return tela({ erro: 'Senha incorreta.' }, 400);
      const de = s.u.duasEtapas;
      const passo = db.conferirCodigo(db.decifrar(de.segredo), f.get('codigo'), de.ultimo || 0);
      if (!passo && !db.usarRecuperacao(de.recuperacao, f.get('codigo'))) return tela({ erro: 'Código incorreto.' }, 400);
      delete s.u.duasEtapas; await db.salvarUsuarios();
      db.auditar(s.u.login, 'duas_etapas_desligada', '', ip);
      return tela({ aviso: 'Verificação em duas etapas desligada.' });
    }
    return ir(res, '/conta/duas-etapas');
  }
  // Exigida pelo administrador: quem ainda não ligou só usa a Sonda depois de ligar.
  if (db.preferencias.exigirDuasEtapas && !s.u.duasEtapas?.ativo) return ir(res, '/conta/duas-etapas');

  // --- Varreduras (qualquer usuário logado) ---
  if (caminho === '/' && !f) return responder(res, 200, P.telaVisaoGeral(c, { sistemas: db.sistemas, lista: lista(), nomes: nomes() }));
  if (caminho === '/executivo' && !f) {
    const dias = Number(url.searchParams.get('dias'));
    return responder(res, 200, P.telaExecutivo(c, P.resumoExecutivo(db.sistemas, lista(), P.PERIODOS.includes(dias) ? dias : 30)));
  }
  const me = /^\/evolucao\/([0-9a-f-]{36})$/.exec(caminho);
  if (me && !f) {
    const sis = db.sistemas.find(x => x.id === me[1]);
    if (!sis) return responder(res, 404, P.telaErro(c, 404, 'Sistema não encontrado.', 'Ele pode ter sido removido. Volte para a visão geral.'));
    return responder(res, 200, P.telaEvolucao(c, sis, lista()));
  }
  if (caminho === '/varreduras' && !f) {
    const situacao = url.searchParams.get('situacao');
    const filtro = { sistema: uuidOuVazio(url.searchParams.get('sistema')), situacao: ['rodando', 'concluída', 'cancelada', 'falhou', 'interrompida'].includes(situacao) ? situacao : '' };
    return responder(res, 200, P.telaVarreduras(c, { lista: lista(), sistemas: db.sistemas, nomes: nomes(), filtro }));
  }
  if (caminho === '/varreduras' && f) {
    const v = iniciarVarredura(c, f, ip);
    if (typeof v !== 'string') return ir(res, '/varreduras/' + v.id);
    return responder(res, 400, P.telaVarreduras({ ...c, erro: v }, { lista: lista(), sistemas: db.sistemas, nomes: nomes(), form: { sistema: f.get('sistema'), caminho: f.get('caminho'), perfil: f.get('perfil') } }));
  }
  // Planilha das falhas (qualquer usuário que vê os relatórios)
  if (caminho === '/falhas.csv' && !f) {
    const q = url.searchParams; const vid = q.get('varredura');
    const varredura = vid ? db.varreduras.get(vid) : null;
    if (vid && !varredura) return responder(res, 404, P.telaErro(c, 404, 'Varredura não encontrada.', 'O relatório pode ter sido excluído.'));
    const filtro = { sistema: q.get('sistema') || '', gravidade: ['crítica', 'alta', 'média', 'baixa'].includes(q.get('gravidade')) ? q.get('gravidade') : 'baixa', situacao: q.get('situacao') === 'todas' ? 'todas' : '' };
    const csv = P.falhasCsv({ sistemas: db.sistemas, lista: lista(), base: db.preferencias.avisos?.endereco || baseDe(req), varredura, filtro });
    const linhas = csv.split('\r\n').length - 2;
    const nomeSis = varredura?.sistema || db.sistemas.find(x => x.id === filtro.sistema)?.nome || '';
    db.auditar(s.u.login, 'falhas_exportadas', `${linhas} ${linhas === 1 ? 'falha' : 'falhas'}${nomeSis ? ` de ${nomeSis}` : ' de todos os sistemas'}${varredura ? ` (varredura de ${new Date(varredura.inicio).toLocaleDateString('pt-BR')})` : ''}${filtro.gravidade !== 'baixa' ? `, a partir de ${filtro.gravidade}` : ''}`, ip);
    const dia = new Date().toLocaleDateString('sv-SE');
    return responder(res, 200, csv, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="sonda-falhas-${dia}.csv"`, 'cache-control': 'no-store' });
  }
  const mv = /^\/varreduras\/([0-9a-f-]{36})(\.json|\/imprimir|\/cancelar|\/excluir|\/tratar|\/retestar|\/chamado|\/conformidade|\/compartilhar|\/compartilhar\/revogar)?$/.exec(caminho);
  const v = mv && db.varreduras.get(mv[1]);
  if (mv && !v) return responder(res, 404, P.telaErro(c, 404, 'Varredura não encontrada.', 'O endereço pode ter sido digitado errado, ou o relatório foi excluído. Exclusões aparecem na auditoria.'));
  if (v) {
    const quem = nomes()[v.usuarioId] || '—';
    // A anterior é a última concluída do mesmo sistema antes desta, para comparar.
    const extra = () => ({
      links: (db.preferencias.compartilhados || []).filter(x => x.varreduraId === v.id),
      sistema: db.sistemas.find(x => x.id === v.sistemaId),
      anterior: lista().find(x => x.sistemaId === v.sistemaId && x.situacao === 'concluída' && x.inicio < v.inicio) || null,
    });
    if (!mv[2] && !f) return responder(res, 200, P.telaRelatorio(c, v, quem, extra()));
    if (mv[2] === '/compartilhar' && f && s.u.papel === 'admin' && v.situacao === 'concluída') {
      const dias = [1, 3, 7, 30].includes(Number(f.get('dias'))) ? Number(f.get('dias')) : 7;
      const lista = (db.preferencias.compartilhados ||= []).filter(x => new Date(x.expira) > new Date());
      if (lista.length >= 100) return responder(res, 400, P.telaRelatorio({ ...c, erro: 'Já há 100 links válidos. Revogue alguns antes de criar outro.' }, v, quem, extra()));
      const token = randomBytes(24).toString('base64url');
      const x = { id: randomUUID(), hash: createHash('sha256').update(token).digest('hex'), varreduraId: v.id, expira: new Date(Date.now() + dias * 864e5).toISOString(), semEvidencia: f.get('evidencia') !== '1', por: s.u.login, criadoEm: new Date().toISOString() };
      db.preferencias.compartilhados = [...lista, x]; await db.salvarPreferencias();
      db.auditar(s.u.login, 'link_criado', `${v.sistema}: varredura de ${new Date(v.inicio).toLocaleDateString('pt-BR')}, vale ${dias} ${dias === 1 ? 'dia' : 'dias'}${x.semEvidencia ? '' : ', com evidências'}`, ip);
      return responder(res, 200, P.telaRelatorio({ ...c, linkNovo: `${baseDe(req)}/r/${token}` }, v, quem, extra()));
    }
    if (mv[2] === '/compartilhar/revogar' && f && s.u.papel === 'admin') {
      const id = url.searchParams.get('link');
      const x = (db.preferencias.compartilhados || []).find(l => l.id === id && l.varreduraId === v.id);
      if (x) { db.preferencias.compartilhados = db.preferencias.compartilhados.filter(l => l !== x); await db.salvarPreferencias(); db.auditar(s.u.login, 'link_revogado', `${v.sistema}: link que valia até ${new Date(x.expira).toLocaleString('pt-BR')}`, ip); }
      return ir(res, `/varreduras/${v.id}?ok=link_revogado`);
    }
    if (mv[2] === '/imprimir' && !f) return responder(res, 200, P.telaImpressao(c, v, quem, extra()));
    if (mv[2] === '/conformidade' && !f) return responder(res, 200, P.telaConformidade(c, v, quem, extra()));
    if (mv[2] === '.json' && !f) {
      return responder(res, 200, JSON.stringify(v, null, 2), { 'content-type': 'application/json; charset=utf-8', 'content-disposition': `attachment; filename="sonda-${v.id}.json"` });
    }
    if (mv[2] === '/cancelar' && f) {
      const ctl = emAndamento.get(v.id);
      if (ctl && (v.usuarioId === s.u.id || s.u.papel === 'admin')) { ctl.abort(); db.auditar(s.u.login, 'varredura_cancelada', v.alvo, ip); }
      return ir(res, `/varreduras/${v.id}?ok=cancelada`);
    }
    // Gestão de falhas: situação de um tipo de falha neste sistema (vale para as próximas varreduras).
    if (mv[2] === '/tratar' && f) {
      const fid = f.get('falha') || ''; const estado = f.get('estado'); const nota = umaLinha(f.get('nota'), 300);
      const achado = v.achados.find(a => a.id === fid);
      if (!v.sistemaId || !achado || !ESTADOS_FALHA.includes(estado) || v.situacao === 'rodando') return ir(res, `/varreduras/${v.id}`);
      const mapa = db.tratamentos[v.sistemaId] ||= {};
      const antes = mapa[fid]?.estado || 'aberta';
      if (estado === 'risco_aceito' && s.u.papel !== 'admin' && antes !== 'risco_aceito') return responder(res, 403, P.telaErro(c, 403, 'Só administradores aceitam risco.', 'Aceitar um risco é uma decisão da gestão. Marque como Em correção ou peça a um administrador.'));
      if (['risco_aceito', 'falso_positivo'].includes(estado) && !nota) {
        return responder(res, 400, P.telaRelatorio({ ...c, erro: `Para marcar como ${NOME_ESTADO[estado]}, escreva o motivo no campo ao lado.` }, v, nomes()[v.usuarioId] || '—', extra()));
      }
      if (estado === 'aberta') delete mapa[fid]; else mapa[fid] = { estado, nota, por: s.u.login, nome: s.u.nome, em: new Date().toISOString(), ...(mapa[fid]?.chamado && { chamado: mapa[fid].chamado }) };
      if (!Object.keys(mapa).length) delete db.tratamentos[v.sistemaId];
      await db.salvarTratamentos();
      const titulo = achado.info?.titulo || CATALOGO[fid]?.titulo || fid;
      db.auditar(s.u.login, 'falha_tratada', `${v.sistema}: ${titulo} (${NOME_ESTADO[antes]} → ${NOME_ESTADO[estado]})${nota ? ': ' + nota : ''}`, ip);
      return ir(res, `/varreduras/${v.id}?ok=tratada#f-${String(fid).toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`);
    }
    // Abre um chamado no Jira, GLPI ou Azure DevOps com o risco, a correção e os locais da falha.
    if (v.enxugada && ['/chamado', '/retestar'].includes(mv[2]) && f) return ir(res, `/varreduras/${v.id}`);
    if (mv[2] === '/chamado' && f) {
      const fid = f.get('falha') || ''; const itens = v.achados.filter(a => a.id === fid);
      const destino = destinoFalha(v, fid);
      if (!itens.length || !v.sistemaId || v.situacao !== 'concluída') return ir(res, `/varreduras/${v.id}`);
      const voltar = (erro, status) => responder(res, status, P.telaRelatorio({ ...c, erro }, v, nomes()[v.usuarioId] || '—', extra()));
      if (!(CH && cfgChamados())) return voltar('Nenhum sistema de chamados configurado. Um administrador configura em Chamados.', 409);
      const h = req.headers.host || '';
      const base = db.preferencias.avisos?.endereco || (/^[a-z0-9.-]{1,253}(:\d{1,5})?$/i.test(h) ? `${servidor.setSecureContext ? 'https' : 'http'}://${h}` : '');
      try {
        const r = await abrirChamadoDaFalha(v, fid, { login: s.u.login, nome: s.u.nome }, ip, base);
        return ir(res, r ? destino.replace('#', '?ok=chamado#') : destino);
      } catch (e) { return voltar(`Não consegui abrir o chamado: ${e.message}`, 502); }
    }
    // Testar de novo só uma falha (depois de corrigir): refaz a checagem nos locais onde ela apareceu.
    if (mv[2] === '/retestar' && f) {
      const fid = f.get('falha') || ''; const itens = v.achados.filter(a => a.id === fid);
      const sis = db.sistemas.find(x => x.id === v.sistemaId);
      const voltar = (extraC, status) => responder(res, status, P.telaRelatorio({ ...c, ...extraC }, v, nomes()[v.usuarioId] || '—', extra()));
      if (!itens.length || v.situacao !== 'concluída') return ir(res, `/varreduras/${v.id}`);
      if (!sis) return voltar({ erro: 'O sistema desta varredura não está mais cadastrado.' }, 409);
      if (P.impedimento(sis)) return voltar({ erro: P.impedimento(sis) }, 409);
      if (retestando.has(v.id + fid)) return voltar({ erro: 'Esta falha já está sendo testada de novo. Aguarde um pouco e recarregue.' }, 409);
      if (retestando.size >= 3) return voltar({ erro: 'Já há 3 testes de falha rodando. Aguarde um pouco.' }, 409);
      retestando.add(v.id + fid);
      const em = new Date().toISOString();
      let resultado;
      try {
        const r = await varrer({ alvo: sis.url, base: sis.url, login: sis.login ? loginDe(sis) : null, inseguro: !!sis.inseguro, testarPost: true, testarForca: ['forca_bruta', 'enumeracao_login'].includes(fid), reteste: { id: fid, itens }, sinal: AbortSignal.timeout(150000) });
        resultado = r.sessao && !r.sessao.ok ? { em, por: s.u.login, nome: s.u.nome, erro: `não consegui entrar no sistema (${r.sessao.detalhe})` }
          : { em, por: s.u.login, nome: s.u.nome, continua: r.achados.length > 0, locais: r.achados.length };
      } catch (e) {
        resultado = { em, por: s.u.login, nome: s.u.nome, erro: e.name === 'TimeoutError' ? 'passou de 2,5 minutos' : e.message.slice(0, 200) };
      } finally { retestando.delete(v.id + fid); }
      (v.retestes ||= {})[fid] = resultado;
      await db.salvarVarredura(v);
      if (!resultado.erro && !resultado.continua) await comentarSumiu(v, fid, `no teste de novo feito por ${s.u.nome} em ${new Date(em).toLocaleString('pt-BR')}`);
      const titulo = itens[0].info?.titulo || CATALOGO[fid]?.titulo || fid;
      db.auditar(s.u.login, 'falha_retestada', `${v.sistema}: ${titulo}: ${resultado.erro ? 'erro: ' + resultado.erro : resultado.continua ? 'continua' : 'não apareceu mais'}`, ip);
      return ir(res, `/varreduras/${v.id}?ok=retestada#f-${String(fid).toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`);
    }
    if (mv[2] === '/excluir' && f && s.u.papel === 'admin' && !emAndamento.has(v.id)) {
      await db.excluirVarredura(v.id); db.auditar(s.u.login, 'varredura_excluida', v.alvo, ip);
      return ir(res, '/varreduras?ok=excluida');
    }
  }

  // --- Daqui para baixo, só administrador ---
  const admin = ['/sistemas', '/usuarios', '/auditoria', '/atualizacoes', '/configuracoes', '/endereco', '/avisos', '/chamados', '/backup', '/integracoes'].some(p => caminho === p || caminho.startsWith(p + '/'));
  if (admin && s.u.papel !== 'admin') return responder(res, 403, P.telaErro(c, 403, 'Só administradores acessam esta página.', 'Sua conta é de analista. Se você precisa deste acesso, fale com um administrador da Sonda.'));

  // --- Sistemas: o escopo do que pode ser testado ---
  c.navegadorServidor = acharNavegador();
  if (caminho === '/sistemas/novo' && !f) {
    const sugerido = urlSistema(url.searchParams.get('url') || '');
    return responder(res, 200, P.telaSistemaForm(c, sugerido ? { url: sugerido, nome: umaLinha(url.searchParams.get('nome'), 80) } : {}));
  }
  if (caminho === '/sistemas/descobrir') {
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaDescoberta({ ...c, ...extra }, { d: db.preferencias.descoberta || {}, rodando: descobrindo, sugerido: dominioSugerido(), cadastrado: hostCadastrado }));
    if (!f) return tela();
    const dominio = String(f.get('dominio') || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '').replace(/^\*\./, '');
    if (!DOMINIO_OK.test(dominio)) return tela({ erro: 'Domínio inválido. Use algo como empresa.com.br.', form: { dominio, avisar: f.get('avisar') } }, 400);
    db.preferencias.descoberta = { ...(db.preferencias.descoberta?.dominio === dominio ? db.preferencias.descoberta : {}), dominio, avisar: f.get('avisar') === '1' };
    await db.salvarPreferencias();
    if (f.get('salvar') !== '1') descobrir(dominio, s.u.login, ip).catch(e => console.error('Descoberta:', e.message));
    return ir(res, '/sistemas/descobrir');
  }
  const ms = /^\/sistemas(?:\/([0-9a-f-]{36}))?(?:\/(remover|testar))?$/.exec(caminho);
  if (ms) {
    const atual = ms[1] && db.sistemas.find(x => x.id === ms[1]);
    if (ms[1] && !atual) return ir(res, '/sistemas');
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaSistemas({ ...c, ...extra }, db.sistemas, nomes(), lista()));
    if (!f) return atual ? responder(res, 200, P.telaSistemaForm(c, atual)) : tela();
    if (ms[2] === 'remover') {
      db.sistemas.splice(db.sistemas.indexOf(atual), 1); await db.salvarSistemas();
      db.auditar(s.u.login, 'sistema_remove', `${atual.nome} (${atual.url})`, ip);
      return ir(res, '/sistemas?ok=removido');
    }
    if (ms[2] === 'testar') {
      if (!atual.login) return tela({ erro: 'Este sistema não tem login automático.' });
      const r = await varrer({ alvo: atual.url, base: atual.url, login: loginDe(atual), inseguro: !!atual.inseguro, soLogin: true }).catch(e => ({ sessao: { ok: false, detalhe: e.message } }));
      let r2 = null;
      if (r.sessao.ok && atual.login2) r2 = await varrer({ alvo: atual.url, base: atual.url, login: { url: atual.login.url, ...loginDe2(atual) }, inseguro: !!atual.inseguro, soLogin: true }).catch(e => ({ sessao: { ok: false, detalhe: e.message } }));
      db.auditar(s.u.login, 'login_testado', `${atual.nome}: ${r.sessao.ok ? 'ok' : 'falhou'}${r2 ? `; usuário comum: ${r2.sessao.ok ? 'ok' : 'falhou'}` : ''}`, ip);
      if (!r.sessao.ok) return tela({ erro: `${atual.nome}: ${r.sessao.detalhe}` });
      if (r2 && !r2.sessao.ok) return tela({ erro: `${atual.nome}: o usuário principal entrou, mas o usuário comum não: ${r2.sessao.detalhe}` });
      return tela({ aviso: `${atual.nome}: ${r.sessao.detalhe}${r2 ? ` Usuário comum: ${r2.sessao.detalhe}` : ''}` });
    }
    // criar ou salvar
    const url = urlSistema(f.get('url')); const nome = (f.get('nome') || '').trim().slice(0, 80);
    const loginUrl = (f.get('loginUrl') || '').trim();
    const freq = f.get('agendaFreq') || '';
    const diaAgenda = freq === 'semanal' ? Number(f.get('agendaDiaSemana')) : freq === 'mensal' ? Number(f.get('agendaDiaMes')) : undefined;
    const agendaForm = freq ? { freq, hora: f.get('agendaHora') || '', dia: diaAgenda, max: Number(f.get('agendaMax') || 80), post: f.get('agendaPost') === '1' } : null;
    const respNome = umaLinha(f.get('responsavelNome'), 80);
    const respEmails = umaLinha(f.get('responsavelEmails'), 500).split(/[,;\s]+/).filter(Boolean);
    const rascunho = { ...atual, responsavel: respNome || respEmails.length ? { nome: respNome, emails: respEmails, ultimo: atual?.responsavel?.ultimo } : null, nome, url: f.get('url'), obs: f.get('obs'), inseguro: f.get('inseguro') === '1', login: loginUrl ? { url: loginUrl, usuario: f.get('loginUsuario'), totp: atual?.login?.totp, navegador: f.get('loginNavegador') === '1' } : null, login2: f.get('login2Usuario') ? { usuario: f.get('login2Usuario') } : null, agenda: agendaForm, openapi: f.get('openapi'), navegador: f.get('navegador') === '1', perfil: PERFIS[f.get('perfil')] ? f.get('perfil') : 'padrao' };
    const erro = m => responder(res, 400, P.telaSistemaForm({ ...c, erro: m }, rascunho));
    if (!nome) return erro('Dê um nome ao sistema.');
    if (!url) return erro('Endereço inválido. Use algo como https://homologacao.empresa.com.br/portal');
    if (db.sistemas.some(x => x.url === url && x.id !== atual?.id)) return erro('Já existe um sistema com esse endereço.');
    let responsavel = null;
    if (respNome || respEmails.length) {
      if (!respEmails.length) return erro('Informe o e-mail do responsável, ou apague o nome.');
      if (respEmails.length > 5) return erro('Informe no máximo 5 e-mails de responsável.');
      const ruim = respEmails.find(e => !(A ? A.emailValido(e) : /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e))); if (ruim) return erro(`E-mail do responsável inválido: ${ruim}`);
      const mesmos = atual?.responsavel && atual.responsavel.emails.join() === respEmails.join();
      responsavel = { nome: respNome, emails: [...new Set(respEmails)], ...(mesmos && atual.responsavel.ultimo ? { ultimo: atual.responsavel.ultimo } : {}) };
    }
    const HORA = /^([01]\d|2[0-3]):[0-5]\d$/;
    let openapi = null;
    if ((f.get('openapi') || '').trim()) {
      let u = null; try { u = new URL(f.get('openapi').trim()); } catch { /* inválido */ }
      if (!u || !/^https?:$/.test(u.protocol) || u.username || u.password || u.origin !== new URL(url).origin) return erro('A especificação da API precisa ser um endereço http(s) do mesmo site do sistema.');
      u.hash = ''; openapi = u.href;
    }
    const bDe = f.get('bloqueioDe') || ''; const bAte = f.get('bloqueioAte') || '';
    let bloqueio = null;
    rascunho.bloqueio = bDe || bAte ? { de: bDe, ate: bAte } : null;
    if (bDe || bAte) {
      if (!HORA.test(bDe) || !HORA.test(bAte)) return erro('Informe o começo e o fim do horário proibido, como 08:00 e 18:00, ou deixe os dois em branco.');
      if (bDe === bAte) return erro('O horário proibido precisa terminar numa hora diferente da que começa.');
      bloqueio = { de: bDe, ate: bAte };
    }
    // Janela de manutenção: datas no fuso do servidor (o mesmo do horário proibido e da agenda).
    let manutencao = null;
    const mDe = (f.get('manutencaoDe') || '').trim(); const mAte = (f.get('manutencaoAte') || '').trim(); const mMotivo = umaLinha(f.get('manutencaoMotivo'), 120);
    rascunho.manutencao = mDe || mAte ? { de: mDe, ate: mAte, motivo: mMotivo } : null;
    if (mAte || mDe) {
      const DATA = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/;
      if (!DATA.test(mAte) || (mDe && !DATA.test(mDe))) return erro('Informe quando a janela de manutenção termina (data e hora), ou deixe as duas datas em branco.');
      const agora = new Date(); const de = mDe ? new Date(mDe) : agora; const ate = new Date(mAte);
      if (ate <= de) return erro('A janela de manutenção precisa terminar depois de começar.');
      if (ate - de > 30 * 864e5) return erro('A janela de manutenção pode ter no máximo 30 dias. Para tirar o sistema de vez, remova o cadastro.');
      if (ate > agora) manutencao = { de: de.toISOString(), ate: ate.toISOString(), ...(mMotivo && { motivo: mMotivo }) };
    }
    let agenda = null;
    if (agendaForm) {
      if (!['diaria', 'semanal', 'mensal'].includes(freq)) return erro('Escolha de quanto em quanto tempo a varredura se repete.');
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(agendaForm.hora)) return erro('Informe o horário da varredura agendada, como 02:00.');
      if (freq === 'semanal' && !(Number.isInteger(diaAgenda) && diaAgenda >= 0 && diaAgenda <= 6)) return erro('Escolha o dia da semana.');
      if (freq === 'mensal' && !(Number.isInteger(diaAgenda) && diaAgenda >= 1 && diaAgenda <= 28)) return erro('O dia do mês precisa ser de 1 a 28.');
      if (!Number.isInteger(agendaForm.max) || agendaForm.max < 1 || agendaForm.max > 500) return erro('Páginas da varredura agendada: de 1 a 500.');
      agenda = { freq, hora: agendaForm.hora, ...(diaAgenda !== undefined ? { dia: diaAgenda } : {}), max: agendaForm.max, post: agendaForm.post };
      const [ah, am] = agenda.hora.split(':').map(Number);
      if (bloqueio && P.bloqueadoEm({ bloqueio }, new Date(2000, 0, 1, ah, am))) return erro(`O horário da agenda (${agenda.hora}) cai dentro do horário proibido (${bloqueio.de} às ${bloqueio.ate}). Escolha outro.`);
      // Mesmo horário: continua de onde estava. Horário novo: conta a partir de agora (não dispara na hora de salvar).
      const ant = atual?.agenda;
      const mesma = ant && ant.freq === agenda.freq && ant.hora === agenda.hora && ant.dia === agenda.dia;
      Object.assign(agenda, mesma ? { desde: ant.desde, ...(ant.ultima ? { ultima: ant.ultima } : {}) } : { desde: new Date().toISOString() });
    }
    let login = null;
    if (loginUrl) {
      const lu = urlSistema(loginUrl); const usuario = (f.get('loginUsuario') || '').trim().slice(0, 120);
      const senha = f.get('loginSenha') || '';
      if (!lu || new URL(lu).origin !== new URL(url).origin) return erro('A página de login precisa ser do mesmo endereço do sistema.');
      if (!usuario) return erro('Informe o usuário de teste do login automático.');
      if (!senha && !atual?.login) return erro('Informe a senha do usuário de teste.');
      const totpTexto = (f.get('loginTotp') || '').trim(); const totp = totpTexto ? segredoTotp(totpTexto) : null;
      if (totpTexto && !totp) return erro('Segredo do código de verificação inválido. Cole a chave que o sistema mostra ao lado do QR code (letras A-Z e números 2-7) ou o endereço otpauth://.');
      login = { url: lu, usuario, senha: senha ? db.cifrar(senha) : atual.login.senha,
        ...(totp ? { totp: db.cifrar(totp) } : f.get('loginTotpTirar') !== '1' && atual?.login?.totp ? { totp: atual.login.totp } : {}),
        ...(f.get('loginNavegador') === '1' && { navegador: true }) };
    }
    let login2 = null;
    const usuario2 = (f.get('login2Usuario') || '').trim().slice(0, 120); const senha2 = f.get('login2Senha') || '';
    if (usuario2) {
      if (!login) return erro('O segundo usuário usa a mesma página de login: preencha o login automático primeiro.');
      if (usuario2.toLowerCase() === login.usuario.toLowerCase()) return erro('O segundo usuário precisa ser outro, com menos permissões que o principal.');
      const senhaAntiga = atual?.login2?.usuario === usuario2 ? atual.login2.senha : null;
      if (!senha2 && !senhaAntiga) return erro('Informe a senha do segundo usuário.');
      login2 = { usuario: usuario2, senha: senha2 ? db.cifrar(senha2) : senhaAntiga };
    }
    const dados = { nome, url, obs: (f.get('obs') || '').trim().slice(0, 120), responsavel, inseguro: f.get('inseguro') === '1', login, login2, agenda, bloqueio, manutencao, openapi, navegador: f.get('navegador') === '1', perfil: PERFIS[f.get('perfil')] && f.get('perfil') !== 'padrao' ? f.get('perfil') : undefined };
    if (atual) Object.assign(atual, dados);
    else db.sistemas.push({ id: randomUUID(), ...dados, criadoPor: s.u.id, criadoEm: new Date().toISOString() });
    await db.salvarSistemas();
    db.auditar(s.u.login, atual ? 'sistema_alterado' : 'sistema_add', `${nome} (${url})${login ? ` com login automático${login.navegador ? ' pelo navegador' : ''}${login.totp ? ' e código de verificação' : ''}` : ''}${login2 ? ' e usuário comum' : ''}${responsavel ? `, responsável ${responsavel.emails.join(' ')}` : ''}${agenda ? `, agendada ${P.descricaoAgenda(agenda)}` : ''}${manutencao ? `, manutenção até ${P.fimManutencao(manutencao)}${manutencao.motivo ? ` (${manutencao.motivo})` : ''}` : ''}`, ip);
    return ir(res, '/sistemas?ok=sistema');
  }

  // --- Atualizações pelo GitHub ---
  if (caminho.startsWith('/atualizacoes')) {
    const tela = async (extra = {}, status = 200) => responder(res, status, P.telaAtualizacoes({ ...c, ...extra }, {
      estado: atu.estado, config: atu.configuracao(), rodando: emAndamento.size, inicializador: atu.rodandoComInicializador(),
      historico: (await db.lerAuditoria(50000)).filter(r => r.acao === 'atualizacao_aplicada').slice(0, 8), usuarios: db.usuarios,
      base: atu.estadoBase, baseAutomatica: !db.preferencias.baseFalhas?.desligada, pastaDados: db.DIR,
    }));
    if (caminho === '/atualizacoes/base' && f) {
      if (!atu.estadoBase.rodando) { atu.atualizarBase(); db.auditar(s.u.login, 'base_falhas', 'pedido pela tela', ip); }
      return tela({ aviso: 'Baixando a base de falhas. Leva cerca de um minuto; esta página se atualiza sozinha.' });
    }
    if (caminho === '/atualizacoes/base-automatica' && f) {
      const desligada = !db.preferencias.baseFalhas?.desligada;
      db.preferencias.baseFalhas = { ...db.preferencias.baseFalhas, desligada }; await db.salvarPreferencias();
      db.auditar(s.u.login, 'base_falhas_config', desligada ? 'desligou a atualização automática' : 'ligou a atualização automática', ip);
      return tela({ aviso: desligada ? 'Atualização automática da base desligada.' : 'Atualização automática da base ligada.' });
    }
    if (caminho === '/atualizacoes' && !f) return tela();
    if (caminho === '/atualizacoes/verificar' && f) { await atu.verificar(); return tela({ aviso: atu.estado.erro ? '' : atu.temNovidade() ? 'Há uma versão nova.' : 'Está na versão mais nova.' }); }
    if (caminho === '/atualizacoes/config' && f) {
      const repo = (f.get('repo') || '').trim(); const ramo = (f.get('ramo') || '').trim();
      if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) || !/^[\w./-]{1,100}$/.test(ramo)) return tela({ erro: 'Repositório (dono/nome) ou ramo inválido.' }, 400);
      const token = (f.get('token') || '').trim();
      await atu.configurar({ repo, ramo, token: token === 'remover' ? '' : token || undefined });
      db.auditar(s.u.login, 'atualizacao_config', `${repo}@${ramo}${token ? (token === 'remover' ? ' (token removido)' : ' (token novo)') : ''}`, ip);
      await atu.verificar();
      return tela({ aviso: 'Configuração salva.' });
    }
    if (caminho === '/atualizacoes/aplicar' && f) {
      if (emAndamento.size) return tela({ erro: 'Há varreduras rodando. Espere terminar para atualizar.' }, 409);
      let sha;
      try { sha = await atu.aplicar(); } catch (e) { return tela({ erro: 'Não foi possível atualizar: ' + e.message }, 500); }
      const nomeVersao = (numero, commit) => numero ? `${numero} (${commit})` : commit;
      db.auditar(s.u.login, 'atualizacao_aplicada', `${nomeVersao(atu.versaoAtual.numero, atu.versaoAtual.commit?.slice(0, 7) || 'desenvolvimento')} → ${nomeVersao(atu.estado.ultimo?.sha === sha && atu.estado.ultimo.numero, sha.slice(0, 7))}`, ip);
      responder(res, 200, P.telaAtualizando(c, sha));
      if (atu.rodandoComInicializador()) setTimeout(() => process.exit(REINICIAR), 300); // o iniciar.js sobe a versão nova
      return;
    }
  }

  if (caminho === '/usuarios/conta-empresa') {
    const retorno = baseDe(req) + '/login/empresa/retorno';
    const ant = db.preferencias.sso || {};
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaContaEmpresa({ ...c, ...extra }, { x: db.preferencias.sso || {}, retorno: ant.ativo && ant.retorno ? ant.retorno : retorno }));
    if (!f) return tela();
    const form = Object.fromEntries(['ativo', 'provedor', 'tenant', 'emissor', 'clientId', 'dominios', 'criar'].map(k => [k, umaLinha(f.get(k), 300)]));
    const erro = m => tela({ erro: m, form }, 400);
    const provedor = ['microsoft', 'google', 'oidc'].includes(form.provedor) ? form.provedor : 'microsoft';
    const dominios = [...new Set(form.dominios.toLowerCase().split(/[,;\s]+/).map(d => d.replace(/^@/, '')).filter(Boolean))];
    if (dominios.some(d => !DOMINIO_OK.test(d))) return erro('Domínio de e-mail inválido. Use algo como empresa.com.br.');
    if (form.criar === '1' && !dominios.length) return erro('Para criar usuários sozinho, informe os domínios de e-mail permitidos.');
    let emissor = '';
    if (provedor === 'microsoft') {
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(form.tenant) && !/^[a-z0-9-]+\.onmicrosoft\.com$|^[a-z0-9.-]+\.[a-z]{2,}$/i.test(form.tenant) || /^(common|organizations|consumers)$/i.test(form.tenant)) return erro('Informe o ID do locatário (tenant) da Microsoft, como 00000000-0000-0000-0000-000000000000. "common" não serve: deixaria entrar qualquer conta Microsoft.');
      emissor = EMISSORES.microsoft(form.tenant.toLowerCase());
    } else if (provedor === 'google') emissor = EMISSORES.google();
    else {
      let u; try { u = new URL(form.emissor); } catch { /* inválido */ }
      if (!u || u.protocol !== 'https:' && !(process.env.SONDA_SSO_HTTP === '1' && u.protocol === 'http:')) return erro('O emissor precisa ser um endereço https://.');
      emissor = form.emissor.replace(/\/$/, '');
    }
    const segredo = f.get('segredo') || '';
    const mesmoApp = ant.emissor === emissor && ant.clientId === form.clientId;
    if (form.ativo === '1') {
      if (!form.clientId) return erro('Informe o Client ID do aplicativo registrado no provedor.');
      if (!segredo && !(mesmoApp && ant.segredo)) return erro('Informe o client secret.');
      try { const o = await oidc(emissor, true); if (!o.conf.authorization_endpoint || !o.conf.token_endpoint) throw new Error('a configuração do provedor está incompleta'); }
      catch (e) { return erro(`Não consegui ler a configuração do provedor em ${emissor}: ${e.message}.`); }
    }
    db.preferencias.sso = { ativo: form.ativo === '1', provedor, emissor, clientId: form.clientId, segredo: segredo ? db.cifrar(segredo) : mesmoApp ? ant.segredo : undefined, dominios, criar: form.criar === '1', retorno };
    await db.salvarPreferencias();
    db.auditar(s.u.login, 'sso_configurado', `${form.ativo === '1' ? 'ligado' : 'desligado'}: ${emissor}${dominios.length ? ` (${dominios.join(', ')})` : ''}${form.criar === '1' ? ', cria analistas' : ''}`, ip);
    return tela({ aviso: form.ativo === '1' ? 'Configuração conferida e salva.' : 'Login pela conta da empresa desligado.' });
  }
  if (caminho === '/usuarios') {
    if (!f) return responder(res, 200, P.telaUsuarios(c, db.usuarios));
    const login = (f.get('login') || '').trim().toLowerCase(); const nome = (f.get('nome') || '').trim().slice(0, 80);
    const papel = f.get('papel') === 'admin' ? 'admin' : 'analista';
    const email = (f.get('email') || '').trim().toLowerCase();
    const erro = m => responder(res, 400, P.telaUsuarios({ ...c, erro: m, nome, login: f.get('login'), papel, email }, db.usuarios));
    if (!nome || !LOGIN_OK.test(login)) return erro('Preencha nome e um usuário com 3 a 40 letras, números, ponto, hífen ou sublinhado.');
    if (db.usuarios.some(u => u.login === login)) return erro('Já existe um usuário com esse login.');
    if (email && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 200)) return erro('E-mail inválido.');
    if (email && db.usuarios.some(u => u.email === email)) return erro('Já existe um usuário com esse e-mail.');
    const senha = senhaProvisoria();
    db.usuarios.push({ id: randomUUID(), nome, login, ...(email && { email }), papel, ativo: true, trocarSenha: true, notasVistas: atu.versaoAtual.commit, criadoEm: new Date().toISOString(), ...await db.hashSenha(senha) });
    await db.salvarUsuarios(); db.auditar(s.u.login, 'usuario_criado', `${login} (${papel})`, ip);
    return responder(res, 200, P.telaUsuarios(c, db.usuarios, { login, senha }));
  }
  const mu = /^\/usuarios\/([0-9a-f-]{36})\/(papel|senha|ativo|duasetapas|email)$/.exec(caminho);
  if (mu && f) {
    const alvo = db.usuarios.find(u => u.id === mu[1]);
    if (!alvo || alvo.id === s.u.id && mu[2] !== 'email') return ir(res, '/usuarios');
    const outrosAdmins = db.usuarios.filter(u => u.papel === 'admin' && u.ativo && u.id !== alvo.id).length;
    if (mu[2] === 'senha') {
      const senha = senhaProvisoria();
      Object.assign(alvo, await db.hashSenha(senha), { trocarSenha: true, senhaProvisoriaEm: new Date().toISOString() });
      for (const [t, x] of sessoes) if (x.usuarioId === alvo.id) sessoes.delete(t);
      await db.salvarUsuarios(); db.auditar(s.u.login, 'senha_redefinida', alvo.login, ip);
      return responder(res, 200, P.telaUsuarios(c, db.usuarios, { login: alvo.login, senha }));
    }
    if (mu[2] === 'email') {
      const email = (f.get('email') || '').trim().toLowerCase();
      if (email && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 200)) return responder(res, 400, P.telaUsuarios({ ...c, erro: 'E-mail inválido.' }, db.usuarios));
      if (email && db.usuarios.some(u => u.email === email && u.id !== alvo.id)) return responder(res, 400, P.telaUsuarios({ ...c, erro: 'Já existe um usuário com esse e-mail.' }, db.usuarios));
      if (email) alvo.email = email; else delete alvo.email;
      await db.salvarUsuarios(); db.auditar(s.u.login, 'usuario_alterado', `${alvo.login}: e-mail ${email || 'apagado'}`, ip);
      return ir(res, '/usuarios?ok=alterado');
    }
    if (mu[2] === 'duasetapas') {
      delete alvo.duasEtapas;
      for (const [t, x] of sessoes) if (x.usuarioId === alvo.id) sessoes.delete(t);
      await db.salvarUsuarios(); db.auditar(s.u.login, 'duas_etapas_redefinida', alvo.login, ip);
      return ir(res, '/usuarios?ok=alterado');
    }
    if (mu[2] === 'papel') {
      if (alvo.papel === 'admin' && !outrosAdmins) return responder(res, 400, P.telaUsuarios({ ...c, erro: 'Precisa sobrar pelo menos um administrador ativo.' }, db.usuarios));
      alvo.papel = alvo.papel === 'admin' ? 'analista' : 'admin';
    }
    if (mu[2] === 'ativo') {
      if (alvo.ativo && alvo.papel === 'admin' && !outrosAdmins) return responder(res, 400, P.telaUsuarios({ ...c, erro: 'Precisa sobrar pelo menos um administrador ativo.' }, db.usuarios));
      alvo.ativo = !alvo.ativo;
    }
    await db.salvarUsuarios(); db.auditar(s.u.login, 'usuario_alterado', `${alvo.login}: ${mu[2] === 'papel' ? 'papel ' + alvo.papel : alvo.ativo ? 'reativado' : 'desativado'}`, ip);
    return ir(res, '/usuarios?ok=alterado');
  }

  // --- Endereço e HTTPS: nome no DNS e certificado ---
  if (caminho.startsWith('/endereco')) {
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaEndereco({ ...c, ...extra }, {
      D, porta: db.config.porta, https: !!servidor.setSecureContext, ips: D ? D.ipsDaMaquina() : [], conferencia: extra.conferencia, linux: process.platform === 'linux',
      portaFalhou: (() => { try { return JSON.parse(readFileSync(join(db.DIR, 'porta-falhou.json'), 'utf8')); } catch { return null; } })(),
      soCloudflare: !!db.config.soCloudflare, viaCloudflare: daCloudflare(enderecoDireto(req)) || LOCAL(enderecoDireto(req)),
    }));
    if (caminho === '/endereco/so-cloudflare' && f) {
      const ligar = f.get('ligar') === '1';
      // Só liga quem está chegando pela Cloudflare (ou pelo próprio servidor): assim ninguém se tranca do lado de fora.
      if (ligar && !daCloudflare(enderecoDireto(req)) && !LOCAL(enderecoDireto(req))) return tela({ erro: 'Abra a Sonda pelo nome que passa pela Cloudflare para ligar isto.' }, 409);
      await gravarConfig({ soCloudflare: ligar || undefined });
      db.auditar(s.u.login, 'so_cloudflare', ligar ? 'ligado' : 'desligado', ip);
      return tela({ aviso: ligar ? 'Pronto: a Sonda agora só aceita conexões que venham da Cloudflare.' : 'Desligado: a Sonda volta a aceitar acesso direto.' });
    }
    if (!D) return tela();
    if (caminho === '/endereco' && !f) return tela();
    try {
      if (caminho === '/endereco' && f) {
        const dados = lerEndereco(f);
        if (typeof dados === 'string') return tela({ erro: dados, form: Object.fromEntries(f) }, 400);
        await D.configurar(dados);
        db.auditar(s.u.login, 'endereco_configurado', `${dados.nome} · DNS: ${dados.dnsTipo} · certificado: ${dados.certTipo}`, ip);
        D.aplicarTudo(s.u.login);
        return ir(res, '/endereco?ok=endereco');
      }
      if (caminho === '/endereco/conferir' && f) return tela({ conferencia: await D.conferir() });
      if (caminho === '/endereco/certificado' && f) { D.gerarCertificado(s.u.login); return ir(res, '/endereco'); }
      if (caminho === '/endereco/continuar' && f) { D.continuarGratuito(s.u.login); return ir(res, '/endereco?ok=continuando'); }
      if (caminho === '/endereco/cancelar' && f) { D.cancelarManual(); return ir(res, '/endereco'); }
      // Porta: testa antes de trocar; reinicia na nova e manda o navegador para lá.
      if (caminho === '/endereco/porta' && f) {
        const nova = Number(f.get('porta'));
        if (!Number.isInteger(nova) || nova < 1 || nova > 65535) return tela({ erro: 'Porta inválida. Use um número de 1 a 65535, como 443.' }, 400);
        if (nova === db.config.porta) return tela({ erro: `A Sonda já está na porta ${nova}.` }, 400);
        if (emAndamento.size) return tela({ erro: 'Há varreduras rodando. Espere terminar para mudar a porta.' }, 409);
        if (!atu.rodandoComInicializador()) return tela({ erro: 'A Sonda não está rodando como serviço (iniciar.js): mude "porta" no config.json e reinicie à mão.' }, 409);
        const problema = await testarPorta(nova);
        if (problema === 'EADDRINUSE') return tela({ erro: `A porta ${nova} já está em uso por outro programa nesta máquina${nova === 443 ? ' (no Windows, costuma ser o IIS ou outro site)' : ''}. Libere a porta ou escolha outra.` }, 409);
        if (problema === 'EACCES') return tela({ erro: `Sem permissão para abrir a porta ${nova}. ${process.platform === 'linux' ? 'No Linux, portas abaixo de 1024 precisam de uma permissão no serviço: rode uma vez, no servidor, "sudo ./instalar-linux.sh" na pasta da Sonda (versão 1.6.0 ou mais nova) e tente de novo.' : 'Confira se outro programa bloqueia essa porta.'}` }, 409);
        if (problema) return tela({ erro: `Não consegui abrir a porta ${nova} (${problema}).` }, 409);
        const antiga = db.config.porta;
        await gravarConfig({ porta: nova, portaAnterior: antiga });
        await unlink(join(db.DIR, 'porta-falhou.json')).catch(() => {});
        db.auditar(s.u.login, 'porta_alterada', `${antiga} → ${nova}`, ip);
        const host = /^[a-z0-9.-]{1,253}$/i.test((req.headers.host || '').replace(/:\d+$/, '')) ? req.headers.host.replace(/:\d+$/, '') : (D.conf.nome || 'localhost');
        const destino = `${servidor.setSecureContext ? 'https' : 'http'}://${host}${nova === (servidor.setSecureContext ? 443 : 80) ? '' : ':' + nova}/endereco`;
        responder(res, 200, P.telaMudandoPorta(c, { nova, antiga, destino, linux: process.platform === 'linux' }));
        setTimeout(() => process.exit(REINICIAR), 800);
        return;
      }
    } catch (e) { return tela({ erro: e.message }, 409); }
  }

  if (caminho === '/avisos') {
    const h = req.headers.host || '';
    const sugestao = /^[a-z0-9.-]{1,253}(:\d{1,5})?$/i.test(h) ? `${servidor.setSecureContext ? 'https' : 'http'}://${h}` : '';
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaAvisos({ ...c, ...extra }, { av: db.preferencias.avisos || {}, sugestao, responsaveis: db.sistemas.filter(x => x.responsavel).length }));
    if (!f) return tela(A ? {} : { erro: 'Falta um arquivo desta versão (avisos.js). A Sonda está buscando no GitHub e reinicia sozinha; recarregue em um minuto.' });
    if (!A) return tela({ erro: 'Falta um arquivo desta versão (avisos.js). Recarregue em um minuto.' }, 409);
    const CAMPOS = ['minimo', 'manuais', 'atrasadas', 'executivo', 'certificados', 'endereco', 'emailAtivo', 'smtpServidor', 'smtpPorta', 'smtpSeguranca', 'smtpUsuario', 'smtpDe', 'smtpPara', 'smtpInseguro', 'teamsAtivo', 'telegramAtivo', 'telegramChat', 'slackAtivo', 'webhookAtivo'];
    const form = Object.fromEntries(CAMPOS.map(k => [k, umaLinha(f.get(k), 1000)]));
    const erro = m => tela({ erro: m, form }, 400);
    const testar = Object.hasOwn(NOME_CANAL, f.get('testar') || '') ? f.get('testar') : null;
    const ant = db.preferencias.avisos || {};
    const minimo = f.get('minimo');
    if (!['crítica', 'alta', 'média', 'baixa'].includes(minimo)) return erro('Escolha a gravidade mínima das falhas novas.');
    let endereco = '';
    if (form.endereco) {
      let u = null; try { u = new URL(form.endereco); } catch { /* inválido */ }
      if (!u || !/^https?:$/.test(u.protocol) || u.username || u.password || u.pathname !== '/' || u.search || u.hash) return erro('Endereço da Sonda inválido. Use só o começo, como https://sonda.empresa.com.br');
      endereco = u.origin;
    }
    // E-mail
    const email = {
      ativo: form.emailAtivo === '1', servidor: form.smtpServidor.slice(0, 200), porta: Number(form.smtpPorta || 587), seguranca: form.smtpSeguranca,
      usuario: form.smtpUsuario.slice(0, 200), de: form.smtpDe.slice(0, 200), para: form.smtpPara.split(/[,;\s]+/).filter(Boolean).join(', '), inseguro: form.smtpInseguro === '1',
    };
    const senhaEmail = f.get('smtpSenha') || '';
    if (senhaEmail.length > 200) return erro('Senha do e-mail grande demais.');
    email.senha = !email.usuario ? undefined : senhaEmail ? db.cifrar(senhaEmail) : ant.email?.senha;
    if (email.ativo || testar === 'email') {
      if (!/^[a-z0-9.-]{1,253}$/i.test(email.servidor)) return erro('Informe o servidor SMTP, como smtp.office365.com.');
      if (!Number.isInteger(email.porta) || email.porta < 1 || email.porta > 65535) return erro('Porta do e-mail inválida.');
      if (!['starttls', 'tls', 'nenhuma'].includes(email.seguranca)) return erro('Escolha a criptografia do e-mail.');
      if (email.usuario && email.seguranca === 'nenhuma') return erro('Com usuário e senha, use STARTTLS ou TLS: sem criptografia a senha iria aberta pela rede.');
      if (email.usuario && !email.senha) return erro('Informe a senha do e-mail.');
      if (!A.emailValido(email.de)) return erro('Remetente inválido.');
      const para = email.para.split(', ').filter(Boolean);
      if (para.length > 20) return erro('Informe no máximo 20 destinatários.');
      if (!para.length && testar === 'email') return erro('Para o teste, informe pelo menos um destinatário.');
      if (!para.length && !db.sistemas.some(x => x.responsavel)) return erro('Informe pelo menos um destinatário. (Só pode ficar em branco se algum sistema tiver responsável.)');
      const ruim = para.find(p => !A.emailValido(p)); if (ruim) return erro(`Destinatário inválido: ${ruim}`);
    }
    // Teams
    const urlTeams = (f.get('teamsUrl') || '').trim();
    if (urlTeams && !A.urlTeamsValida(urlTeams)) return erro('Endereço do webhook do Teams inválido. Ele começa com https:// e é da Microsoft (logic.azure.com ou powerplatform.com).');
    const teams = { ativo: form.teamsAtivo === '1', url: urlTeams ? db.cifrar(urlTeams) : ant.teams?.url };
    if ((teams.ativo || testar === 'teams') && !teams.url) return erro('Cole o endereço do webhook do Teams.');
    // Telegram
    const tokenTg = (f.get('telegramToken') || '').trim();
    if (tokenTg && !A.tokenTelegramValido(tokenTg)) return erro('Token do bot do Telegram inválido. Ele tem o formato 123456789:AAH...');
    const telegram = { ativo: form.telegramAtivo === '1', token: tokenTg ? db.cifrar(tokenTg) : ant.telegram?.token, chat: form.telegramChat.slice(0, 40) };
    if (telegram.ativo || testar === 'telegram') {
      if (!telegram.token) return erro('Informe o token do bot do Telegram.');
      if (!A.chatTelegramValido(telegram.chat)) return erro('Chat do Telegram inválido. Use o número (grupo começa com -) ou @nome_do_canal.');
    }
    // Slack
    const urlSlack = (f.get('slackUrl') || '').trim();
    if (urlSlack && !A.urlSlackValida(urlSlack)) return erro('Endereço do webhook do Slack inválido. Ele começa com https://hooks.slack.com/services/.');
    const slack = { ativo: form.slackAtivo === '1', url: urlSlack ? db.cifrar(urlSlack) : ant.slack?.url };
    if ((slack.ativo || testar === 'slack') && !slack.url) return erro('Cole o endereço do webhook do Slack.');
    // Webhook genérico
    const urlHook = (f.get('webhookUrl') || '').trim(); const segredoHook = f.get('webhookSegredo') || '';
    if (urlHook && !A.urlWebhookValida(urlHook)) return erro('Endereço do webhook inválido. Use http:// ou https://, sem usuário e senha no endereço.');
    if (segredoHook.length > 200) return erro('Segredo do webhook grande demais.');
    const webhook = { ativo: form.webhookAtivo === '1', url: urlHook ? db.cifrar(urlHook) : ant.webhook?.url, segredo: f.get('webhookSemSegredo') === '1' ? undefined : segredoHook ? db.cifrar(segredoHook) : ant.webhook?.segredo };
    if ((webhook.ativo || testar === 'webhook') && !webhook.url) return erro('Informe o endereço do webhook.');
    db.preferencias.avisos = { ...ant, minimo, manuais: form.manuais === '1', atrasadas: form.atrasadas === '1', executivo: form.executivo === '1', certificados: form.certificados === '1', endereco, email, teams, telegram, slack, webhook, desde: ant.desde || new Date().toISOString(), estado: ant.estado || {} };
    await db.salvarPreferencias();
    const ligados = Object.keys(NOME_CANAL).filter(k => db.preferencias.avisos[k]?.ativo).map(k => NOME_CANAL[k]);
    db.auditar(s.u.login, 'avisos_configurados', `Canais: ${ligados.join(', ') || 'nenhum'}; falhas novas a partir de ${minimo}`, ip);
    if (testar) {
      await avisar({ titulo: 'Sonda: aviso de teste', linhas: ['Se esta mensagem chegou, os avisos da Sonda estão funcionando por aqui.', `Enviado por ${s.u.nome}.`], link: endereco ? `${endereco}/avisos` : '' }, testar);
      const r = db.preferencias.avisos.estado[testar];
      db.auditar(s.u.login, 'aviso_teste', `${NOME_CANAL[testar]}: ${r.ok ? 'enviado' : r.detalhe}`, ip);
      return r.ok ? tela({ aviso: `Aviso de teste enviado por ${NOME_CANAL[testar]}. Confira se chegou.` }) : tela({ erro: `${NOME_CANAL[testar]}: ${r.detalhe}` }, 502);
    }
    return tela({ aviso: 'Avisos salvos.' });
  }

  if (caminho === '/chamados') {
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaChamados({ ...c, ...extra }, { ch: db.preferencias.chamados || {} }));
    const faltando = 'Falta um arquivo desta versão (chamados.js). A Sonda está buscando no GitHub e reinicia sozinha; recarregue em um minuto.';
    if (!f) return tela(CH ? {} : { erro: faltando });
    if (!CH) return tela({ erro: faltando }, 409);
    const form = Object.fromEntries(['tipo', 'url', 'projeto', 'tipoItem', 'usuario', 'inseguro', 'autoAtivo', 'autoMinimo', 'autoComentar'].map(k => [k, umaLinha(f.get(k), 300)]));
    const erro = m => tela({ erro: m, form }, 400);
    const ant = db.preferencias.chamados || {};
    if (!form.tipo) {
      if (ant.tipo) { delete db.preferencias.chamados; await db.salvarPreferencias(); db.auditar(s.u.login, 'chamados_configurados', 'Desligado', ip); }
      return tela({ aviso: 'Abertura de chamados desligada.' });
    }
    const tipo = form.tipo;
    if (!Object.hasOwn(CH.TIPOS, tipo)) return erro('Escolha o sistema de chamados.');
    const url = CH.urlChamadosValida(form.url);
    if (!url) return erro('Endereço inválido. Use https://, sem usuário, senha ou ? no endereço.');
    if (tipo === 'glpi' && !/\/apirest\.php$/i.test(url)) return erro('No GLPI, use o endereço da API, que termina em /apirest.php.');
    if (tipo !== 'glpi' && !CH.projetoValido(tipo, form.projeto)) return erro(tipo === 'jira' ? 'Informe a chave do projeto do Jira, em maiúsculas, como SEG.' : 'Informe o nome do projeto do Azure DevOps.');
    if (form.tipoItem && !CH.tipoItemValido(form.tipoItem)) return erro('Tipo de item inválido. Use só letras, números e espaço, como Bug ou Tarefa.');
    // Trocou o sistema ou o endereço: o token salvo não vai para o destino novo. Precisa digitar de novo.
    const mesmoDestino = ant.tipo === tipo && ant.url === url;
    const novo = (f.get('token') || '').trim(); const novoApp = (f.get('appToken') || '').trim();
    if (novo.length > 1000 || novoApp.length > 200 || /[\s]/.test(novo + novoApp)) return erro('Token inválido.');
    const token = novo ? db.cifrar(novo) : mesmoDestino ? ant.token : null;
    if (!token) return erro(mesmoDestino ? 'Informe o token.' : 'Informe o token de novo: o sistema ou o endereço mudou.');
    db.preferencias.chamados = {
      tipo, url, projeto: tipo === 'glpi' ? '' : form.projeto, tipoItem: tipo === 'glpi' ? '' : form.tipoItem,
      usuario: tipo === 'jira' ? form.usuario.slice(0, 200) : '', token,
      appToken: tipo !== 'glpi' ? undefined : novoApp ? db.cifrar(novoApp) : mesmoDestino ? ant.appToken : undefined,
      inseguro: form.inseguro === '1', por: s.u.login, em: new Date().toISOString(),
      auto: { ativo: form.autoAtivo === '1', minimo: ['crítica', 'alta', 'média', 'baixa'].includes(form.autoMinimo) ? form.autoMinimo : 'alta', comentar: form.autoComentar === '1' },
    };
    await db.salvarPreferencias();
    db.auditar(s.u.login, 'chamados_configurados', `${CH.TIPOS[tipo]} em ${url}${form.projeto && tipo !== 'glpi' ? ` (projeto ${form.projeto})` : ''}${form.autoAtivo === '1' ? `; abre sozinho a partir de ${db.preferencias.chamados.auto.minimo}` : ''}${form.autoComentar === '1' ? '; comenta quando a falha some' : ''}`, ip);
    if (f.get('testar') === '1') {
      try { return tela({ aviso: `Salvo. ${await CH.testarChamados(cfgChamados())}` }); }
      catch (e) { return tela({ erro: `Salvo, mas o teste falhou: ${e.message}` }, 502); }
    }
    return tela({ aviso: 'Chamados salvos.' });
  }

  // --- Backup e restauração ---
  if (caminho === '/integracoes' || caminho === '/integracoes/revogar') {
    const ints = db.preferencias.integracoes ||= [];
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaIntegracoes({ ...c, ...extra }, { tokens: ints, sistemas: db.sistemas, base: baseDe(req), novo: extra.novo }));
    if (!f) return caminho === '/integracoes' ? tela() : ir(res, '/integracoes');
    if (caminho === '/integracoes/revogar') {
      const i = ints.findIndex(t => t.id === f.get('id'));
      if (i >= 0) { const [t] = ints.splice(i, 1); await db.salvarPreferencias(); db.auditar(s.u.login, 'integracao_revogada', t.nome, ip); }
      return ir(res, '/integracoes?ok=revogada');
    }
    const nome = umaLinha(f.get('nome'), 60); const sistemaId = uuidOuVazio(f.get('sistema'));
    const form = { nome, sistema: sistemaId };
    if (!nome) return tela({ erro: 'Dê um nome à chave.', form }, 400);
    if (ints.some(t => t.nome.toLowerCase() === nome.toLowerCase())) return tela({ erro: 'Já existe uma chave com esse nome.', form }, 400);
    if (sistemaId && !db.sistemas.some(x => x.id === sistemaId)) return tela({ erro: 'Escolha um sistema cadastrado.', form }, 400);
    if (ints.length >= 50) return tela({ erro: 'Limite de 50 chaves. Revogue as que não usa mais.', form }, 400);
    const chave = 'sonda_' + randomBytes(32).toString('base64url');
    ints.push({ id: randomUUID(), nome, ...(sistemaId && { sistemaId }), hash: hashSessao(chave), criadoEm: new Date().toISOString(), por: s.u.login });
    await db.salvarPreferencias();
    db.auditar(s.u.login, 'integracao_criada', `${nome}: ${sistemaId ? db.sistemas.find(x => x.id === sistemaId).nome : 'todos os sistemas'}`, ip);
    return tela({ novo: { nome, chave } });
  }
  if (caminho === '/backup' || caminho.startsWith('/backup/')) {
    const tela = async (extra = {}, status = 200) => responder(res, status, P.telaBackup({ ...c, ...extra }, {
      b: db.preferencias.backup || {}, guardados: await db.backupsGuardados(), pasta: db.PASTA_BACKUPS, antes: db.PASTA_ANTES,
      inicializador: atu.rodandoComInicializador(), rodando: emAndamento.size, minimo: db.SENHA_BACKUP_MIN,
    }));
    if (!f) return caminho === '/backup' ? tela() : ir(res, '/backup');
    // Ações que entregam ou trocam todos os dados pedem a senha de quem está pedindo.
    const confereMinhaSenha = async () => {
      if (bloqueado(ip, 'u:' + s.u.login)) return 'Muitas tentativas. Espere 15 minutos.';
      if (await db.confereSenha(f.get('minhaSenha') || '', s.u)) return null;
      errou(ip, 'u:' + s.u.login); db.auditar(s.u.login, 'backup_senha_errada', caminho, ip);
      return 'Sua senha da Sonda está incorreta.';
    };
    const senhaNova = (campo, campo2) => {
      const x = f.get(campo) || '';
      if (x.length < db.SENHA_BACKUP_MIN) return { erro: `A senha do backup precisa ter pelo menos ${db.SENHA_BACKUP_MIN} caracteres.` };
      if (x.length > 200) return { erro: 'A senha do backup é grande demais.' };
      if (x !== (f.get(campo2) || '')) return { erro: 'As senhas do backup não conferem.' };
      return { senha: x };
    };
    const baixar = (buf, nome) => responder(res, 200, buf, { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${nome}"`, 'content-length': buf.length });

    if (caminho === '/backup/baixar') {
      const n = senhaNova('senhaBackup', 'senhaBackup2'); if (n.erro) return tela({ erro: n.erro, alvo: 'baixar' }, 400);
      const e = await confereMinhaSenha(); if (e) return tela({ erro: e, alvo: 'baixar' }, 403);
      const buf = await db.gerarBackup(n.senha, { versao: atu.versaoAtual.numero || '' });
      const d = new Date().toLocaleString('sv-SE').replace(/\D/g, '');
      db.auditar(s.u.login, 'backup_baixado', `${(buf.length / 1024 / 1024).toFixed(1)} MB`, ip);
      return baixar(buf, `sonda-${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}-${d.slice(8, 12)}.sonda-backup`);
    }
    if (caminho === '/backup/arquivo') {
      const nome = f.get('nome') || '';
      if (!db.NOME_BACKUP.test(nome)) return tela({ erro: 'Backup não encontrado.' }, 404);
      const buf = await readFile(join(db.PASTA_BACKUPS, nome)).catch(() => null);
      if (!buf) return tela({ erro: 'Backup não encontrado. Ele pode ter sido apagado por ser antigo.' }, 404);
      db.auditar(s.u.login, 'backup_baixado', nome, ip);
      return baixar(buf, nome);
    }
    if (caminho === '/backup/automatico') {
      const ant = db.preferencias.backup || {};
      const ativo = f.get('ativo') === '1'; const hora = f.get('hora') || '03:00'; const manter = Number(f.get('manter') || 7);
      const form = { ativo: ativo ? '1' : '', hora, manter: f.get('manter') };
      const erro = m => tela({ erro: m, alvo: 'automatico', form }, 400);
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(hora)) return erro('Informe o horário do backup, como 03:00.');
      if (!Number.isInteger(manter) || manter < 1 || manter > 90) return erro('Guarde de 1 a 90 backups.');
      let senha = ant.senha;
      if (f.get('senhaBackup')) { const n = senhaNova('senhaBackup', 'senhaBackup2'); if (n.erro) return erro(n.erro); senha = db.cifrar(n.senha); }
      if (ativo && !senha) return erro('Escolha a senha dos backups automáticos. Sem ela, ninguém consegue restaurar.');
      const mudouHora = ant.hora !== hora || !ant.ativo;
      db.preferencias.backup = { ...ant, ativo, hora, manter, senha, ...(mudouHora ? { desde: new Date().toISOString(), ultimaTentativa: undefined } : {}) };
      await db.salvarPreferencias();
      db.auditar(s.u.login, 'backup_configurado', ativo ? `Automático todo dia às ${hora}, guarda ${manter}${f.get('senhaBackup') ? '; senha trocada' : ''}` : 'Automático desligado', ip);
      if (f.get('agora') === '1') {
        if (!senha) return erro('Escolha a senha dos backups antes.');
        await backupAutomatico(new Date(), true);
        const u = db.preferencias.backup.ultimo;
        return u?.ok ? tela({ aviso: `Backup feito: ${u.nome}.` }) : tela({ erro: `O backup falhou: ${u?.detalhe || 'motivo desconhecido'}`, alvo: 'automatico' }, 500);
      }
      return tela({ aviso: ativo ? `Backup automático ligado: todo dia às ${hora}.` : 'Backup automático desligado.' });
    }
    if (caminho === '/backup/restaurar') {
      const erro = (m, st = 400) => tela({ erro: m, alvo: 'restaurar' }, st);
      if (f.get('confirmo') !== '1') return erro('Marque a caixa confirmando que os dados de agora serão substituídos.');
      const e = await confereMinhaSenha(); if (e) return erro(e, 403);
      const r = await restaurarBackup(f.arquivos?.arquivo, f.get('senhaBackup') || '', s.u.login, ip);
      if (typeof r === 'string') { db.auditar(s.u.login, 'backup_restauracao_recusada', r, ip); return erro(r); }
      return responder(res, 200, P.telaRestaurando(r));
    }
    return ir(res, '/backup');
  }

  if (caminho === '/configuracoes' || caminho === '/configuracoes/prazos-sugeridos') {
    const av = db.preferencias.avisos || {};
    const resumo = {
      usuarios: db.usuarios.filter(u => u.ativo).length, https: !!servidor.setSecureContext, porta: db.config.porta,
      avisos: [['email', 'e-mail'], ['teams', 'Teams'], ['telegram', 'Telegram']].filter(([k]) => av[k]?.ativo).map(([, n]) => n),
      chamados: db.preferencias.chamados?.tipo || '',
    };
    const tela = (extra = {}, status = 200) => responder(res, status, P.telaConfiguracoes({ ...c, ...extra }, resumo));
    if (!f) return caminho === '/configuracoes' ? tela() : ir(res, '/configuracoes');
    // Só volta os prazos: nome da empresa e fuso ficam como estão.
    if (caminho === '/configuracoes/prazos-sugeridos') {
      Object.assign(db.preferencias.prazos, db.PRAZOS_PADRAO); await db.salvarPreferencias();
      db.auditar(s.u.login, 'config_alterada', `Prazos (dias) de volta aos sugeridos: ${Object.entries(db.preferencias.prazos).map(([k, d]) => `${k} ${d}`).join(', ')}`, ip);
      return tela({ aviso: 'Prazos de volta aos sugeridos.' });
    }
    const form = Object.fromEntries(['empresa', 'fuso', 'exigirDuasEtapas', 'retencao', 'prazo-critica', 'prazo-alta', 'prazo-media', 'prazo-baixa'].map(k => [k, String(f.get(k) ?? '').slice(0, 100)]));
    const antes = db.preferencias.empresa;
    const prazosAntes = JSON.stringify(db.preferencias.prazos);
    const prazos = {};
    for (const [k, nomeCampo] of [['crítica', 'critica'], ['alta', 'alta'], ['média', 'media'], ['baixa', 'baixa']]) {
      prazos[k] = Number(f.get('prazo-' + nomeCampo));
      if (!Number.isInteger(prazos[k]) || prazos[k] < 1 || prazos[k] > 3650) return tela({ erro: 'Cada prazo precisa ser um número inteiro de dias, entre 1 e 3650.', form }, 400);
    }
    const exigir = f.get('exigirDuasEtapas') === '1';
    if (exigir && !db.preferencias.exigirDuasEtapas && !s.u.duasEtapas?.ativo) return tela({ erro: 'Ligue a verificação em duas etapas na sua conta antes de exigir dos outros.', form }, 400);
    const fuso = f.get('fuso') || '';
    if (fuso && !Object.hasOwn(db.FUSOS, fuso) && fuso !== db.FUSO_SERVIDOR) return tela({ erro: 'Escolha um fuso horário da lista.', form }, 400);
    if (fuso !== (db.preferencias.fuso || '')) {
      if (fuso) db.preferencias.fuso = fuso; else delete db.preferencias.fuso;
      db.aplicarFuso(); db.auditar(s.u.login, 'config_alterada', `Fuso horário: ${db.fusoAtual()}`, ip);
    }
    if (exigir !== !!db.preferencias.exigirDuasEtapas) {
      db.preferencias.exigirDuasEtapas = exigir;
      db.auditar(s.u.login, 'config_alterada', `Verificação em duas etapas ${exigir ? 'exigida de todos' : 'opcional'}`, ip);
    }
    const meses = Number(f.get('retencao') || 0);
    if (![0, 6, 12, 24, 36].includes(meses)) return tela({ erro: 'Escolha por quanto tempo guardar os detalhes na lista.', form }, 400);
    const retencaoAntes = Number(db.preferencias.retencao?.meses) || 0;
    if (meses !== retencaoAntes) {
      db.preferencias.retencao = { ...db.preferencias.retencao, meses };
      db.auditar(s.u.login, 'config_alterada', `Detalhes das varreduras: ${meses ? `guardados por ${meses} meses` : 'guardados para sempre'}`, ip);
    }
    Object.assign(db.preferencias.prazos, prazos);
    db.preferencias.empresa = nomeEmpresa(f.get('empresa')); await db.salvarPreferencias();
    if (meses && meses !== retencaoAntes) { const n = await aplicarRetencao(); if (n) return tela({ aviso: `Configurações salvas. ${n} ${n === 1 ? 'varredura antiga perdeu' : 'varreduras antigas perderam'} os detalhes agora.` }); }
    if (prazosAntes !== JSON.stringify(db.preferencias.prazos)) db.auditar(s.u.login, 'config_alterada', `Prazos (dias): ${Object.entries(db.preferencias.prazos).map(([k, d]) => `${k} ${d}`).join(', ')}`, ip);
    if (antes !== db.preferencias.empresa) db.auditar(s.u.login, 'config_alterada', `Empresa: "${antes}" → "${db.preferencias.empresa}"`, ip);
    return tela({ aviso: 'Configurações salvas.' });
  }

  if ((caminho === '/auditoria' || caminho === '/auditoria/exportar') && !f) {
    const q = k => url.searchParams.get(k) || '';
    const filtro = { busca: q('busca').trim().slice(0, 80), pessoa: q('pessoa').slice(0, 40), acao: q('acao').replace(/[^a-z]/g, ''), periodo: q('periodo').replace(/[^0-9dh]/g, ''), pagina: q('pagina').replace(/[^0-9]/g, '').slice(0, 6) };
    const registros = await db.lerAuditoria(50000);
    if (caminho === '/auditoria/exportar') {
      const lista = P.filtrarAuditoria(registros, filtro, db.usuarios);
      const resumo = P.resumoFiltroAuditoria(filtro, db.usuarios);
      db.auditar(s.u.login, 'auditoria_exportada', `${lista.length} registros${resumo ? ` (${resumo})` : ''}`, ip);
      const dia = new Date().toLocaleDateString('sv-SE');
      return responder(res, 200, P.auditoriaCsv(lista, db.usuarios), { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="sonda-auditoria-${dia}.csv"`, 'cache-control': 'no-store' });
    }
    return responder(res, 200, P.telaAuditoria(c, registros, { filtro, usuarios: db.usuarios, integridade: await db.conferirAuditoria() }));
  }

  responder(res, 404, P.telaErro(c, 404, 'Página não encontrada.', 'O endereço pode ter sido digitado errado, ou a página não existe mais.'));
}

const tratar = (req, res) => rotear(req, res).catch(e => {
  if (e.status !== 413) console.error(e);
  if (!res.headersSent) responder(res, e.status || 500, e.status === 413 ? 'Formulário grande demais.' : 'Erro interno.');
});
const tls = db.config.https;
// Grava mudanças no config.json (mantém o resto, como o HTTPS do instalador). undefined apaga o campo.
async function gravarConfig(mudancas) {
  const arq = join(db.DIR, 'config.json');
  const atual = JSON.parse(await readFile(arq, 'utf8').catch(() => '{}'));
  for (const [k, v] of Object.entries(mudancas)) { if (v === undefined) delete atual[k]; else atual[k] = v; db.config[k] = v; }
  await writeFile(arq + '.tmp', JSON.stringify(atual, null, 1), { mode: 0o600 });
  await db.trocarArquivo(arq + '.tmp', arq);
}
// A porta abre? null = sim; senão o código do erro (EADDRINUSE, EACCES...).
const testarPorta = porta => new Promise(ok => {
  const t = net.createServer();
  t.once('error', e => ok(e.code || e.message));
  t.listen(porta, db.config.host, () => t.close(() => ok(null)));
});
// Campos da tela Endereço e HTTPS → configuração validada (ou a mensagem de erro).
function lerEndereco(f) {
  const nome = (f.get('nome') || '').trim().toLowerCase().replace(/\.$/, '');
  if (!D.nomeValido(nome)) return 'Informe um nome completo, como sonda.empresa.com.br.';
  const ipCampo = f.get('ip') || 'auto';
  const ipAuto = ipCampo === 'auto'; const ipDado = ipCampo === 'outro' ? (f.get('ipOutro') || '').trim() : ipCampo;
  if (!ipAuto && !isIPv4(ipDado)) return 'Informe o IP desta máquina (IPv4, como 192.168.0.50).';
  const dnsTipo = ['empresa', 'cloudflare', 'manual'].includes(f.get('dnsTipo')) ? f.get('dnsTipo') : 'manual';
  const dnsServidor = (f.get('dnsServidor') || '').trim(); const dnsPorta = Number(f.get('dnsPorta') || 53);
  if ((dnsTipo === 'empresa' || dnsServidor) && !isIPv4(dnsServidor)) return 'Informe o IP do servidor DNS (IPv4, como 192.168.0.10).';
  if (!Number.isInteger(dnsPorta) || dnsPorta < 1 || dnsPorta > 65535) return 'Porta do servidor DNS inválida.';
  const dnsZona = (f.get('dnsZona') || '').trim().toLowerCase().replace(/\.$/, '');
  if (dnsZona && !(D.nomeValido(dnsZona) || /^[a-z0-9-]+$/.test(dnsZona))) return 'Zona inválida. Exemplo: empresa.com.br';
  if (dnsZona && nome !== dnsZona && !nome.endsWith('.' + dnsZona)) return `O nome ${nome} não fica dentro da zona ${dnsZona}.`;
  const tsigNome = (f.get('tsigNome') || '').trim().toLowerCase(); const tsigSegredo = (f.get('tsigSegredo') || '').trim();
  const tsigAlg = ['hmac-sha256', 'hmac-sha512', 'hmac-sha1'].includes(f.get('tsigAlg')) ? f.get('tsigAlg') : 'hmac-sha256';
  if (tsigNome && !/^[a-z0-9._-]{1,200}$/.test(tsigNome)) return 'Nome da chave TSIG inválido.';
  if (tsigSegredo && !/^[A-Za-z0-9+/]+=*$/.test(tsigSegredo)) return 'O segredo da chave TSIG precisa estar em base64, como no arquivo da chave.';
  if (tsigNome && !tsigSegredo && !D.conf.dns?.tsigSegredo) return 'Informe o segredo da chave TSIG.';
  const certTipo = ['proprio', 'gratuito', 'cloudflare'].includes(f.get('certTipo')) ? f.get('certTipo') : 'proprio';
  const validacao = ['cloudflare', 'empresa', 'manual'].includes(f.get('validacao')) ? f.get('validacao') : 'manual';
  const email = (f.get('email') || '').trim().slice(0, 120);
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return 'E-mail inválido.';
  if (certTipo === 'gratuito' && D.soInterno(nome)) return `O Let's Encrypt só emite para domínios públicos. ${nome} é um nome interno: use o certificado próprio.`;
  if (certTipo === 'gratuito' && validacao === 'empresa' && dnsTipo !== 'empresa') return 'Para validar pelo DNS da empresa, escolha também "Servidor DNS da empresa" em onde criar o registro.';
  if (certTipo === 'cloudflare' && dnsTipo !== 'cloudflare') return 'O proxy da Cloudflare só funciona com o registro criado na Cloudflare. Escolha Cloudflare em onde criar o registro.';
  if (certTipo === 'cloudflare' && !D.PORTAS_PROXY_CLOUDFLARE.includes(db.config.porta)) return `O proxy da Cloudflare só repassa as portas ${D.PORTAS_PROXY_CLOUDFLARE.join(', ')}. A Sonda está na porta ${db.config.porta}.`;
  const cfToken = f.getAll('cfToken').map(t => t.trim()).find(Boolean) || '';
  if (cfToken && !/^[A-Za-z0-9_-]{20,200}$/.test(cfToken)) return 'Token da Cloudflare inválido.';
  const usaCf = dnsTipo === 'cloudflare' || certTipo === 'cloudflare' || (certTipo === 'gratuito' && validacao === 'cloudflare');
  if (usaCf && !cfToken && !D.conf.cfToken) return 'Informe o token de API da Cloudflare.';
  return { nome, ip: ipAuto ? '' : ipDado, ipAuto, dnsTipo, dnsServidor, dnsPorta, dnsZona, tsigNome, tsigSegredo: tsigSegredo || undefined, tsigAlg,
    cfToken: cfToken || undefined, certTipo, email, validacao, teste: f.get('teste') === '1' };
}
let opcoesTls;
try {
  opcoesTls = D?.tlsAtual() || tls && (tls.pfx ? { pfx: readFileSync(tls.pfx), passphrase: tls.senha } : { cert: readFileSync(tls.cert), key: readFileSync(tls.key) });
} catch (e) {
  console.error(`Não consegui ler o certificado HTTPS (${e.path || e.message}). Confira o campo "https" em ${join(db.DIR, 'config.json')}.`);
  process.exit(1);
}
const servidor = opcoesTls ? https.createServer(opcoesTls, tratar) : http.createServer(tratar);
// Acesso só pela Cloudflare: corta na hora a conexão que não vem dela (o próprio servidor sempre pode).
servidor.on('connection', sock => {
  if (!db.config.soCloudflare) return;
  const ip = sock.remoteAddress?.replace(/^::ffff:/, '') || '';
  if (!LOCAL(ip) && !daCloudflare(ip)) sock.destroy();
});
if (D) {
  // Certificado novo: troca na hora, sem derrubar ninguém. Rodando em HTTP, reinicia para subir em HTTPS.
  D.quandoTrocarCertificado(novo => {
    if (servidor.setSecureContext) servidor.setSecureContext(novo);
    else if (atu.rodandoComInicializador() && !emAndamento.size) setTimeout(() => process.exit(REINICIAR), 1500);
  });
  setTimeout(() => D.rotina().catch(e => console.error('Rotina de endereço:', e.message)), 60e3).unref();
  setInterval(() => D.rotina().catch(e => console.error('Rotina de endereço:', e.message)), 6 * 3600e3).unref();
}
if (!D || !A || !CH) {
  // Falta um arquivo novo (dominio.js, avisos.js, chamados.js): a versão veio de um atualizador antigo. Completa e reinicia.
  atu.completarArquivos().then(ok => { if (ok && atu.rodandoComInicializador() && !emAndamento.size) process.exit(REINICIAR); }, e => console.error('Não consegui completar a atualização:', e.message));
}
// Retenção (LGPD): varredura mais velha que o prazo perde evidências, endereços e parâmetros. Fica só um registro por
// tipo de falha, que é o que a evolução, o tempo de correção e as notas usam. A última concluída de cada sistema fica inteira.
export async function aplicarRetencao(agora = Date.now()) {
  const meses = Number(db.preferencias.retencao?.meses) || 0;
  if (!meses) return 0;
  const limite = agora - meses * 30 * 864e5;
  const ultimas = new Set(db.sistemas.map(s => lista().find(v => v.sistemaId === s.id && v.situacao === 'concluída')?.id).filter(Boolean));
  let n = 0;
  for (const v of db.varreduras.values()) {
    if (v.enxugada || v.situacao === 'rodando' || ultimas.has(v.id) || new Date(v.inicio).getTime() >= limite) continue;
    const vistos = new Set();
    v.achados = (v.achados || []).filter(a => !vistos.has(a.id) && vistos.add(a.id)).map(a => ({ id: a.id, url: '', evidencia: '', apagado: true, ...(a.info && { info: a.info }) }));
    v.enxugada = new Date(agora).toISOString();
    await db.salvarVarredura(v); n++;
  }
  db.preferencias.retencao.ultima = new Date(agora).toISOString(); await db.salvarPreferencias();
  if (n) db.auditar('retencao', 'varreduras_enxugadas', `${n} ${n === 1 ? 'varredura' : 'varreduras'} com mais de ${meses} meses: evidências e endereços apagados`, '');
  return n;
}
setTimeout(() => aplicarRetencao().catch(e => console.error('Retenção:', e.message)), 90e3).unref();
setInterval(() => aplicarRetencao().catch(e => console.error('Retenção:', e.message)), 24 * 3600e3).unref();
// Agenda das varreduras: o intervalo só muda nos testes.
setInterval(() => { try { verificarAgenda(); } catch (e) { console.error('Agenda:', e.message); } }, Number(process.env.SONDA_AGENDA_INTERVALO) || 30e3).unref();
atu.carregarNotas();
setTimeout(atu.verificar, 5000); setInterval(atu.verificar, 30 * 60e3).unref();
// Base de falhas conhecidas: uma vez por dia, se não estiver desligada.
const baseDoDia = () => { if (!db.preferencias.baseFalhas?.desligada && atu.baseVencida()) atu.atualizarBase(); };
setTimeout(baseDoDia, Number(process.env.SONDA_BASE_ESPERA) || 120e3).unref(); setInterval(baseDoDia, 3 * 3600e3).unref();
atualizarIpsCloudflare(); setInterval(atualizarIpsCloudflare, 24 * 3600e3).unref();
// Rodando pelo iniciar.js: se ele morrer, o canal fecha e o servidor sai junto (não fica preso na porta).
process.on('disconnect', () => process.exit(0));
servidor.headersTimeout = 20000; servidor.requestTimeout = 30000;
// Porta nova que não abre (ocupada ou sem permissão): volta sozinho para a anterior, para ninguém ficar sem acesso.
servidor.on('error', async e => {
  if (!['EADDRINUSE', 'EACCES'].includes(e.code) || !db.config.portaAnterior) { console.error(e); process.exit(1); }
  console.error(`Não consegui abrir a porta ${db.config.porta} (${e.code}). Voltando para a ${db.config.portaAnterior}.`);
  await writeFile(join(db.DIR, 'porta-falhou.json'), JSON.stringify({ porta: db.config.porta, erro: e.code, em: new Date().toISOString() }));
  await gravarConfig({ porta: db.config.portaAnterior, portaAnterior: undefined });
  process.exit(atu.rodandoComInicializador() ? REINICIAR : 1);
});
servidor.listen(db.config.porta, db.config.host, () => {
  if (db.config.portaAnterior) gravarConfig({ portaAnterior: undefined }).catch(() => {}); // subiu: a troca está confirmada
  console.log(`Sonda rodando em ${tls ? 'https' : 'http'}://${db.config.host === '0.0.0.0' ? 'IP-DO-SERVIDOR' : db.config.host}:${db.config.porta}`);
  console.log(`Dados em ${db.DIR}${tls ? '' : '  (sem HTTPS: configure "https" no config.json para uso em rede)'}`);
  if (tokenInstalacao) console.log(`\nPRIMEIRO ACESSO: abra o endereço acima e use o código de instalação: ${tokenInstalacao}\n(também salvo em ${ARQ_TOKEN})\n`);
});

// Ao desligar, marca o que estava rodando como interrompido para não ficar "rodando" para sempre.
for (const sinal of ['SIGINT', 'SIGTERM']) process.on(sinal, async () => {
  for (const [id, ctl] of emAndamento) { ctl.abort(); const v = db.varreduras.get(id); Object.assign(v, { situacao: 'interrompida', fim: new Date().toISOString() }); delete v.fase; await db.salvarVarredura(v); }
  process.exit(0);
});
