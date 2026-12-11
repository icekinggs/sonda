// Teste de ponta a ponta: sobe o sistema (pelo iniciar.js, como o serviço faz) numa pasta temporária,
// com um GitHub de mentira, e usa como um navegador usaria.
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import https from 'node:https';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, rm, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { criarSite, SEGREDO_2FA } from './site-vulneravel.js';

const RAIZ = join(import.meta.dirname, '..');
const APP = join(RAIZ, 'app'); // o sistema fica em app/; o package.json, na raiz
const dados = await mkdtemp(join(tmpdir(), 'sonda-teste-'));
let PORTA = 18000 + Math.floor(Math.random() * 1000);
await writeFile(join(dados, 'config.json'), JSON.stringify({ host: '127.0.0.1', porta: PORTA }));
// Uma varredura de dois anos atrás, de um sistema já removido, para o teste da retenção.
const ANTIGA = '0a1b2c3d-0000-4000-8000-00000000a001';
await mkdir(join(dados, 'varreduras'), { recursive: true });
await writeFile(join(dados, 'varreduras', ANTIGA + '.json'), JSON.stringify({ id: ANTIGA, sistema: 'Sistema antigo', sistemaId: 'removido', alvo: 'https://antigo.exemplo.com.br', usuarioId: 'x', inicio: new Date(Date.now() - 730 * 864e5).toISOString(), fim: new Date(Date.now() - 730 * 864e5).toISOString(), situacao: 'concluída', perfil: 'padrao',
  achados: [{ id: 'sqli', url: 'GET https://antigo.exemplo.com.br/?cpf=12345678900', evidencia: 'erro SQL com o CPF 123.456.789-00' }, { id: 'sqli', url: 'GET https://antigo.exemplo.com.br/b?q=1', evidencia: 'outro' }] }));

// --- GitHub de mentira: serve o último commit, a comparação e o pacote .tar.gz ---
function tar(arquivos, pasta) {
  const partes = [];
  for (const [nome, dados] of Object.entries(arquivos)) {
    const h = Buffer.alloc(512);
    h.write(`${pasta}/${nome}`, 0); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(dados.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148);
    h[156] = 48; h.write('ustar\0', 257); h.write('00', 263);
    h.write([...h].reduce((a, b) => a + b, 0).toString(8).padStart(6, '0') + '\0 ', 148);
    partes.push(h, dados, Buffer.alloc((512 - dados.length % 512) % 512));
  }
  return gzipSync(Buffer.concat([...partes, Buffer.alloc(1024)]));
}
const ARQS = ['server.js', 'scanner.js', 'banco.js', 'paginas.js', 'atualizacao.js', 'dominio.js', 'avisos.js', 'chamados.js', 'estilo.css', 'package.json', 'fontes/ibm-plex-sans-var.woff2'];
const codigo = Object.fromEntries(await Promise.all(ARQS.map(async f => [f, await readFile(join(f === 'package.json' ? RAIZ : APP, f))])));
const SHA_BOM = 'a'.repeat(40); const SHA_QUEBRADO = 'b'.repeat(40);
// Repositório organizado: o sistema dentro de app/ (o package.json fica na raiz). O atualizador põe tudo no mesmo lugar de sempre.
const comPastaApp = arqs => Object.fromEntries(Object.entries(arqs).map(([f, d]) => [f === 'package.json' ? f : 'app/' + f, d]));
let publicado = { sha: SHA_BOM, mensagem: 'Versão nova de teste', arquivos: codigo };
const github = http.createServer((req, res) => {
  const json = o => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
  const commit = { sha: publicado.sha, commit: { message: publicado.mensagem + '\n\ndetalhes', committer: { date: '2026-12-08T12:00:00Z' } } };
  if (req.url === '/repos/icekinggs/sonda/commits/main') return json(commit);
  if (req.url.startsWith('/repos/icekinggs/sonda/compare/')) return json({ commits: [commit] });
  if (req.url === '/repos/icekinggs/sonda/releases/latest' && publicado.release) return json(publicado.release);
  if (req.url.startsWith('/repos/icekinggs/sonda/contents/package.json') && publicado.versao) return json({ content: Buffer.from(JSON.stringify({ version: publicado.versao })).toString('base64') });
  if (req.url === `/repos/icekinggs/sonda/tarball/${publicado.sha}`) { res.writeHead(200); return res.end(tar(publicado.arquivos, 'icekinggs-sonda-' + publicado.sha.slice(0, 7))); }
  // Modo Go: releases com o executável desta máquina e a assinatura (ids ímpares = executável, pares = .sig).
  if (EXE && req.url.startsWith('/repos/icekinggs/sonda/releases?')) return json(releasesGo.map((r, i) => ({ tag_name: 'v' + r.versao, name: r.nome, body: r.corpo, draft: false, prerelease: false, published_at: '2026-12-08T12:00:00Z', target_commitish: 'main',
    assets: [{ id: 2 * i + 1, name: ASSET_GO, size: r.exe.length }, { id: 2 * i + 2, name: ASSET_GO + '.sig', size: r.sig.length }] })));
  const asset = EXE && /^\/repos\/icekinggs\/sonda\/releases\/assets\/(\d+)$/.exec(req.url);
  const rel = asset && releasesGo[Math.floor((asset[1] - 1) / 2)];
  if (rel && req.headers.accept === 'application/octet-stream') { res.writeHead(200); return res.end(asset[1] % 2 ? rel.exe : rel.sig); }
  res.writeHead(404); res.end();
});
await new Promise(r => github.listen(0, '127.0.0.1', r));
// --- Servidor de e-mail de mentira (sem criptografia, sem senha): guarda para quem foi e o assunto ---
const emails = [];
const smtpFalso = net.createServer(sock => {
  let buf = ''; let dados = null; let para = [];
  const w = t => sock.write(t + '\r\n');
  sock.on('error', () => {});
  sock.on('data', d => {
    buf += d.toString('latin1'); let i;
    while ((i = buf.indexOf('\r\n')) >= 0) {
      const l = buf.slice(0, i); buf = buf.slice(i + 2);
      if (dados !== null) {
        if (l === '.') {
          const corpo = Buffer.from(dados.split('\r\n\r\n')[1].replace(/\s/g, ''), 'base64').toString('utf8');
          emails.push({ para, texto: corpo }); dados = null; para = []; w('250 ok');
        } else dados += l + '\r\n';
        continue;
      }
      const c = l.split(/[ :]/)[0].toUpperCase();
      if (c === 'EHLO') w('250 teste');
      else if (c === 'RCPT') { para.push(/<(.+)>/.exec(l)[1]); w('250 ok'); }
      else if (c === 'DATA') { dados = ''; w('354 manda'); }
      else if (c === 'QUIT') { w('221 tchau'); sock.end(); }
      else w('250 ok');
    }
  });
  w('220 teste');
});
await new Promise(r => smtpFalso.listen(0, '127.0.0.1', r));

// --- crt.sh de mentira: certificados públicos de exemplo.test (o .test nunca existe no DNS) ---
const crtsh = http.createServer((req, res) => {
  const q = new URL(req.url, 'http://x').searchParams.get('q');
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(q === '%.exemplo.test' ? [
    { name_value: 'www.exemplo.test\nexemplo.test', not_before: '2025-01-10T00:00:00', not_after: '2026-01-10T00:00:00' },
    { name_value: '*.exemplo.test', not_before: '2024-05-01T00:00:00', not_after: '2025-05-01T00:00:00' },
    { name_value: 'homologacao.exemplo.test', not_before: '2023-03-01T00:00:00', not_after: '2023-06-01T00:00:00' },
    { name_value: 'outro.site.test', not_before: '2023-03-01T00:00:00', not_after: '2023-06-01T00:00:00' },
  ] : []));
});
await new Promise(r => crtsh.listen(0, '127.0.0.1', r));

// --- Fontes da base de falhas de mentira (OSV, NVD, endoflife.date) ---
const fontesFalhas = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  if (req.url.startsWith('/osv')) return res.end(JSON.stringify({ vulns: [{ id: 'GHSA-x', aliases: ['CVE-2099-4242'], summary: 'Teste de XSS.', database_specific: { severity: 'HIGH' },
    affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }] }] }));
  if (req.url.startsWith('/nvd')) return res.end(JSON.stringify({ totalResults: 0, vulnerabilities: [] }));
  res.end(JSON.stringify({ result: { releases: [{ name: '9', eolFrom: null, isEol: false }] } }));
});
await new Promise(r => fontesFalhas.listen(0, '127.0.0.1', r));
const urlFontes = `http://127.0.0.1:${fontesFalhas.address().port}`;

// --- Provedor de login da empresa de mentira (OpenID Connect) ---
const chaveOidc = generateKeyPairSync('rsa', { modulusLength: 2048 }); const chaveIntrusa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const oidc = { email: '', assinarCom: chaveOidc.privateKey, codigos: new Map() };
const provedor = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'); const iss = `http://127.0.0.1:${provedor.address().port}`;
  const json = (o, st = 200) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
  if (u.pathname === '/.well-known/openid-configuration') return json({ issuer: iss, authorization_endpoint: iss + '/authorize', token_endpoint: iss + '/token', jwks_uri: iss + '/jwks' });
  if (u.pathname === '/jwks') return json({ keys: [{ ...chaveOidc.publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }] });
  if (u.pathname === '/authorize') {
    const code = Math.random().toString(36).slice(2);
    oidc.codigos.set(code, { nonce: u.searchParams.get('nonce'), desafio: u.searchParams.get('code_challenge'), email: oidc.email, cliente: u.searchParams.get('client_id') });
    res.writeHead(302, { location: `${u.searchParams.get('redirect_uri')}?code=${code}&state=${u.searchParams.get('state')}` }); return res.end();
  }
  if (u.pathname === '/token') {
    let b = ''; for await (const p of req) b += p; const f = new URLSearchParams(b);
    const x = oidc.codigos.get(f.get('code')); oidc.codigos.delete(f.get('code'));
    if (!x || f.get('client_secret') !== 'segredo-oidc' || createHash('sha256').update(f.get('code_verifier') || '').digest('base64url') !== x.desafio) return json({ error: 'invalid_grant' }, 400);
    const agora = Math.floor(Date.now() / 1000);
    const parte = o => Buffer.from(JSON.stringify(o)).toString('base64url');
    const dados = parte({ alg: 'RS256', kid: 'k1', typ: 'JWT' }) + '.' + parte({ iss, aud: x.cliente, sub: 'id-' + x.email, email: x.email, name: 'Pessoa ' + x.email.split('@')[0], nonce: x.nonce, iat: agora, exp: agora + 300 });
    return json({ id_token: dados + '.' + sign('sha256', Buffer.from(dados), oidc.assinarCom).toString('base64url'), access_token: 'x', token_type: 'Bearer' });
  }
  res.writeHead(404); res.end();
});
await new Promise(r => provedor.listen(0, '127.0.0.1', r));

// --- Telegram de mentira: guarda as mensagens ---
const telegram = [];
const apiTelegram = http.createServer(async (req, res) => {
  let b = ''; for await (const p of req) b += p;
  telegram.push({ url: req.url, ...JSON.parse(b || '{}') });
  res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}');
});
await new Promise(r => apiTelegram.listen(0, '127.0.0.1', r));
// --- Jira de mentira: guarda os chamados abertos ---
const jira = [];
const apiJira = http.createServer(async (req, res) => {
  let b = ''; for await (const p of req) b += p;
  const ok = req.headers.authorization === 'Basic ' + Buffer.from('sonda@exemplo.com:tok-jira').toString('base64');
  res.writeHead(!ok ? 401 : req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' });
  if (ok && req.method === 'POST') jira.push(JSON.parse(b));
  res.end(JSON.stringify(!ok ? {} : req.method === 'POST' ? { key: 'SEG-' + jira.length } : { name: 'Segurança' }));
});
await new Promise(r => apiJira.listen(0, '127.0.0.1', r));

let saida = '';
// SONDA_EXECUTAVEL: roda o teste contra a versão em Go (caminho do executável) em vez do iniciar.js.
const EXE = process.env.SONDA_EXECUTAVEL;
// Modo Go: as versões novas são o próprio código compilado com outro número (go build -tags testechave), assinadas
// com uma chave de teste que o executável aceita por SONDA_CHAVE_TESTE (só no build de teste). SONDA_GO: o "go" a usar.
const NOME_EXE_GO = process.platform === 'win32' ? 'sonda.exe' : 'sonda';
const ASSET_GO = `sonda-${{ win32: 'windows' }[process.platform] || process.platform}-${{ x64: 'amd64', ia32: '386' }[process.arch] || process.arch}${process.platform === 'win32' ? '.exe' : ''}`;
const chaveGo = generateKeyPairSync('ed25519'); const chaveIntrusaGo = generateKeyPairSync('ed25519');
const CHAVE_TESTE = Buffer.from(chaveGo.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
const releaseGo = (versao, nome, corpo, exe, chave = chaveGo) => ({ versao, nome, corpo, exe, sig: Buffer.from(sign(null, Buffer.concat([Buffer.from('sonda-executavel-v1\n'), exe]), chave.privateKey).toString('base64') + '\n') });
let releasesGo = [];
const pastaGo = EXE && await mkdtemp(join(tmpdir(), 'sonda-teste-go-'));
const compilarGo = (versao, commit, defeito) => new Promise((ok, falha) => {
  const saidaExe = join(pastaGo, `${versao}-${NOME_EXE_GO}`);
  const ld = `-X main.versaoNumero=${versao} -X main.versaoCommit=${commit} -X main.versaoData=2026-12-08T12:00:00Z${defeito ? ' -X main.versaoDefeito=1' : ''}`;
  const p = spawn(process.env.SONDA_GO || 'go', ['build', '-tags', 'testechave', '-ldflags', ld, '-o', saidaExe, './cmd/sonda'], { cwd: RAIZ, stdio: ['ignore', 'inherit', 'inherit'] });
  p.on('error', falha);
  p.on('exit', c => c === 0 ? readFile(saidaExe).then(ok, falha) : falha(new Error('go build falhou para ' + versao)));
});
const versoesGo = EXE && (async () => [await compilarGo('900.0.0', SHA_BOM), await compilarGo('900.1.0', 'c'.repeat(40)), await compilarGo('900.2.0', SHA_QUEBRADO, true)])();
if (versoesGo) versoesGo.catch(() => {}); // o erro aparece quando o teste de atualização esperar por elas
const subir = () => {
  const p = spawn(EXE || process.execPath, EXE ? ['--dados', dados] : [join(APP, 'iniciar.js'), '--dados', dados], {
    stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, SONDA_API_GITHUB: `http://127.0.0.1:${github.address().port}`, SONDA_API_TELEGRAM: `http://127.0.0.1:${apiTelegram.address().port}`, SONDA_AGENDA_INTERVALO: '500', SONDA_CHAMADOS_LIVRE: '1', SONDA_CERT_HORA: '0', SONDA_CRTSH_URL: `http://127.0.0.1:${crtsh.address().port}/`, SONDA_SSO_HTTP: '1', TZ: 'UTC',
      SONDA_OSV_URL: urlFontes + '/osv', SONDA_NVD_URL: urlFontes + '/nvd', SONDA_EOL_URL: urlFontes + '/eol/', SONDA_NVD_PAUSA: '0', SONDA_BASE_ESPERA: '1000000000', ...(EXE && { SONDA_CHAVE_TESTE: CHAVE_TESTE }) },
  });
  p.stdout.on('data', d => saida += d); p.stderr.on('data', d => saida += d);
  return p;
};
let proc = subir();
const site = await criarSite();
let BASE = `http://127.0.0.1:${PORTA}`;
const esperar = async (cond, ms = 30000) => { const fim = Date.now() + ms; while (Date.now() < fim) { try { if (await cond()) return true; } catch { /* ainda subindo */ } await new Promise(r => setTimeout(r, 300)); } return false; };
assert.ok(await esperar(() => saida.includes('rodando')), 'servidor sobe pelo iniciar.js');

// Navegador mínimo: guarda cookie, não segue redirecionamento.
function navegador() {
  let cookie = '';
  const ir = async (caminho, form) => {
    const r = await fetch(BASE + caminho, { method: form ? 'POST' : 'GET', body: form && new URLSearchParams(form), headers: { cookie }, redirect: 'manual' });
    const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
    return { status: r.status, local: r.headers.get('location'), html: await r.text() };
  };
  ir.cookie = () => cookie;
  ir.csrf = async () => /name="csrf" value="([a-f0-9]+)"/.exec((await ir('/')).html)?.[1];
  return ir;
}

try {
  const admin = navegador();
  assert.equal((await admin('/')).local, '/instalar', 'sem usuários, tudo leva à instalação');
  const token = (await readFile(join(dados, 'codigo-instalacao.txt'), 'utf8')).trim();
  const inst = { nome: 'Admin Teste', login: 'admin', senha: 'senha-muito-forte-1', senha2: 'senha-muito-forte-1' };
  assert.equal((await admin('/instalar', { ...inst, token: 'errado' })).status, 400, 'código errado é recusado');
  assert.equal((await admin('/instalar', { ...inst, token })).local, '/login?ok=instalado');
  assert.equal((await admin('/instalar')).local, '/login', 'instalação não pode ser refeita');

  assert.equal((await admin('/login', { login: 'admin', senha: 'errada' })).status, 401);
  assert.equal((await admin('/login', { login: 'ADMIN', senha: inst.senha })).status, 303, 'login sem diferenciar maiúsculas');
  let csrf = await admin.csrf();
  assert.ok(csrf);
  assert.equal((await admin('/sistemas', { nome: 'x', url: 'http://127.0.0.1/' })).status, 403, 'POST sem CSRF é recusado');

  // Sistemas
  assert.match((await admin('/sistemas', { csrf, nome: 'Ruim', url: 'ftp://x' })).html, /Endereço inválido/);
  assert.match((await admin('/sistemas', { csrf, nome: 'App', url: site.url + 'app', loginUrl: 'http://outro.com/login', loginUsuario: 'teste', loginSenha: 'x' })).html, /mesmo endereço/);
  await admin('/sistemas', { csrf, nome: 'App de teste', url: site.url + 'app/?x=1', loginUrl: site.url + 'app/login', loginUsuario: 'teste', loginSenha: 'segredo123' });
  const telaSis = (await admin('/sistemas')).html;
  assert.ok(telaSis.includes(`<span class="endereco">${site.url.replace("http://", "")}app</span>`), 'endereço normalizado (sem barra final nem ?query)');
  assert.ok(!(await readFile(join(dados, 'sistemas.json'), 'utf8')).includes('segredo123'), 'senha do login fica cifrada');
  const idSis = /action="\/sistemas\/([0-9a-f-]{36})\/testar"/.exec(telaSis)[1];
  assert.match((await admin(`/sistemas/${idSis}/testar`, { csrf })).html, /Entrou como teste/, 'botão testar login');
  assert.match((await admin(`/sistemas/${idSis}`, { csrf, nome: 'App de teste', url: site.url + 'app', loginUrl: site.url + 'app/login', loginUsuario: 'teste', loginSenha: '', login2Usuario: 'comum' })).html, /senha do segundo usuário/);
  await admin(`/sistemas/${idSis}`, { csrf, nome: 'App de teste', url: site.url + 'app', loginUrl: site.url + 'app/login', loginUsuario: 'teste', loginSenha: '', login2Usuario: 'comum', login2Senha: 'comum123' });
  assert.ok(!(await readFile(join(dados, 'sistemas.json'), 'utf8')).includes('comum123'), 'senha do usuário comum fica cifrada');
  assert.match((await admin(`/sistemas/${idSis}/testar`, { csrf })).html, /Usuário comum: Entrou como comum/, 'testar login confere os dois usuários');
  assert.match((await admin(`/sistemas/${idSis}/testar`, { csrf })).html, /Entrou como teste/, 'editar sem digitar a senha mantém a senha salva');
  // Sistema com código de verificação (2 fatores) no login: o segredo fica cifrado e a Sonda gera o código.
  assert.match((await admin('/sistemas', { csrf, nome: 'App 2FA', url: site.url + 'app/dois', loginUrl: site.url + 'app/login', loginUsuario: 'teste2fa', loginSenha: 'segredo123', loginTotp: 'não é base32!' })).html, /Segredo do código de verificação inválido/);
  await admin('/sistemas', { csrf, nome: 'App 2FA', url: site.url + 'app/dois', loginUrl: site.url + 'app/login', loginUsuario: 'teste2fa', loginSenha: 'segredo123', loginTotp: `otpauth://totp/Teste:teste2fa?secret=${SEGREDO_2FA}&issuer=Teste` });
  const tela2fa = (await admin('/sistemas')).html;
  const id2fa = [...tela2fa.matchAll(/id="s-([0-9a-f-]{36})"/g)].find(m => tela2fa.slice(m.index, m.index + 300).includes('App 2FA'))[1];
  assert.ok(!(await readFile(join(dados, 'sistemas.json'), 'utf8')).includes(SEGREDO_2FA), 'segredo do código fica cifrado');
  assert.match((await admin(`/sistemas/${id2fa}/testar`, { csrf })).html, /Entrou como teste2fa[^<]*com o código de verificação/, 'testar login com código de verificação');
  assert.ok((await admin(`/sistemas/${id2fa}`)).html.includes('(salvo)'), 'a tela diz que o segredo está salvo, sem mostrar');
  await admin(`/sistemas/${id2fa}/remover`, { csrf });

  assert.match((await admin('/varreduras', { csrf, sistema: idSis, caminho: '../fora' })).html, /dentro do endereço/, 'caminho não sai do sistema');
  const novo = await admin('/usuarios', { csrf, nome: 'Ana Analista', login: 'ana', papel: 'analista' });
  const senhaAna = /<code class="senha-valor"[^>]*>([^<]+)</.exec(novo.html)?.[1];
  assert.ok(senhaAna, 'mostra a senha provisória');

  const r = await admin('/varreduras', { csrf, sistema: idSis, caminho: '/painel', max: '30' });
  assert.match(r.local || '', /^\/varreduras\/[0-9a-f-]{36}$/, 'inicia varredura: ' + r.html.slice(0, 200));
  assert.ok(await esperar(async () => !/class="atualizacao-viva/.test((await admin(r.local)).html)), 'varredura termina');
  const rel = (await admin(r.local)).html;
  assert.ok(rel.includes('Usuário comum abre página restrita') && rel.includes('/app/admin'), 'relatório mostra o controle de acesso quebrado');
  assert.ok(rel.includes('Página da área logada abre sem login'), 'relatório mostra página logada aberta sem login');
  assert.ok(rel.includes('Controle de acesso testado também com o usuário comum'), 'faixa de login fala do usuário comum');
  assert.ok(rel.includes('Login automático:</strong> Entrou como teste'), 'relatório mostra o login');
  for (const t of ['Possível SQL Injection', 'App de teste']) assert.ok(rel.includes(t), 'relatório tem ' + t);
  assert.ok(!site.visitados.includes('/busca'), 'não sai do caminho do sistema');
  assert.match((await admin(r.local + '/imprimir')).html, /class="folha-moldura"/);
  assert.ok(rel.includes("OWASP A03 · Injeção") && rel.includes("PCI DSS 6.2.4"), "falha mostra as normas");
  const mapa = (await admin(r.local + "/conformidade")).html;
  assert.ok(mapa.includes("OWASP Top 10 (2021)") && mapa.includes("Quebra de controle de acesso") && mapa.includes("PCI DSS 4.0") && mapa.includes("Art. 46"), "mapa de conformidade");
  assert.ok(rel.includes(r.local + "/conformidade"), "relatório leva ao mapa");
  assert.ok((await admin(r.local + "/imprimir")).html.includes("<h4>Normas</h4>"), "impressão tem as normas");
  assert.equal(JSON.parse((await admin(r.local + '.json')).html).situacao, 'concluída');

  // Gestão de falhas
  assert.match(rel, /prazo para corrigir/, 'mostra o prazo de correção');
  assert.match((await admin(r.local + '/tratar', { csrf, falha: 'sqli', estado: 'falso_positivo', nota: '' })).html, /escreva o motivo/, 'falso positivo pede o motivo');
  assert.equal((await admin(r.local + '/tratar', { csrf, falha: 'sqli', estado: 'falso_positivo', nota: 'Parâmetro <b>validado</b>' })).local, r.local + '?ok=tratada#f-sqli');
  const relTratado = (await admin(r.local)).html;
  assert.ok(relTratado.includes('Desconsideradas') && relTratado.includes('Parâmetro &#60;b&#62;validado&#60;/b&#62;'), 'falha desconsiderada aparece separada, com o motivo escapado');
  assert.equal(JSON.parse(await readFile(join(dados, 'tratamentos.json'), 'utf8'))[idSis].sqli.estado, 'falso_positivo', 'tratamento fica salvo');
  assert.ok((await admin(r.local + '/imprimir')).html.includes('doc-desconsideradas'), 'impressão lista as desconsideradas');
  await admin(r.local + '/tratar', { csrf, falha: 'sqli', estado: 'aberta' });
  assert.ok(!(await admin(r.local)).html.includes('id="grupo-desconsideradas"'), 'voltar para aberta tira das desconsideradas');
  assert.match((await admin('/configuracoes', { csrf, empresa: '', 'prazo-critica': '0', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' })).html, /entre 1 e 3650/, 'prazo inválido é recusado');
  await admin('/configuracoes', { csrf, empresa: '', 'prazo-critica': '3', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' });
  assert.equal(JSON.parse(await readFile(join(dados, 'preferencias.json'), 'utf8')).prazos['crítica'], 3, 'prazo fica salvo');
  // Fuso: servidor em UTC (como Linux de nuvem) mostra a hora de Brasília
  const horaBr = new Date().toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo', hour: '2-digit', minute: '2-digit' });
  const telaCfg = (await admin('/configuracoes')).html;
  assert.ok(telaCfg.includes('Automático: Brasília') && telaCfg.includes(horaBr), 'servidor em UTC usa Brasília por padrão');
  const prazosOk = { 'prazo-critica': '3', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' };
  assert.match((await admin('/configuracoes', { csrf, empresa: '', fuso: 'Europe/Paris', ...prazosOk })).html, /fuso horário da lista/, 'fuso fora da lista é recusado');
  await admin('/configuracoes', { csrf, empresa: '', fuso: 'America/Manaus', ...prazosOk });
  assert.ok((await admin('/configuracoes')).html.includes(new Date().toLocaleString('pt-BR', { timeZone: 'America/Manaus', hour: '2-digit', minute: '2-digit' })), 'troca o fuso na hora');
  await admin('/configuracoes', { csrf, empresa: '', fuso: '', ...prazosOk });
  assert.ok(!JSON.parse(await readFile(join(dados, 'preferencias.json'), 'utf8')).fuso, 'automático não grava fuso');

  const ana = navegador();
  await ana('/login', { login: 'ana', senha: senhaAna });
  assert.equal((await ana('/')).local, '/conta', 'senha provisória obriga a trocar');
  const csrfAna = /name="csrf" value="([a-f0-9]+)"/.exec((await ana('/conta')).html)[1];
  assert.equal((await ana('/conta', { csrf: csrfAna, atual: senhaAna, senha: 'nova-senha-da-ana', senha2: 'nova-senha-da-ana' })).local, '/?ok=senha');
  for (const p of ['/usuarios', '/sistemas', '/atualizacoes', '/configuracoes']) assert.equal((await ana(p)).status, 403, 'analista não acessa ' + p);
  assert.ok(!(await ana(r.local)).html.includes('/excluir'), 'analista não exclui varredura');
  assert.equal((await ana(r.local + '/tratar', { csrf: csrfAna, falha: 'sqli', estado: 'risco_aceito', nota: 'x' })).status, 403, 'analista não aceita risco');
  assert.equal((await ana(r.local + '/tratar', { csrf: csrfAna, falha: 'sqli', estado: 'em_correcao', nota: 'CHG-1' })).status, 303, 'analista marca em correção');
  assert.ok((await ana(r.local)).html.includes('Em correção'), 'relatório mostra em correção');
  // Testar de novo só uma falha
  assert.ok((await admin(r.local)).html.includes('Testar de novo só esta falha'), 'botão de testar de novo');
  assert.equal((await admin(r.local + '/retestar', { csrf, falha: 'sqli' })).local, r.local + '?ok=retestada#f-sqli');
  assert.match((await admin(r.local)).html, /Testada de novo em [^<]+ por Admin Teste: <strong>continua<\/strong>/, 'reteste confirma que a falha continua');
  assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('falha_retestada'), 'auditoria registra o reteste');
  // Horário proibido: agora está dentro dele
  const hm = d => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  const sisBase = { csrf, nome: 'App de teste', url: site.url + 'app', loginUrl: site.url + 'app/login', loginUsuario: 'teste', loginSenha: '' };
  const deAgora = hm(new Date(Date.now() - 3600e3)); const ateAgora = hm(new Date(Date.now() + 3600e3));
  assert.match((await admin(`/sistemas/${idSis}`, { ...sisBase, bloqueioDe: deAgora, bloqueioAte: '' })).html, /começo e o fim do horário proibido/);
  assert.match((await admin(`/sistemas/${idSis}`, { ...sisBase, bloqueioDe: deAgora, bloqueioAte: ateAgora, agendaFreq: 'diaria', agendaHora: hm(new Date()), agendaMax: '10' })).html, /cai dentro do horário proibido/, 'agenda não pode cair no horário proibido');
  await admin(`/sistemas/${idSis}`, { ...sisBase, bloqueioDe: deAgora, bloqueioAte: ateAgora });
  assert.ok((await admin('/sistemas')).html.includes(`não testa das ${deAgora} às ${ateAgora}`), 'lista mostra o horário proibido');
  assert.match((await admin('/varreduras', { csrf, sistema: idSis, caminho: '' })).html, /não pode ser testado agora/, 'não inicia varredura no horário proibido');
  assert.match((await admin(r.local + '/retestar', { csrf, falha: 'sqli' })).html, /não pode ser testado agora/, 'nem reteste');
  await admin(`/sistemas/${idSis}`, sisBase);
  assert.ok(!(await admin('/sistemas')).html.includes('não testa das'), 'apagar o horário libera o dia todo');
  console.log('ok: testar de novo só uma falha e horário proibido');
  // Janela de manutenção (o servidor de teste roda em UTC: o campo datetime-local é a hora UTC)
  {
    const campoData = ms => new Date(ms).toISOString().slice(0, 16);
    assert.match((await admin(`/sistemas/${idSis}`, { ...sisBase, manutencaoAte: campoData(Date.now() + 40 * 864e5) })).html, /no máximo 30 dias/, 'janela longa demais é recusada');
    assert.match((await admin(`/sistemas/${idSis}`, { ...sisBase, manutencaoDe: campoData(Date.now() + 7200e3), manutencaoAte: campoData(Date.now() + 3600e3) })).html, /terminar depois de começar/);
    await admin(`/sistemas/${idSis}`, { ...sisBase, manutencaoDe: campoData(Date.now() + 864e5), manutencaoAte: campoData(Date.now() + 2 * 864e5), manutencaoMotivo: 'troca de servidor' });
    assert.ok((await admin('/sistemas')).html.includes('manutenção marcada para'), 'lista mostra a manutenção marcada');
    await admin(`/sistemas/${idSis}`, { ...sisBase, manutencaoAte: campoData(Date.now() + 2 * 3600e3), manutencaoMotivo: 'troca de servidor' });
    const lista = (await admin('/sistemas')).html;
    assert.ok(lista.includes('manutenção até'), 'lista mostra o sistema em manutenção');
    assert.match((await admin('/varreduras', { csrf, sistema: idSis, caminho: '' })).html, /está em manutenção até [^<]+\(troca de servidor\)/, 'não inicia varredura na manutenção');
    assert.match((await admin(r.local + '/retestar', { csrf, falha: 'sqli' })).html, /está em manutenção/, 'nem reteste');
    assert.match((await admin(`/sistemas/${idSis}`)).html, /name="manutencaoMotivo"[^>]*value="troca de servidor"/, 'o formulário mostra a janela atual');
    assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('manutenção até'), 'auditoria registra a janela');
    await admin(`/sistemas/${idSis}`, sisBase);
    assert.ok(!(await admin('/sistemas')).html.includes('manutenção até'), 'apagar a janela encerra a manutenção');
    console.log('ok: janela de manutenção');
  }
  // Evolução do sistema e relatório executivo (qualquer usuário vê)
  assert.ok((await ana('/')).html.includes(`/evolucao/${idSis}`), 'visão geral leva para a evolução');
  const evo = (await ana(`/evolucao/${idSis}`)).html;
  assert.ok(evo.includes('Varredura por varredura') && evo.includes('Abertas agora') && evo.includes('class="grafico"'), 'tela de evolução com gráfico e tabela');
  assert.equal((await ana('/evolucao/00000000-0000-4000-8000-000000000000')).status, 404);
  const exe = (await ana('/executivo')).html;
  assert.ok(exe.includes('Situação dos sistemas') && exe.includes('App de teste') && exe.includes('Últimos 30 dias'), 'relatório executivo');
  assert.ok(!exe.includes('<script'), 'relatório executivo sem script');
  assert.ok((await ana('/executivo?dias=365')).html.includes('Últimos 12 meses'));
  assert.ok((await ana('/executivo?dias=7')).html.includes('Últimos 30 dias'), 'período fora da lista volta para 30 dias');
  console.log('ok: evolução do sistema e relatório executivo');
  // Chamados no Jira
  assert.equal((await ana('/chamados')).status, 403, 'analista não configura chamados');
  assert.ok(!(await admin(r.local)).html.includes('Abrir chamado no'), 'sem configuração, sem botão');
  const urlJira = `http://127.0.0.1:${apiJira.address().port}`;
  const cj = { csrf, tipo: 'jira', url: urlJira, projeto: 'SEG', tipoItem: '', usuario: 'sonda@exemplo.com' };
  assert.match((await admin('/chamados', { ...cj, projeto: 'seg/../x', token: 'tok-jira' })).html, /chave do projeto/, 'projeto inválido é recusado');
  assert.match((await admin('/chamados', { ...cj, token: 'errado', testar: '1' })).html, /o teste falhou: O Jira recusou o login/, 'teste mostra token errado');
  assert.match((await admin('/chamados', { ...cj, token: 'tok-jira', testar: '1' })).html, /Conectado ao projeto Segurança/, 'teste da conexão');
  assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes('tok-jira'), 'token fica cifrado');
  assert.match((await admin('/chamados', { ...cj, url: 'http://127.0.0.2:9', token: '' })).html, /token de novo/, 'mudou o endereço: o token salvo não vai para o novo');
  assert.match((await admin('/chamados', { ...cj, token: '' })).html, /Chamados salvos/, 'mesmo endereço mantém o token');
  assert.ok((await ana(r.local)).html.includes('Abrir chamado no Jira'), 'botão aparece na falha');
  assert.equal((await ana(r.local + '/chamado', { csrf: csrfAna, falha: 'sqli' })).local, r.local + '?ok=chamado#f-sqli');
  assert.equal(jira.length, 1, 'um chamado aberto');
  const fj = jira[0].fields;
  assert.equal(fj.project.key, 'SEG'); assert.ok(fj.summary.startsWith("[Sonda] App de teste: Possível SQL Injection"), "título do chamado");
  assert.ok(fj.description.includes('Como corrigir:') && fj.description.includes(r.local), 'chamado leva a correção e o link do relatório');
  const relCh = (await ana(r.local)).html;
  assert.ok(relCh.includes('>SEG-1</a> no Jira') && relCh.includes('Chamado SEG-1'), 'falha mostra o chamado e fica em correção');
  await ana(r.local + '/chamado', { csrf: csrfAna, falha: 'sqli' });
  assert.equal(jira.length, 1, 'não abre dois chamados para a mesma falha');
  await admin(r.local + '/tratar', { csrf, falha: 'sqli', estado: 'em_correcao', nota: 'Chamado SEG-1, previsão sexta' });
  assert.ok((await admin(r.local)).html.includes('>SEG-1</a>'), 'mudar a nota mantém o link do chamado');
  assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('chamado_aberto'), 'auditoria registra o chamado');
  // Chamado automático para falha nova
  await admin('/chamados', { ...cj, token: '', autoAtivo: '1', autoMinimo: 'baixa', autoComentar: '1' });
  assert.ok((await admin('/chamados')).html.match(/name="autoAtivo" value="1" checked/), 'opção automática fica salva');
  await admin('/sistemas', { csrf, nome: 'Auto chamado', url: site.url.replace(/\/$/, '') });
  const telaAc = (await admin('/sistemas')).html; let idAc;
  for (const mm of telaAc.matchAll(/id="s-([0-9a-f-]{36})"/g)) if (telaAc.slice(mm.index, mm.index + 300).includes('Auto chamado')) idAc = mm[1];
  const antesAuto = jira.length;
  const rAc = await admin('/varreduras', { csrf, sistema: idAc, caminho: '', max: '3', perfil: 'rapida' });
  assert.ok(await esperar(async () => !/class="atualizacao-viva/.test((await admin(rAc.local)).html)), 'varredura do chamado automático termina');
  assert.ok(await esperar(() => jira.length > antesAuto, 10000), 'abre chamado sozinho para as falhas novas');
  const autos = jira.slice(antesAuto);
  assert.ok(autos.length <= 10 && autos.every(x => x.fields.summary.startsWith('[Sonda] Auto chamado:') && x.fields.description.includes('automaticamente')), 'chamados automáticos do sistema certo, no máximo 10');
  assert.match((await admin(rAc.local)).html, />SEG-\d+<\/a> no Jira/, 'o relatório mostra o chamado aberto');
  assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('(automático)'), 'auditoria marca o chamado automático');
  await admin(`/sistemas/${idAc}/remover`, { csrf });
  console.log('ok: chamado automático para falha nova');
  // Link do relatório para quem não tem conta
  {
    assert.notEqual((await ana(r.local + '/compartilhar', { csrf: csrfAna, dias: '1' })).html?.includes('/r/'), true, 'analista não cria link');
    const criar = async extra => /(http:\/\/[^<\s]+\/r\/[A-Za-z0-9_-]+)/.exec((await admin(r.local + '/compartilhar', { csrf, dias: '1', ...extra })).html)?.[1];
    const link = await criar({});
    assert.ok(link, 'admin cria o link e ele aparece uma vez');
    const aberto = await fetch(link); const htmlLink = await aberto.text();
    assert.ok(aberto.ok && htmlLink.includes('App de teste') && htmlLink.includes('Possível SQL Injection') && htmlLink.includes('Link compartilhado'), 'o link abre a versão para imprimir sem login');
    assert.ok(!htmlLink.includes('<pre class="evidencia') && !htmlLink.includes('Admin Teste') && aberto.headers.get('cache-control') === 'no-store', 'sem evidências, sem o nome de quem executou e sem cache');
    assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes(link.split('/r/')[1]), 'o token fica guardado só como hash');
    const comEvid = await criar({ evidencia: '1' });
    assert.ok((await (await fetch(comEvid)).text()).includes('<pre class="evidencia'), 'com a opção, leva as evidências');
    const relLinks = (await admin(r.local)).html;
    assert.ok(relLinks.includes('aberto 1 vez') && relLinks.includes('com evidências'), 'o relatório lista os links e quantas vezes abriram');
    const idLink = /compartilhar\/revogar\?link=([0-9a-f-]{36})/.exec(relLinks)[1];
    await admin(r.local + '/compartilhar/revogar?link=' + idLink, { csrf });
    const restantes = [link, comEvid].map(async l => (await fetch(l)).status);
    assert.deepEqual((await Promise.all(restantes)).sort(), [200, 404], 'revogar derruba só aquele link');
    assert.equal((await fetch(BASE + '/r/' + 'x'.repeat(32))).status, 404, 'token inventado não abre');
    assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('link_aberto'), 'cada abertura vai para a auditoria');
    console.log('ok: link do relatório para quem não tem conta');
  }
  // Planilha das falhas
  {
    const planilha = await fetch(BASE + '/falhas.csv?gravidade=alta', { headers: { cookie: ana.cookie() } });
    const texto = await planilha.text();
    assert.ok(planilha.headers.get('content-type').startsWith('text/csv') && /attachment; filename="sonda-falhas-/.test(planilha.headers.get('content-disposition')), 'baixa como arquivo CSV');
    assert.ok(texto.includes('"App de teste"') && texto.includes('Possível SQL Injection') && !texto.includes('"Média"'), 'analista baixa as falhas a partir de alta');
    const daVarredura = await (await fetch(BASE + '/falhas.csv?varredura=' + r.local.split('/').pop(), { headers: { cookie: ana.cookie() } })).text();
    assert.ok(daVarredura.includes('"App de teste"'), 'planilha de uma varredura só');
    assert.ok((await admin('/')).html.includes('action="/falhas.csv"') && (await admin(r.local)).html.includes('/falhas.csv?varredura='), 'botões na visão geral e no relatório');
    assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('falhas_exportadas'), 'exportação vai para a auditoria');
    console.log('ok: planilha das falhas');
  }
  // Retenção: detalhes de varreduras antigas são apagados, contagens ficam
  {
    const salvo = await admin('/configuracoes', { csrf, empresa: '', retencao: '12', ...prazosOk });
    assert.match(salvo.html, /1 varredura antiga perdeu os detalhes/, 'ao ligar, já limpa o que passou do prazo');
    const antiga = JSON.parse(await readFile(join(dados, 'varreduras', ANTIGA + '.json'), 'utf8'));
    assert.ok(antiga.enxugada && antiga.achados.length === 1 && antiga.achados[0].id === 'sqli' && !JSON.stringify(antiga).includes('123'), 'fica um registro por tipo de falha, sem evidência nem endereço');
    const recente = JSON.parse(await readFile(join(dados, 'varreduras', r.local.split('/').pop() + '.json'), 'utf8'));
    assert.ok(!recente.enxugada && recente.achados.some(a => a.evidencia), 'varredura recente fica inteira');
    const tela = (await admin('/varreduras/' + ANTIGA)).html;
    assert.ok(tela.includes('Detalhes apagados em') && tela.includes('Possível SQL Injection') && tela.includes('Endereço e evidência apagados'), 'o relatório avisa e ainda mostra o tipo de falha');
    assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('varreduras_enxugadas'), 'a limpeza vai para a auditoria');
    assert.match((await admin('/configuracoes', { csrf, empresa: '', retencao: '5', ...prazosOk })).html, /quanto tempo guardar/, 'prazo fora da lista é recusado');
    await admin('/configuracoes', { csrf, empresa: '', retencao: '0', ...prazosOk });
    console.log('ok: retenção das varreduras antigas');
  }
  await admin(r.local + '/tratar', { csrf, falha: 'sqli', estado: 'aberta' });
  await admin('/chamados', { csrf, tipo: '' });
  assert.ok(!(await admin(r.local)).html.includes('Abrir chamado no'), 'desligar tira o botão');
  console.log('ok: chamado no Jira a partir da falha');
  assert.ok(!(await ana('/')).html.includes('Nova versão'), 'analista não vê aviso de atualização');

  const idAna = /action="\/usuarios\/([0-9a-f-]{36})\/ativo"/.exec((await admin('/usuarios')).html)[1];
  await admin(`/usuarios/${idAna}/ativo`, { csrf });
  assert.equal((await ana('/')).local, '/login', 'desativar derruba a sessão na hora');

  // Empresa configurável pela tela
  await admin('/configuracoes', { csrf, empresa: 'ACME <Teste>\nLtda', 'prazo-critica': '3', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' });
  assert.ok((await admin('/')).html.includes('<span class="marca-empresa">ACME &#60;Teste&#62; Ltda</span>'), 'nome da empresa aparece no menu, escapado');
  assert.ok((await readFile(join(dados, 'preferencias.json'), 'utf8')).includes('ACME'), 'empresa fica salva');
  const cfgErro = await admin('/configuracoes', { csrf, empresa: 'Outra Ltda', 'prazo-critica': '0', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' });
  assert.ok(cfgErro.status === 400 && cfgErro.html.includes('value="Outra Ltda"') && cfgErro.html.includes('value="0"'), 'com erro, a tela volta com o que foi digitado');
  assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes('Outra'), 'com erro, nada é salvo');
  assert.ok((await admin('/configuracoes')).html.includes('Voltar aos sugeridos'), 'oferece voltar aos prazos sugeridos');
  await admin('/configuracoes/prazos-sugeridos', { csrf });
  const prefSug = JSON.parse(await readFile(join(dados, 'preferencias.json'), 'utf8'));
  assert.ok(prefSug.prazos['crítica'] === 7 && prefSug.empresa.includes('ACME'), 'volta só os prazos, sem mexer no resto');
  await admin('/configuracoes', { csrf, empresa: 'ACME <Teste>\nLtda', 'prazo-critica': '3', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' });
  console.log('ok: configurações (erro mantém o digitado, prazos sugeridos)');

  const aud = (await admin('/auditoria')).html;
  for (const t of ['Instalou o sistema', 'Iniciou varredura', 'Login recusado', 'Criou usuário', 'Cadastrou sistema', 'Testou login de sistema', 'Tratou falha']) assert.ok(aud.includes(t), 'auditoria registra ' + t);
  assert.ok(aud.includes('senha incorreta') && aud.includes('Logins recusados'), 'login recusado diz o motivo e aparece no topo');
  const audSist = (await admin('/auditoria?acao=sistemas')).html;
  assert.ok(audSist.includes('Cadastrou sistema') && !audSist.includes('Instalou o sistema'), 'filtro por ação');
  const audBusca = (await admin('/auditoria?busca=' + encodeURIComponent('Criou usu'))).html;
  assert.ok(audBusca.includes('Criou usuário') && !audBusca.includes('Cadastrou sistema'), 'procurar na auditoria');
  const csv = await fetch(BASE + '/auditoria/exportar?acao=acessos', { headers: { cookie: admin.cookie() } });
  const csvBytes = Buffer.from(await csv.arrayBuffer()); const csvTxt = csvBytes.toString('utf8');
  assert.ok(csv.headers.get('content-type').startsWith('text/csv') && csvBytes.subarray(0, 3).equals(Buffer.from([0xEF, 0xBB, 0xBF])) && csvTxt.includes('"Login recusado"') && !csvTxt.includes('Cadastrou sistema'), 'baixa a auditoria filtrada em planilha');
  assert.ok((await admin('/auditoria')).html.includes('Baixou a auditoria'), 'baixar a auditoria fica registrado');
  // Auditoria encadeada: mexer no arquivo à mão aparece na tela.
  const ARQ_AUD = join(dados, 'auditoria.jsonl');
  assert.ok((await admin('/auditoria')).html.includes('Registros conferidos'), 'auditoria íntegra');
  const audOriginal = await readFile(ARQ_AUD, 'utf8');
  await writeFile(ARQ_AUD, audOriginal.replace('"acao":"sistema_add","detalhe":"', '"acao":"sistema_add","detalhe":"X'));
  assert.match((await admin('/auditoria')).html, /A auditoria foi mexida fora da Sonda[^]*foi alterado depois de gravado/, 'percebe registro alterado');
  const linhasAud = audOriginal.trimEnd().split('\n');
  await writeFile(ARQ_AUD, [...linhasAud.slice(0, 3), ...linhasAud.slice(4)].join('\n') + '\n');
  assert.match((await admin('/auditoria')).html, /Sumiram registros/, 'percebe registro apagado do meio');
  await writeFile(ARQ_AUD, linhasAud.slice(0, -2).join('\n') + '\n');
  assert.match((await admin('/auditoria')).html, /Os últimos 2 registros foram apagados/, 'percebe registros apagados do fim');
  await writeFile(ARQ_AUD, audOriginal);
  assert.ok((await admin('/auditoria')).html.includes('Registros conferidos'), 'arquivo de volta confere de novo');
  console.log('ok: auditoria encadeada (alteração, apagado no meio e no fim)');
  console.log('ok: auditoria com busca, filtros e planilha');
  await admin(r.local + '/excluir', { csrf });
  assert.equal((await admin(r.local)).status, 404, 'admin exclui varredura');

  // CF-Connecting-IP só vale vindo dos endereços da Cloudflare: forjado de outro lugar, é ignorado.
  await fetch(BASE + '/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.9' }, body: 'login=teste-cf&senha=errada' });
  const linhaCf = (await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).split(String.fromCharCode(10)).find(l => l.includes('teste-cf'));
  assert.ok(linhaCf && !linhaCf.includes('203.0.113.9') && linhaCf.includes('127.0.0.1'), 'não confia em CF-Connecting-IP forjado');
  console.log('ok: IP real atrás da Cloudflare (cabeçalho forjado é ignorado)');

  // --- API pelo Swagger/OpenAPI ---
  assert.match((await admin('/sistemas', { csrf, nome: 'API', url: site.url + 'api', openapi: 'http://outro.exemplo/openapi.json' })).html, /mesmo site do sistema/, 'especificação de outro site é recusada');
  await admin('/sistemas', { csrf, nome: 'API de teste', url: site.url + 'api', openapi: site.url + 'openapi.json' });
  const telaApi = (await admin('/sistemas')).html;
  const idApi = [...telaApi.matchAll(/id="s-([0-9a-f-]{36})"/g)].find(m => telaApi.slice(m.index, m.index + 300).includes('API de teste'))[1];
  const va = await admin('/varreduras', { csrf, sistema: idApi, caminho: '', max: '5' });
  assert.ok(await esperar(async () => !/class="atualizacao-viva/.test((await admin(va.local)).html), 120000), 'varredura da API termina');
  const relApi = (await admin(va.local)).html;
  assert.ok(relApi.includes('API (Swagger)') && relApi.includes('rotas lidas de'), 'relatório diz que leu a especificação');
  assert.ok(relApi.includes('/api/busca') && relApi.includes('Rota da API responde sem autenticação'), 'acha as falhas da API');
  console.log('ok: API pelo Swagger/OpenAPI');

  // --- Descobrir sistemas pelos certificados públicos ---
  assert.match((await admin('/sistemas/descobrir', { csrf, dominio: 'não é domínio' })).html, /Domínio inválido/);
  await admin('/sistemas', { csrf, nome: 'Site www', url: 'https://www.exemplo.test' });
  assert.equal((await admin('/sistemas/descobrir', { csrf, dominio: 'https://exemplo.test/', avisar: '1' })).local, '/sistemas/descobrir');
  assert.ok(await esperar(async () => (await admin('/sistemas/descobrir')).html.includes('homologacao.exemplo.test'), 20000), 'mostra os nomes achados');
  const desc = (await admin('/sistemas/descobrir')).html;
  assert.ok(!desc.includes('outro.site.test') && !desc.includes('*.exemplo'), 'só nomes do domínio, sem curinga');
  assert.ok(/homologacao\.exemplo\.test<\/span><span class="selo selo--aviso"/.test(desc), 'marca o nome de homologação');
  assert.ok(desc.includes('não respondem mais'), 'separa os nomes que não existem no DNS');
  assert.ok(JSON.parse(await readFile(join(dados, 'preferencias.json'), 'utf8')).descoberta.avisar === true, 'guarda a opção de procurar toda semana');
  const novoPre = (await admin('/sistemas/novo?url=https%3A%2F%2Fhomologacao.exemplo.test&nome=homologacao.exemplo.test')).html;
  assert.ok(novoPre.includes('value="https://homologacao.exemplo.test"'), 'cadastrar já vem com o endereço');
  const telaWww = (await admin('/sistemas')).html; const mW = [...telaWww.matchAll(/id="s-([0-9a-f-]{36})"/g)].find(m => telaWww.slice(m.index, m.index + 300).includes('Site www'));
  await admin(`/sistemas/${mW[1]}/remover`, { csrf });
  console.log('ok: descobrir sistemas (certificados públicos)');

  // --- Perfil "Só configuração": não manda nada nos parâmetros ---
  const vc = await admin('/varreduras', { csrf, sistema: idSis, caminho: '', perfil: 'configuracao' });
  assert.ok(await esperar(async () => !/class="atualizacao-viva/.test((await admin(vc.local)).html), 120000), 'varredura só de configuração termina');
  const jc = JSON.parse((await admin(vc.local + '.json')).html);
  assert.ok(jc.perfil === 'configuracao' && jc.parametros === 0 && !jc.achados.some(x => /sqli|xss|cmd|ssti|crlf/.test(x.id)) && jc.achados.some(x => x.id === 'arquivo_sensivel'), 'só configuração: acha cabeçalhos e não testa injeção');
  assert.ok((await admin(vc.local)).html.includes('Só configuração'), 'relatório mostra o perfil');
  console.log('ok: perfis de varredura (só configuração)');

  // --- Integração com o pipeline (CI/CD) e SARIF ---
  const criada = (await admin('/integracoes', { csrf, nome: 'Pipeline da API', sistema: idApi })).html;
  const CHAVE = /(sonda_[A-Za-z0-9_-]{43})/.exec(criada)?.[1];
  assert.ok(CHAVE && criada.includes('Copie agora'), 'mostra a chave uma vez');
  assert.ok(!(await admin('/integracoes')).html.includes(CHAVE) && !(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes(CHAVE), 'a chave não volta para a tela nem fica gravada');
  const api = async (caminho, { chave = CHAVE, corpo } = {}) => {
    const r = await fetch(BASE + caminho, { method: corpo ? 'POST' : 'GET', headers: { authorization: 'Bearer ' + chave, ...(corpo && { 'content-type': 'application/json' }) }, body: corpo && JSON.stringify(corpo) });
    return { status: r.status, tipo: r.headers.get('content-type'), j: await r.json() };
  };
  assert.equal((await api('/api/sistemas', { chave: 'sonda_' + 'x'.repeat(43) })).status, 401, 'chave errada não entra');
  assert.deepEqual((await api('/api/sistemas')).j.map(x => x.nome), ['API de teste'], 'a chave só vê o sistema dela');
  assert.equal((await api('/api/varreduras', { corpo: { sistema: 'App de teste' } })).status, 404, 'não varre sistema fora da chave');
  assert.equal((await api('/api/varreduras/' + r.local.split('/').pop())).status, 404, 'não lê varredura de outro sistema');
  const ini = await api('/api/varreduras', { corpo: { sistema: 'api de teste', max: 5 } });
  assert.equal(ini.status, 201, 'começa a varredura pelo nome');
  assert.ok(await esperar(async () => (await api('/api/varreduras/' + ini.j.id)).j.situacao !== 'rodando', 120000), 'varredura pela API termina');
  const res = (await api(`/api/varreduras/${ini.j.id}?falharEm=alta`)).j;
  assert.ok(res.situacao === 'concluída' && res.aprovada === false && res.abertas.alta + res.abertas['crítica'] > 0 && /falha/.test(res.motivo), 'barra o pipeline com falha alta aberta');
  assert.equal((await api(`/api/varreduras/${ini.j.id}?falharEm=nenhuma`)).status, 400);
  const sarif = await api(`/api/varreduras/${ini.j.id}/sarif`);
  const run = sarif.j.runs[0];
  assert.ok(sarif.tipo.startsWith('application/sarif+json') && sarif.j.version === '2.1.0' && run.tool.driver.name === 'Sonda', 'SARIF 2.1.0');
  assert.ok(run.results.length && run.results.every(x => run.tool.driver.rules.some(rr => rr.id === x.ruleId) && x.locations[0].physicalLocation.artifactLocation.uri && x.partialFingerprints['sonda/v1']), 'cada resultado tem regra, local e impressão digital');
  assert.ok(run.tool.driver.rules.some(rr => rr.properties.tags.some(t => t.startsWith('external/cwe/')) && Number(rr.properties['security-severity']) >= 7), 'regras com CWE e nota de gravidade');
  assert.ok((await admin('/auditoria')).html.includes('Integração Pipeline da API') || (await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('api:pipeline-da-api'), 'auditoria mostra de onde veio a varredura');
  const idChave = /name="id" value="([0-9a-f-]{36})"/.exec((await admin('/integracoes')).html)[1];
  assert.equal((await admin('/integracoes/revogar', { csrf, id: idChave })).local, '/integracoes?ok=revogada');
  assert.equal((await api('/api/sistemas')).status, 401, 'chave revogada para na hora');
  console.log('ok: integração com o pipeline (chave, API e SARIF)');

  // --- Acesso só pela Cloudflare ---
  assert.ok((await admin('/endereco')).html.includes('Acesso só pela Cloudflare'));
  assert.match((await admin('/endereco/so-cloudflare', { csrf, ligar: '1' })).html, /só aceita conexões que venham da Cloudflare/);
  assert.equal(JSON.parse(await readFile(join(dados, 'config.json'), 'utf8')).soCloudflare, true, 'fica salvo no config.json');
  assert.ok((await fetch(BASE + '/login')).ok, 'o próprio servidor continua acessando');
  const deOutroIp = await new Promise(ok => {
    const q = http.get({ host: '127.0.0.1', port: PORTA, path: '/login', localAddress: '127.0.0.2' }, () => ok('respondeu'));
    q.on('error', e => ok(e.code === 'EADDRNOTAVAIL' || e.code === 'EINVAL' ? 'sem-127.0.0.2' : 'cortada'));
  });
  assert.ok(deOutroIp !== 'respondeu', 'conexão que não vem da Cloudflare é cortada');
  await admin('/endereco/so-cloudflare', { csrf, ligar: '0' });
  assert.ok(!('soCloudflare' in JSON.parse(await readFile(join(dados, 'config.json'), 'utf8'))), 'desligar tira do config.json');
  console.log(`ok: acesso só pela Cloudflare${deOutroIp === 'sem-127.0.0.2' ? ' (sem 127.0.0.2 nesta máquina: corte não testado)' : ''}`);

  // --- Avisos e varredura agendada ---
  // Site HTTPS com certificado que vence em 5 dias: a conferência diária precisa avisar.
  const { autoassinado } = await import('../app/dominio.js');
  const certCurto = autoassinado(['localhost'], 5);
  const siteCert = https.createServer({ cert: certCurto.cert, key: certCurto.chave }, (req, res) => res.end('ok'));
  await new Promise(r => siteCert.listen(0, '127.0.0.1', r));
  const urlCurto = `https://localhost:${siteCert.address().port}/`;
  const dadosCurto = { csrf, nome: 'Portal com certificado curto', url: urlCurto };
  assert.match((await admin('/sistemas', { ...dadosCurto, responsavelNome: 'Equipe do Portal' })).html, /Informe o e-mail do responsável/, 'responsável sem e-mail é recusado');
  assert.match((await admin('/sistemas', { ...dadosCurto, responsavelEmails: 'nao-e-email' })).html, /E-mail do responsável inválido/);
  await admin('/sistemas', { ...dadosCurto, responsavelNome: 'Equipe do Portal', responsavelEmails: 'portal@empresa.com.br, ti@empresa.com.br' });
  const telaComResp = (await admin('/sistemas')).html;
  assert.ok(telaComResp.includes('Equipe do Portal'), 'a lista mostra o responsável');
  assert.match((await admin('/avisos')).html, /Nenhum canal ligado/, 'avisa quando nenhum canal está ligado');
  assert.match((await admin('/avisos', { csrf, minimo: 'alta', telegramAtivo: '1', telegramToken: 'ruim', telegramChat: '1' })).html, /Token do bot do Telegram inválido/);
  assert.match((await admin('/avisos', { csrf, minimo: 'alta', emailAtivo: '1', smtpServidor: 'smtp.empresa.com.br', smtpPorta: '25', smtpSeguranca: 'nenhuma', smtpUsuario: 'x', smtpSenha: 'y', smtpDe: 'a@empresa.com.br', smtpPara: 'b@empresa.com.br' })).html, /senha iria aberta/, 'recusa senha de e-mail sem criptografia');
  const TOKEN_TG = '123456789:' + 'B'.repeat(35);
  // E-mail ligado com "ti@" nos destinatários gerais: o responsável "ti@" não recebe duas vezes; "portal@" recebe só o do seu sistema.
  const teste = await admin('/avisos', { csrf, minimo: 'baixa', endereco: 'https://sonda.empresa.com.br', atrasadas: '1', certificados: '1', telegramAtivo: '1', telegramToken: TOKEN_TG, telegramChat: '-1001234', testar: 'telegram',
    emailAtivo: '1', smtpServidor: '127.0.0.1', smtpPorta: String(smtpFalso.address().port), smtpSeguranca: 'nenhuma', smtpDe: 'sonda@empresa.com.br', smtpPara: 'ti@empresa.com.br' });
  assert.match(teste.html, /Aviso de teste enviado por Telegram/);
  const tgTeste = telegram.findLast(t => t.text?.includes('aviso de teste'));
  assert.ok(tgTeste?.url === `/bot${TOKEN_TG}/sendMessage` && tgTeste.chat_id === '-1001234', 'o teste chega no Telegram');
  assert.ok(await esperar(() => telegram.some(t => /Certificado HTTPS perto de vencer/.test(t.text) && /Portal com certificado curto/.test(t.text) && /vence em [45] dias/.test(t.text)), 15000), 'avisa o certificado perto de vencer');
  const avisosCert = telegram.filter(t => /Certificado HTTPS perto de vencer/.test(t.text)).length;
  await new Promise(r => setTimeout(r, 1500));
  assert.equal(telegram.filter(t => /Certificado HTTPS perto de vencer/.test(t.text)).length, avisosCert, 'não repete o aviso do certificado no mesmo dia');
  siteCert.close();
  console.log('ok: aviso de certificado HTTPS perto de vencer');
  assert.ok(await esperar(() => emails.some(e => e.para.join() === 'portal@empresa.com.br' && /Portal com certificado curto: certificado HTTPS perto de vencer/.test(e.texto)), 10000), 'o responsável recebe o aviso do certificado do seu sistema');
  assert.ok(emails.some(e => e.para.join() === 'ti@empresa.com.br' && /certificado/i.test(e.texto)), 'os destinatários gerais também recebem');
  assert.ok(!emails.some(e => e.para.includes('ti@empresa.com.br') && e.para.includes('portal@empresa.com.br')), 'quem já é destinatário geral não recebe de novo como responsável');
  let idCurto; for (const mm of telaComResp.matchAll(/id="s-([0-9a-f-]{36})"/g)) if (telaComResp.slice(mm.index, mm.index + 400).includes('certificado curto')) idCurto = mm[1];
  assert.match((await admin(`/sistemas/${idCurto}`)).html, /Último aviso entregue/, 'o cadastro mostra que o aviso ao responsável chegou');
  console.log('ok: responsável pelo sistema recebe por e-mail');
  assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes(TOKEN_TG), 'token do bot fica cifrado');
  // Webhook genérico: o mesmo servidor falso recebe o POST (fica ligado junto com o Telegram)
  const urlHook = `http://127.0.0.1:${apiTelegram.address().port}/hook-sonda`;
  const comHook = await admin('/avisos', { csrf, minimo: 'baixa', endereco: 'https://sonda.empresa.com.br', atrasadas: '1', certificados: '1', telegramAtivo: '1', telegramChat: '-1001234',
    emailAtivo: '1', smtpServidor: '127.0.0.1', smtpPorta: String(smtpFalso.address().port), smtpSeguranca: 'nenhuma', smtpDe: 'sonda@empresa.com.br', smtpPara: 'ti@empresa.com.br',
    webhookAtivo: '1', webhookUrl: urlHook, webhookSegredo: 'assina-sonda', testar: 'webhook' });
  assert.match(comHook.html, /Aviso de teste enviado por Webhook/);
  assert.ok(telegram.some(t => t.url === '/hook-sonda' && t.origem === 'sonda' && t.titulo === 'Sonda: aviso de teste'), 'o webhook recebe o JSON');
  assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes('hook-sonda'), 'endereço do webhook fica cifrado');
  assert.match((await admin('/avisos', { csrf, minimo: 'baixa', slackAtivo: '1', slackUrl: 'https://outro-site.com/x' })).html, /webhook do Slack inválido/);
  const telaAv = (await admin('/avisos')).html;
  assert.ok(!telaAv.includes(TOKEN_TG) && telaAv.includes('Último envio deu certo') && telaAv.includes('Funcionando') && !telaAv.includes('Nenhum canal ligado'), 'token não volta para a tela; mostra o último envio e a situação do canal');
  await admin('/sistemas', { csrf, nome: 'Busca agendada', url: site.url + 'busca' });
  const idAg = /id="s-([0-9a-f-]{36})"/g; let m, idBusca; const telaS = (await admin('/sistemas')).html;
  while ((m = idAg.exec(telaS))) if (telaS.slice(m.index, m.index + 400).includes('Busca agendada')) idBusca = m[1];
  assert.match((await admin(`/sistemas/${idBusca}`, { csrf, nome: 'Busca agendada', url: site.url + 'busca', agendaFreq: 'mensal', agendaHora: '02:00', agendaDiaMes: '31', agendaMax: '10' })).html, /dia do mês precisa ser de 1 a 28/);
  const daqui = new Date(Date.now() + 60e3); const hh = `${String(daqui.getHours()).padStart(2, '0')}:${String(daqui.getMinutes()).padStart(2, '0')}`;
  await admin(`/sistemas/${idBusca}`, { csrf, nome: 'Busca agendada', url: site.url + 'busca', agendaFreq: 'diaria', agendaHora: hh, agendaMax: '10' });
  assert.ok((await admin('/sistemas')).html.includes(`todo dia, ${hh}`), 'lista mostra a agenda e a próxima');
  const agendada = async () => { for (const a of await readdir(join(dados, 'varreduras'))) { const v = JSON.parse(await readFile(join(dados, 'varreduras', a), 'utf8').catch(() => '{}')); if (v.agendada && v.sistemaId === idBusca && v.situacao === 'concluída') return v; } };
  assert.ok(await esperar(agendada, 100000), 'a varredura agendada roda sozinha na hora marcada');
  const vAg = await agendada();
  assert.equal(vAg.usuarioId, 'agenda');
  assert.ok(await esperar(() => telegram.some(t => t.text?.startsWith('Busca agendada: ') && t.text?.includes(`https://sonda.empresa.com.br/varreduras/${vAg.id}`)), 10000), 'avisa as falhas novas com o link do relatório');
  assert.match((await admin(`/varreduras/${vAg.id}`)).html, /Agenda automática/, 'relatório mostra que foi a agenda');
  await new Promise(r => setTimeout(r, 1500));
  let rodadas = 0; for (const a of await readdir(join(dados, 'varreduras'))) if (JSON.parse(await readFile(join(dados, 'varreduras', a), 'utf8')).sistemaId === idBusca) rodadas++;
  assert.equal(rodadas, 1, 'roda uma vez só por horário');
  console.log('ok: avisos (Telegram) e varredura agendada');

  // --- Base de falhas conhecidas ---
  assert.match((await admin('/atualizacoes')).html, /Ainda não baixada/, 'sem base: usa a lista embutida');
  assert.match((await admin('/atualizacoes/base', { csrf })).html, /Baixando a base de falhas/);
  assert.ok(await esperar(async () => (await admin('/atualizacoes')).html.includes('1 CVE <span')), 'base baixada aparece na tela');
  assert.ok(JSON.parse(await readFile(join(dados, 'base-falhas.json'), 'utf8')).componentes.jquery.falhas[0][0] === 'CVE-2099-4242', 'base gravada nos dados');
  assert.match((await admin('/atualizacoes/base-automatica', { csrf })).html, /Atualização automática desligada/);
  assert.match((await admin('/atualizacoes/base-automatica', { csrf })).html, /Atualiza sozinha uma vez por dia/);
  assert.match((await admin('/auditoria')).html, /Atualizou a base de falhas/, 'fica na auditoria');
  console.log('ok: base de falhas conhecidas');

  // --- Atualização com um clique ---
  const rodape = sha => esperar(async () => (await fetch(BASE + '/login')).ok && (await (await fetch(BASE + '/login')).text()).includes('<span class="mono">' + sha.slice(0, 7)));
  const entrar = async () => { await admin('/login', { login: 'admin', senha: inst.senha }); csrf = await admin.csrf(); };
  const SHA_NOTA = 'c'.repeat(40);
  if (EXE) {
    // Modo Go: as versões são releases do GitHub com o executável assinado (Ed25519). Aqui a chave é a de teste
    // (SONDA_CHAVE_TESTE), que só vale se o SONDA_EXECUTAVEL foi compilado com -tags testechave.
    assert.match(spawnSync(EXE, ['--versao'], { encoding: 'utf8' }).stdout, /SONDA_CHAVE_TESTE/, 'compile o SONDA_EXECUTAVEL com -tags testechave para testar a atualização');
    const [exeBom, exeNota, exeQuebrado] = await versoesGo;
    releasesGo = [releaseGo('900.0.0', 'Versão nova de teste', '- Item da versão nova', exeBom)];
    const telaAtu = (await admin('/atualizacoes/verificar', { csrf })).html;
    assert.ok(telaAtu.includes('Versão nova de teste') && telaAtu.includes('Atualizar agora') && telaAtu.includes('>Novidade<'), 'mostra a versão nova com a nota');
    assert.match((await admin('/')).html, /Nova versão disponível/, 'aviso para o admin em todas as páginas');
    assert.match((await admin('/atualizacoes/aplicar', { csrf })).html, /Atualizando/);
    assert.ok(await rodape(SHA_BOM), 'reiniciou já na versão nova');
    assert.ok(existsSync(join(dados, 'versoes', '900.0.0', NOME_EXE_GO)), 'versão nova fica na pasta de dados');
    assert.equal((await admin('/login')).local, '/', 'logado e voltando para a entrada, vai direto para a visão geral');
    assert.equal((await admin('/sistemas')).status, 200, 'continua logado depois de atualizar');
    assert.ok(!(await readFile(join(dados, 'sessoes.json'), 'utf8')).includes(admin.cookie().split('=')[1]), 'o arquivo de sessões não guarda o cookie');
    assert.match((await admin('/atualizacoes/verificar', { csrf })).html, /Está na versão mais nova/, 'o formulário de antes continua valendo');
    assert.ok((await admin('/sistemas')).html.includes('App de teste'), 'dados continuam depois de atualizar');

    // Assinatura de outra chave: recusada antes de gravar qualquer coisa, e fica na auditoria.
    releasesGo.push(releaseGo('900.0.5', 'Versão adulterada', '', exeNota, chaveIntrusaGo));
    await admin('/atualizacoes/verificar', { csrf });
    assert.match((await admin('/atualizacoes/aplicar', { csrf })).html, /assinatura do executável da versão 900\.0\.5 não confere/, 'recusa executável com assinatura inválida');
    assert.ok(!existsSync(join(dados, 'versoes', '900.0.5')), 'executável recusado não chega ao disco');
    assert.equal(JSON.parse(await readFile(join(dados, 'versao-ativa.json'), 'utf8')).versao, '900.0.0', 'continua na versão de antes');
    assert.match((await admin('/auditoria')).html, /assinatura inválida, nada foi instalado/, 'a recusa fica na auditoria');
    releasesGo.pop();

    // Nota de atualização: aparece uma vez no primeiro acesso depois de atualizar.
    releasesGo.push(releaseGo('900.1.0', 'Mais verificações no scanner', '- SQL Injection <cego>\n- GraphQL aberto', exeNota));
    await admin('/atualizacoes/verificar', { csrf });
    await admin('/atualizacoes/aplicar', { csrf });
    assert.ok(await rodape(SHA_NOTA), 'subiu na versão com nota');
    await entrar();
    const comNota = (await admin('/sistemas')).html;
    assert.ok(comNota.includes('O que mudou') && comNota.includes('Mais verificações no scanner') && comNota.includes('<li>SQL Injection &#60;cego&#62;</li>'), 'mostra a nota com os itens da release (escapados)');
    const visto = await admin('/novidades/visto', { csrf, volta: '/sistemas' });
    assert.equal(visto.local, '/sistemas', 'fecha e volta para a mesma página');
    assert.ok(!(await admin('/sistemas')).html.includes('O que mudou'), 'não mostra de novo depois de fechar');
    assert.ok(existsSync(join(dados, 'notas-900.1.0.json')), 'guarda a nota em cache');

    // Versão que não sobe (assinada e respondendo ao --versao, mas o servidor cai): o inicializador volta sozinho.
    releasesGo.push(releaseGo('900.2.0', 'Versão com defeito', '', exeQuebrado));
    await admin('/atualizacoes/verificar', { csrf });
    await admin('/atualizacoes/aplicar', { csrf });
    assert.ok(await esperar(() => existsSync(join(dados, 'atualizacao-falhou.json')), 60000), 'percebe que a versão nova não sobe');
    assert.ok(await rodape(SHA_NOTA), 'voltou para a versão anterior');
    await entrar();
    assert.match((await admin('/atualizacoes')).html, /não conseguiu subir/, 'avisa o admin que voltou');
    assert.equal(JSON.parse(await readFile(join(dados, 'atualizacao-falhou.json'), 'utf8')).commit, SHA_QUEBRADO, 'registra qual versão falhou');
    assert.deepEqual((await readdir(join(dados, 'versoes'))).sort(), ['900.0.0', '900.1.0', '900.2.0']);
    console.log('ok: atualização pelo GitHub (Go: release assinada, assinatura inválida recusada, volta automática)');
  } else {
    const telaAtu = (await admin('/atualizacoes/verificar', { csrf })).html;
    assert.ok(telaAtu.includes('Versão nova de teste') && telaAtu.includes('Atualizar agora') && telaAtu.includes('>Novidade<'), 'mostra a versão nova com a nota');
    assert.match((await admin('/')).html, /Nova versão disponível/, 'aviso para o admin em todas as páginas');
    assert.match((await admin('/atualizacoes/aplicar', { csrf })).html, /Atualizando/);
    assert.ok(await rodape(SHA_BOM), 'reiniciou já na versão nova');
    assert.ok(existsSync(join(dados, 'versoes', SHA_BOM, 'server.js')), 'versão nova fica na pasta de dados');
    assert.equal((await admin('/login')).local, '/', 'logado e voltando para a entrada, vai direto para a visão geral');
    // Sessão sobrevive à atualização: o mesmo cookie continua valendo, sem pedir login de novo.
    assert.equal((await admin('/sistemas')).status, 200, 'continua logado depois de atualizar');
    assert.ok(!(await readFile(join(dados, 'sessoes.json'), 'utf8')).includes(admin.cookie().split('=')[1]), 'o arquivo de sessões não guarda o cookie');
    assert.match((await admin('/atualizacoes/verificar', { csrf })).html, /Está na versão mais nova/, 'o formulário de antes continua valendo');
    assert.ok((await admin('/sistemas')).html.includes('App de teste'), 'dados continuam depois de atualizar');

    // Nota de atualização: aparece uma vez no primeiro acesso depois de atualizar.
    publicado = { sha: SHA_NOTA, mensagem: 'Mais verificações no scanner\n\n- SQL Injection <cego>\n- GraphQL aberto', arquivos: comPastaApp(codigo) };
    await admin('/atualizacoes/verificar', { csrf });
    await admin('/atualizacoes/aplicar', { csrf });
    assert.ok(await rodape(SHA_NOTA), 'subiu na versão com nota');
    await entrar();
    const comNota = (await admin('/sistemas')).html;
    assert.ok(comNota.includes('O que mudou') && comNota.includes('Mais verificações no scanner') && comNota.includes('<li>SQL Injection &#60;cego&#62;</li>'), 'mostra a nota com os itens do commit (escapados)');
    const visto = await admin('/novidades/visto', { csrf, volta: '/sistemas' });
    assert.equal(visto.local, '/sistemas', 'fecha e volta para a mesma página');
    assert.ok(!(await admin('/sistemas')).html.includes('O que mudou'), 'não mostra de novo depois de fechar');
    assert.equal((await admin('/novidades/visto', { csrf, volta: '//site-mau.example' })).local, '/', 'não redireciona para outro site');
    assert.ok(existsSync(join(dados, `notas-${SHA_NOTA}.json`)), 'guarda a nota em cache');

    // Versão quebrada: não sobe, e o inicializador volta sozinho para a anterior.
    publicado = { sha: SHA_QUEBRADO, mensagem: 'Versão com defeito', arquivos: { ...codigo, 'server.js': Buffer.from("throw new Error('defeito de teste');\n") } };
    await admin('/atualizacoes/verificar', { csrf });
    await admin('/atualizacoes/aplicar', { csrf });
    assert.ok(await esperar(() => existsSync(join(dados, 'atualizacao-falhou.json')), 40000), 'percebe que a versão nova não sobe');
    assert.ok(await rodape(SHA_NOTA), 'voltou para a versão anterior');
    await entrar();
    assert.match((await admin('/atualizacoes')).html, /não conseguiu subir/, 'avisa o admin que voltou');
    assert.deepEqual((await readdir(join(dados, 'versoes'))).sort(), [SHA_BOM, SHA_QUEBRADO, SHA_NOTA].sort());
    console.log('ok: sistema completo funcionando (inclui login automático e atualização)');

    // --- Sonda 2 (Go): avisa e mostra o instalador; esta tela não tenta "atualizar" para ela ---
    publicado = { ...publicado, sha: 'd'.repeat(40), mensagem: 'Sonda 2', versao: '2.0.0', release: {
      tag_name: 'v2.0.0', html_url: 'https://github.com/icekinggs/sonda/releases/tag/v2.0.0', published_at: '2026-12-11T12:00:00Z', assets: [
        { name: 'Sonda-Setup-2.0.0.exe', browser_download_url: 'https://github.com/icekinggs/sonda/releases/download/v2.0.0/Sonda-Setup-2.0.0.exe' },
        { name: 'instalar-linux.sh', browser_download_url: 'https://site-mau.example/instalar-linux.sh' }] } };
    const tela2 = (await admin('/atualizacoes/verificar', { csrf })).html;
    assert.ok(tela2.includes('Sonda 2.0.0') && tela2.includes('Ver a versão no GitHub'), 'mostra a Sonda 2');
    assert.ok(!tela2.includes('/atualizacoes/aplicar'), 'sem botão de atualizar pela tela para a Sonda 2');
    assert.ok(!tela2.includes('site-mau.example'), 'só endereços do GitHub do projeto');
    if (process.platform === 'win32') assert.ok(tela2.includes('href="https://github.com/icekinggs/sonda/releases/download/v2.0.0/Sonda-Setup-2.0.0.exe"'), 'link do instalador do Windows');
    else assert.ok(tela2.includes('sudo bash instalar-linux.sh') && tela2.includes('releases/latest/download/instalar-linux.sh'), 'comandos do Linux');
    assert.match((await admin('/atualizacoes/aplicar', { csrf })).html, /instalador novo/, 'recusa aplicar a Sonda 2 pela tela');
    assert.match((await admin('/sistemas')).html, /Sonda 2\.0\.0 disponível/, 'aviso para o admin nas outras páginas');
    assert.ok(!(await readdir(join(dados, 'versoes'))).includes('d'.repeat(40)), 'não baixou nada');
    console.log('ok: Sonda 2 (aviso e instalador, sem atualizar pela tela)');

    // --- Versão baixada por um atualizador antigo, sem o dominio.js: completa sozinha e reinicia ---
    publicado = { sha: SHA_NOTA, mensagem: 'Mais verificações no scanner', arquivos: codigo };
    proc.kill(); await new Promise(r => proc.once('exit', r));
    await rm(join(dados, 'versoes', SHA_NOTA, 'dominio.js'));
    saida = ''; proc = subir();
    assert.ok(await esperar(() => existsSync(join(dados, 'versoes', SHA_NOTA, 'dominio.js'))), 'baixa o arquivo que faltava');
    assert.ok(await esperar(async () => (await fetch(BASE + '/login')).ok), 'volta a subir');
    await entrar();
    assert.ok((await admin('/endereco')).html.includes('Salvar e aplicar'), 'tela de endereço funciona depois de completar');
  }

  // --- Mudar a porta ---
  const ocupada = net.createServer(); await new Promise(r => ocupada.listen(0, '127.0.0.1', r));
  assert.match((await admin('/endereco/porta', { csrf, porta: String(ocupada.address().port) })).html, /já está em uso/, 'porta ocupada é recusada antes de trocar');
  assert.match((await admin('/endereco/porta', { csrf, porta: '70000' })).html, /Porta inválida/);
  const NOVA = PORTA + 1000;
  const troca = await admin('/endereco/porta', { csrf, porta: String(NOVA) });
  assert.ok(troca.html.includes(`Mudando para a porta ${NOVA}`) && troca.html.includes(`url=http://127.0.0.1:${NOVA}/endereco`), 'leva o navegador para a porta nova');
  PORTA = NOVA; BASE = `http://127.0.0.1:${PORTA}`;
  assert.ok(await esperar(async () => (await fetch(BASE + '/login')).ok), 'sobe na porta nova');
  assert.equal(JSON.parse(await readFile(join(dados, 'config.json'), 'utf8')).porta, NOVA, 'porta fica salva');
  assert.ok(await esperar(async () => !('portaAnterior' in JSON.parse(await readFile(join(dados, 'config.json'), 'utf8')))), 'confirma a troca depois de subir');
  // Porta que não abre ao subir (ocupada depois do teste): volta sozinha para a anterior.
  proc.kill(); await new Promise(r => proc.once('exit', r));
  const cfg = JSON.parse(await readFile(join(dados, 'config.json'), 'utf8'));
  await writeFile(join(dados, 'config.json'), JSON.stringify({ ...cfg, porta: ocupada.address().port, portaAnterior: NOVA }));
  saida = ''; proc = subir();
  assert.ok(await esperar(() => existsSync(join(dados, 'porta-falhou.json'))), 'percebe que a porta não abriu');
  assert.ok(await esperar(async () => (await fetch(BASE + '/login')).ok), 'voltou para a porta anterior');
  ocupada.close();
  await entrar();
  assert.ok((await admin('/endereco')).html.includes('não abriu (em uso por outro programa)'), 'avisa na tela');
  assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('porta_alterada'), 'auditoria registra a troca de porta');
  console.log('ok: troca de porta (testa antes, sobe na nova e volta sozinha se não abrir)');

  // --- Verificação em duas etapas ---
  {
    const { createHmac } = await import('node:crypto');
    const totp = (seg, passo) => {
      const B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, v = 0; const k = [];
      for (const ch of seg) { v = (v << 5) | B.indexOf(ch); bits += 5; if (bits >= 8) { k.push((v >>> (bits - 8)) & 255); bits -= 8; } }
      const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(passo));
      const h = createHmac('sha1', Buffer.from(k)).update(c).digest(); const o = h[19] & 15;
      return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
    };
    const senhaBiaProv = /<code class="senha-valor"[^>]*>([^<]+)</.exec((await admin('/usuarios', { csrf, nome: 'Bia Segura', login: 'bia', papel: 'analista' })).html)[1];
    const bia = navegador(); await bia('/login', { login: 'bia', senha: senhaBiaProv });
    const csrfBia = /name="csrf" value="([a-f0-9]+)"/.exec((await bia('/conta')).html)[1];
    const SENHA_BIA = 'bia-senha-bem-forte-1';
    await bia('/conta', { csrf: csrfBia, atual: senhaBiaProv, senha: SENHA_BIA, senha2: SENHA_BIA });
    const telaDe = (await bia('/conta/duas-etapas')).html;
    assert.ok(telaDe.includes('<svg class="qr"'), 'mostra o QR code');
    const segredo = /class="chave-segredo"[^>]*>([^<]+)</.exec(telaDe)[1].replace(/\s/g, '');
    assert.match(segredo, /^[A-Z2-7]{32}$/, 'mostra a chave para digitar');
    assert.equal((await bia('/conta/duas-etapas', { csrf: csrfBia, acao: 'ligar', codigo: '12345' })).status, 400, 'código errado não liga');
    const p = Math.floor(Date.now() / 30e3);
    const ligou = await bia('/conta/duas-etapas', { csrf: csrfBia, acao: 'ligar', codigo: totp(segredo, p) });
    const recup = [...ligou.html.matchAll(/<li><code>([A-Z2-7]{4}-[A-Z2-7]{4})<\/code><\/li>/g)].map(m => m[1]);
    assert.equal(recup.length, 8, 'mostra 8 códigos de recuperação');
    assert.ok(!(await readFile(join(dados, 'usuarios.json'), 'utf8')).includes(segredo) && !(await readFile(join(dados, 'usuarios.json'), 'utf8')).includes(recup[0]), 'segredo cifrado e códigos só com hash');
    const entrar = async codigo => { const b = navegador(); const r1 = await b('/login', { login: 'bia', senha: SENHA_BIA }); return { r1, r2: await b('/login/codigo', { codigo }), b }; };
    const e1 = await entrar(totp(segredo, p + 1));
    assert.ok(e1.r1.status === 200 && e1.r1.html.includes('Código de verificação'), 'senha certa leva à tela do código');
    assert.equal(e1.r2.local, '/', 'código certo entra');
    assert.equal((await e1.b('/')).status, 200);
    assert.equal((await entrar(totp(segredo, p + 1))).r2.status, 401, 'código já usado não vale de novo');
    assert.equal((await entrar('000000' === totp(segredo, p + 1) ? '111111' : '000000')).r2.status, 401, 'código errado não entra');
    assert.equal((await entrar(recup[0].toLowerCase())).r2.local, '/', 'código de recuperação entra');
    assert.equal((await entrar(recup[0])).r2.status, 401, 'código de recuperação vale uma vez só');
    assert.equal((await bia('/login/codigo', { codigo: '123456' })).status, 401, 'sem passar pela senha não há o que confirmar');
    // Exigir de todos: só quem já ligou pode exigir; quem não ligou fica preso na tela de ligar.
    const cfg = { csrf, empresa: '', exigirDuasEtapas: '1', 'prazo-critica': '3', 'prazo-alta': '30', 'prazo-media': '90', 'prazo-baixa': '180' };
    assert.match((await admin('/configuracoes', cfg)).html, /Ligue a verificação em duas etapas na sua conta/, 'não deixa exigir sem ter ligado');
    const idBia = /\/usuarios\/([0-9a-f-]{36})\/duasetapas/.exec((await admin('/usuarios')).html)?.[1];
    assert.ok(idBia && (await admin('/usuarios')).html.includes('duas etapas'), 'lista de usuários mostra quem tem duas etapas');
    await admin(`/usuarios/${idBia}/papel`, { csrf });
    await bia('/configuracoes', { ...cfg, csrf: csrfBia });
    assert.equal((await admin('/')).local, '/conta/duas-etapas', 'exigida: quem não ligou vai para a tela de ligar');
    assert.match((await admin('/conta/duas-etapas')).html, /O administrador exige/);
    await bia('/configuracoes', { ...cfg, csrf: csrfBia, exigirDuasEtapas: '' });
    assert.equal((await admin('/')).status, 200, 'opcional de novo');
    await admin(`/usuarios/${idBia}/papel`, { csrf });
    // Perdeu o celular: o administrador desliga.
    assert.equal((await admin(`/usuarios/${idBia}/duasetapas`, { csrf })).local, '/usuarios?ok=alterado');
    assert.equal((await bia('/')).local, '/login', 'desligar derruba a sessão da pessoa');
    const semCodigo = navegador();
    assert.equal((await semCodigo('/login', { login: 'bia', senha: SENHA_BIA })).local, '/', 'depois de desligada, entra só com a senha');
    const aud = await readFile(join(dados, 'auditoria.jsonl'), 'utf8');
    for (const a of ['duas_etapas_ligada', 'codigo_recuperacao_usado', 'duas_etapas_redefinida']) assert.ok(aud.includes(a), 'auditoria registra ' + a);
    console.log('ok: verificação em duas etapas (QR, código, recuperação, exigir de todos e desligar)');
  }

  // --- Entrar com a conta da empresa (OpenID Connect) ---
  {
    const ISS = `http://127.0.0.1:${provedor.address().port}`;
    assert.match((await admin('/usuarios/conta-empresa', { csrf, ativo: '1', provedor: 'microsoft', tenant: 'common', clientId: 'x', segredo: 'y' })).html, /common.{0,20}não serve/, 'recusa o locatário "common" da Microsoft');
    assert.match((await admin('/usuarios/conta-empresa', { csrf, ativo: '1', provedor: 'oidc', emissor: ISS, clientId: 'sonda-app', segredo: 'segredo-oidc', dominios: 'empresa.com.br' })).html, /Configuração conferida e salva/);
    assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes('segredo-oidc'), 'o client secret fica cifrado');
    assert.ok((await fetch(BASE + '/login')).ok && (await (await fetch(BASE + '/login')).text()).includes('href="/login/empresa"'), 'a entrada mostra o botão da conta da empresa');
    const entrarEmpresa = async email => {
      oidc.email = email; const nav = navegador();
      const r1 = await nav('/login/empresa'); assert.equal(r1.status, 303);
      const r2 = await fetch(r1.local, { redirect: 'manual' });
      const volta = new URL(r2.headers.get('location'));
      const r3 = await nav(volta.pathname + volta.search);
      return { r3, nav, inicio: r3.status === 200 ? await nav('/') : null };
    };
    const semUsuario = await entrarEmpresa('bruno@empresa.com.br');
    assert.ok(semUsuario.r3.status === 401 && semUsuario.r3.html.includes('não tem acesso'), 'e-mail sem usuário na Sonda não entra');
    await admin('/usuarios', { csrf, nome: 'Bruno Sá', login: 'bruno', email: 'Bruno@Empresa.com.br', papel: 'analista' });
    const bruno = await entrarEmpresa('bruno@empresa.com.br');
    assert.ok(bruno.r3.html.includes('Entrando') && bruno.inicio.status === 200 && bruno.inicio.html.includes('Bruno Sá'), 'entra pela conta da empresa no usuário com o mesmo e-mail');
    assert.ok(!(await admin('/usuarios')).html.match(/Bruno Sá[^]{0,600}aguardando 1º acesso/), 'a senha provisória deixa de valer e não fica pendente');
    assert.equal((await entrarEmpresa('bruno@outra.com.br')).r3.status, 401, 'domínio fora da lista não entra');
    oidc.assinarCom = chaveIntrusa.privateKey;
    assert.equal((await entrarEmpresa('bruno@empresa.com.br')).r3.status, 401, 'token com assinatura falsa não entra');
    oidc.assinarCom = chaveOidc.privateKey;
    assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('a assinatura do token não confere'), 'auditoria diz por que recusou');
    const sorrateiro = navegador(); const r1 = await sorrateiro('/login/empresa');
    const st = new URL(r1.local).searchParams.get('state');
    assert.equal((await fetch(BASE + `/login/empresa/retorno?code=x&state=${st}`, { redirect: 'manual' })).status, 401, 'retorno sem o cookie deste navegador é recusado');
    await admin('/usuarios/conta-empresa', { csrf, ativo: '1', provedor: 'oidc', emissor: ISS, clientId: 'sonda-app', dominios: 'empresa.com.br', criar: '1' });
    const carla = await entrarEmpresa('carla@empresa.com.br');
    assert.ok(carla.inicio?.html.includes('Pessoa carla'), 'cria o analista no primeiro login');
    assert.ok((await admin('/usuarios')).html.includes('carla@empresa.com.br'), 'o usuário novo aparece com o e-mail');
    await admin('/usuarios/conta-empresa', { csrf, provedor: 'oidc', emissor: ISS, clientId: 'sonda-app', dominios: 'empresa.com.br' });
    assert.ok(!(await (await fetch(BASE + '/login')).text()).includes('/login/empresa'), 'desligar tira o botão');
    console.log('ok: entrar com a conta da empresa (OpenID Connect)');
  }

  // --- Backup e restauração ---
  {
    const SENHA_BK = 'senha-do-backup-forte';
    const baixarBk = async form => { const r = await fetch(BASE + '/backup/baixar', { method: 'POST', body: new URLSearchParams(form), headers: { cookie: admin.cookie() }, redirect: 'manual' }); return { r, buf: Buffer.from(await r.arrayBuffer()) }; };
    assert.match((await admin('/backup')).html, /Backup automático desligado/, 'avisa que não há backup automático');
    assert.match((await admin('/backup/baixar', { csrf, senhaBackup: 'curta', senhaBackup2: 'curta', minhaSenha: inst.senha })).html, /pelo menos 12/, 'senha curta do backup é recusada');
    assert.match((await admin('/backup/baixar', { csrf, senhaBackup: SENHA_BK, senhaBackup2: SENHA_BK, minhaSenha: 'errada' })).html, /Sua senha da Sonda está incorreta/, 'pede a senha de quem baixa');
    const { r: rb, buf: bk } = await baixarBk({ csrf, senhaBackup: SENHA_BK, senhaBackup2: SENHA_BK, minhaSenha: inst.senha });
    assert.ok(rb.headers.get('content-disposition').includes('.sonda-backup') && bk.subarray(0, 8).toString() === 'SONDABK1', 'baixa o arquivo do backup');
    assert.ok(!bk.includes('admin') && !bk.includes('Busca agendada'), 'o arquivo vai cifrado');
    // Automático: liga e faz um na hora.
    assert.match((await admin('/backup/automatico', { csrf, ativo: '1', hora: '03:00', manter: '2' })).html, /Escolha a senha dos backups/, 'automático exige senha');
    assert.match((await admin('/backup/automatico', { csrf, ativo: '1', hora: '03:00', manter: '2', senhaBackup: SENHA_BK, senhaBackup2: SENHA_BK, agora: '1' })).html, /Backup feito: sonda-/, 'faz o backup automático na hora');
    assert.ok(!(await readFile(join(dados, 'preferencias.json'), 'utf8')).includes(SENHA_BK), 'a senha dos automáticos fica cifrada');
    const guardados = await readdir(join(dados, 'backups'));
    assert.equal(guardados.filter(n => n.endsWith('.sonda-backup')).length, 1, 'guarda o backup no servidor');
    assert.match((await admin('/backup')).html, /Último backup automático/);
    // Mexe nos dados depois do backup; a restauração precisa desfazer.
    await admin('/sistemas', { csrf, nome: 'Criado depois do backup', url: site.url + 'depois' });
    const enviarRestauracao = async (caminho, campos, buf, nav) => {
      const fd = new FormData(); for (const [k, v] of Object.entries(campos)) fd.append(k, v);
      fd.append('arquivo', new Blob([buf]), 'sonda.sonda-backup');
      const r = await fetch(BASE + caminho, { method: 'POST', body: fd, headers: nav ? { cookie: nav.cookie() } : {}, redirect: 'manual' });
      return { status: r.status, html: await r.text() };
    };
    assert.match((await enviarRestauracao('/backup/restaurar', { csrf, senhaBackup: 'senha-errada-qualquer', minhaSenha: inst.senha, confirmo: '1' }, bk, admin)).html, /Senha do backup incorreta/, 'senha errada do backup não restaura');
    assert.match((await enviarRestauracao('/backup/restaurar', { csrf, senhaBackup: SENHA_BK, minhaSenha: inst.senha, confirmo: '1' }, Buffer.from('não é backup'), admin)).html, /não é um backup da Sonda/);
    assert.ok((await admin('/sistemas')).html.includes('Criado depois do backup'), 'recusa não muda nada');
    const rest = await enviarRestauracao('/backup/restaurar', { csrf, senhaBackup: SENHA_BK, minhaSenha: inst.senha, confirmo: '1' }, bk, admin);
    assert.match(rest.html, /Restaurando o backup/, 'restauração começa');
    assert.ok(await esperar(async () => (await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('backup_restaurado'), 20000), 'reinicia e troca os dados');
    assert.ok(await esperar(async () => (await fetch(BASE + '/login')).ok), 'volta a responder');
    assert.equal((await admin('/')).local, '/login', 'todo mundo sai depois de restaurar');
    await entrar();
    const sisDepois = (await admin('/sistemas')).html;
    assert.ok(sisDepois.includes('Busca agendada') && !sisDepois.includes('Criado depois do backup'), 'os dados voltam ao que eram no backup');
    assert.ok((await readFile(join(dados, 'auditoria.jsonl'), 'utf8')).includes('backup_restaurado'), 'auditoria registra a restauração');
    const antes = await readdir(join(dados, 'antes-da-restauracao'));
    assert.ok((await readFile(join(dados, 'antes-da-restauracao', antes[0], 'sistemas.json'), 'utf8')).includes('Criado depois do backup'), 'os dados de antes ficam guardados');

    // Servidor novo: restaura o backup já na tela de primeiro acesso.
    const dados2 = await mkdtemp(join(tmpdir(), 'sonda-teste-'));
    const PORTA2 = PORTA + 7;
    await writeFile(join(dados2, 'config.json'), JSON.stringify({ host: '127.0.0.1', porta: PORTA2 }));
    let saida2 = '';
    const proc2 = spawn(process.execPath, [join(APP, 'iniciar.js'), '--dados', dados2], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, TZ: 'UTC' } });
    proc2.stdout.on('data', d => saida2 += d); proc2.stderr.on('data', d => saida2 += d);
    const BASE_ANTES = BASE; BASE = `http://127.0.0.1:${PORTA2}`;
    try {
      assert.ok(await esperar(() => saida2.includes('rodando')), 'instalação nova sobe');
      const token2 = (await readFile(join(dados2, 'codigo-instalacao.txt'), 'utf8')).trim();
      assert.match((await enviarRestauracao('/instalar/restaurar', { token: 'errado', senhaBackup: SENHA_BK }, bk)).html, /Código de instalação incorreto/, 'pede o código de instalação');
      assert.match((await enviarRestauracao('/instalar/restaurar', { token: token2, senhaBackup: SENHA_BK }, bk)).html, /Restaurando o backup/, 'restaura no primeiro acesso');
      assert.ok(await esperar(async () => (await fetch(BASE + '/login', { redirect: 'manual' })).status === 200, 20000), 'reinicia já com os dados do backup');
      const novo = navegador();
      assert.equal((await novo('/login', { login: 'admin', senha: inst.senha })).status, 303, 'entra com o usuário do backup');
      assert.ok((await novo('/sistemas')).html.includes('Busca agendada'), 'os sistemas vieram junto');
      assert.ok(!existsSync(join(dados2, 'codigo-instalacao.txt')), 'o código de instalação deixa de valer');
    } catch (e) { console.error(saida2.slice(-2000)); throw e; } finally {
      BASE = BASE_ANTES; proc2.kill(); await new Promise(r => setTimeout(r, 500)); await rm(dados2, { recursive: true, force: true });
    }
    console.log('ok: backup (baixar, automático, restaurar pela tela e no primeiro acesso)');
  }

  // --- Endereço e HTTPS ---
  const end = { csrf, nome: 'sonda.empresa.com.br', ip: 'outro', ipOutro: '127.0.0.1', dnsTipo: 'manual', dnsServidor: '', certTipo: 'proprio', validacao: 'manual' };
  assert.match((await admin('/endereco', { ...end, nome: 'sonda' })).html, /nome completo/, 'nome sem domínio é recusado');
  assert.match((await admin('/endereco', { ...end, nome: 'sonda.empresa.local', certTipo: 'gratuito' })).html, /só emite para domínios públicos/, 'gratuito recusa nome interno');
  assert.match((await admin('/endereco', { ...end, certTipo: 'cloudflare' })).html, /só funciona com o registro criado na Cloudflare/, 'proxy exige DNS na Cloudflare');
  assert.match((await admin('/endereco', { ...end, dnsTipo: 'cloudflare' })).html, /token de API da Cloudflare/, 'Cloudflare exige token');
  assert.match((await admin('/endereco', { ...end, nome: 'x<b>.com' })).html, /nome completo/);
  assert.equal((await admin('/endereco', end)).local, '/endereco?ok=endereco', 'salva e aplica');
  // Rodava em HTTP: com o certificado próprio instalado, reinicia já em HTTPS.
  const certPem = () => readFile(join(dados, 'tls-sonda', 'cert.pem'), 'utf8');
  assert.ok(await esperar(() => existsSync(join(dados, 'tls-sonda', 'cert.pem'))), 'gera o certificado próprio');
  const viaHttps = async () => { const ca = await certPem(); return new Promise((ok, erro) => https.get(`https://localhost:${PORTA}/login`, { ca }, r => { r.resume(); ok(r.statusCode); }).on('error', erro)); };
  assert.ok(await esperar(async () => (await viaHttps()) === 200), 'reinicia em HTTPS com o certificado novo, que vale para localhost');
  assert.ok(!(await readFile(join(dados, 'dominio.json'), 'utf8')).includes('BEGIN'), 'nenhuma chave em texto puro no dominio.json');
  const aud2 = await readFile(join(dados, 'auditoria.jsonl'), 'utf8');
  assert.ok(aud2.includes('endereco_configurado') && aud2.includes('certificado_instalado'), 'auditoria registra endereço e certificado');
  console.log('ok: endereço e HTTPS (certificado próprio, reinício em HTTPS e arquivo novo completado)');
} catch (e) {
  console.error(saida.slice(-3000)); throw e;
} finally {
  proc.kill(); site.fechar(); github.close(); apiTelegram.close(); smtpFalso.close(); apiJira.close(); crtsh.close(); provedor.close(); fontesFalhas.close();
  await new Promise(r => setTimeout(r, 500));
  await rm(dados, { recursive: true, force: true });
}
