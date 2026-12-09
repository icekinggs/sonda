// Endereço e HTTPS: certificado próprio, atualização dinâmica de DNS (RFC 2136 + TSIG) e Cloudflare,
// contra servidores de mentira. O Let's Encrypt de verdade é testado com o Pebble, se SONDA_TESTE_PEBBLE apontar
// para a pasta dele (pebble.exe, pebble-challtestsrv.exe e test/).
import assert from 'node:assert/strict';
import { X509Certificate, createHmac, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import https from 'node:https';
import http from 'node:http';
import tls from 'node:tls';
import dgram from 'node:dgram';

process.env.SONDA_DADOS = await mkdtemp(join(tmpdir(), 'sonda-dominio-'));
const D = await import('../app/dominio.js');

// --- Certificado próprio ---
const { cert, chave } = D.autoassinado(['sonda.empresa.com.br', 'localhost', '192.168.0.50']);
const x = new X509Certificate(cert);
assert.ok(x.verify(x.publicKey), 'assinatura do certificado confere');
assert.equal(x.checkHost('sonda.empresa.com.br'), 'sonda.empresa.com.br');
assert.equal(x.checkIP('192.168.0.50'), '192.168.0.50');
assert.ok(new Date(x.validTo) - Date.now() > 800 * 864e5, 'vale 825 dias');
const srv = https.createServer({ cert, key: chave }, (q, r) => r.end('ok'));
await new Promise(r => srv.listen(0, '127.0.0.1', r));
const autorizado = await new Promise(r => { const s = tls.connect({ port: srv.address().port, host: '127.0.0.1', ca: cert, servername: 'localhost' }, () => { r(s.authorized); s.end(); }); });
srv.close();
assert.ok(autorizado, 'conexão TLS com o certificado gerado é confiável quando a CA é ele mesmo');
assert.ok(D.pedidoAssinatura(D.novaChave(), ['a.empresa.com.br']).length > 200, 'gera o pedido de assinatura');

// --- Nomes ---
assert.ok(D.nomeValido('sonda.empresa.com.br') && !D.nomeValido('sonda') && !D.nomeValido('-x.com') && !D.nomeValido('192.168.0.1'));
assert.ok(D.soInterno('sonda.empresa.local') && !D.soInterno('sonda.empresa.com.br'));

// --- RFC 2136: servidor DNS de mentira que lê a mensagem e confere o TSIG por conta própria ---
const SEGREDO = randomBytes(32).toString('base64');
const recebidas = [];
function lerNome(b, p) { const partes = []; while (b[p]) { partes.push(b.subarray(p + 1, p + 1 + b[p]).toString()); p += b[p] + 1; } return [partes.join('.'), p + 1]; }
const dns = dgram.createSocket('udp4');
dns.on('message', (m, de) => {
  const id = m.readUInt16BE(0); const opcode = (m.readUInt16BE(2) >> 11) & 0xf;
  const [zcount, , upcount, adcount] = [4, 6, 8, 10].map(o => m.readUInt16BE(o));
  let [zona, p] = lerNome(m, 12); p += 4;
  const mudancas = [];
  for (let i = 0; i < upcount; i++) {
    let nome; [nome, p] = lerNome(m, p);
    const tipo = m.readUInt16BE(p); const classe = m.readUInt16BE(p + 2); const tam = m.readUInt16BE(p + 8);
    const dados = m.subarray(p + 10, p + 10 + tam); p += 10 + tam;
    mudancas.push({ nome, tipo, classe, valor: tipo === 1 && tam ? [...dados].join('.') : tipo === 16 && tam ? dados.subarray(1, 1 + dados[0]).toString() : '' });
  }
  let tsigOk = null;
  if (adcount) {
    const inicioTsig = p; let nomeChave; [nomeChave, p] = lerNome(m, p);
    p += 10; let alg; [alg, p] = lerNome(m, p);
    const tempo = m.subarray(p, p + 6); const fudge = m.subarray(p + 6, p + 8); const tamMac = m.readUInt16BE(p + 8);
    const mac = m.subarray(p + 10, p + 10 + tamMac);
    const semTsig = Buffer.from(m.subarray(0, inicioTsig)); semTsig.writeUInt16BE(adcount - 1, 10);
    const enc = s => Buffer.concat([...s.split('.').filter(Boolean).map(l => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
    const vars = Buffer.concat([enc(nomeChave), Buffer.from([0, 255, 0, 0, 0, 0]), enc(alg), tempo, fudge, Buffer.alloc(4)]);
    tsigOk = createHmac('sha256', Buffer.from(SEGREDO, 'base64')).update(semTsig).update(vars).digest().equals(mac);
  }
  recebidas.push({ opcode, zcount, zona, mudancas, tsigOk });
  const rcode = zona === 'recusa.com.br' ? 5 : tsigOk === false ? 9 : 0;
  const r = Buffer.alloc(12); r.writeUInt16BE(id, 0); r.writeUInt16BE(0x8000 | (5 << 11) | rcode, 2);
  dns.send(r, de.port, de.address);
});
await new Promise(r => dns.bind(0, '127.0.0.1', r));
const porta = dns.address().port;

const empresa = D.dnsDaEmpresa({ servidor: '127.0.0.1', porta, zona: 'empresa.com.br', tsig: { nome: 'sonda-chave', segredo: SEGREDO } });
await empresa.apontar('sonda.empresa.com.br', '192.168.0.50');
let u = recebidas.at(-1);
assert.equal(u.opcode, 5, 'mensagem é de atualização (opcode 5)');
assert.equal(u.zona, 'empresa.com.br');
assert.deepEqual(u.mudancas.map(m => [m.nome, m.tipo, m.classe, m.valor]), [['sonda.empresa.com.br', 1, 255, ''], ['sonda.empresa.com.br', 1, 1, '192.168.0.50']], 'apaga o A antigo e cria o novo');
assert.equal(u.tsigOk, true, 'assinatura TSIG confere');
await empresa.incluirTxt('_acme-challenge.sonda.empresa.com.br', 'valor-de-teste');
assert.deepEqual(recebidas.at(-1).mudancas.map(m => [m.tipo, m.classe, m.valor]), [[16, 1, 'valor-de-teste']], 'cria o TXT');
await empresa.removerTxt('_acme-challenge.sonda.empresa.com.br', 'valor-de-teste');
assert.deepEqual(recebidas.at(-1).mudancas.map(m => [m.tipo, m.classe, m.valor]), [[16, 254, 'valor-de-teste']], 'apaga só aquele TXT (classe NONE)');
await assert.rejects(D.dnsDaEmpresa({ servidor: '127.0.0.1', porta, zona: 'empresa.com.br', tsig: { nome: 'sonda-chave', segredo: randomBytes(32).toString('base64') } }).apontar('sonda.empresa.com.br', '10.0.0.1'), /NOTAUTH/, 'chave errada é recusada');
await assert.rejects(D.dnsDaEmpresa({ servidor: '127.0.0.1', porta, zona: 'recusa.com.br' }).apontar('sonda.recusa.com.br', '10.0.0.1'), /Não seguras e seguras/, 'REFUSED explica o que mudar no DNS do Windows');
assert.equal(recebidas.at(-1).tsigOk, null, 'sem chave, vai sem TSIG');
dns.close();

// --- Cloudflare: API de mentira ---
const chamadas = []; const registros = [];
const cf = http.createServer(async (q, r) => {
  let corpo = ''; for await (const p of q) corpo += p;
  chamadas.push(`${q.method} ${q.url}`);
  const json = (o, st = 200) => { r.writeHead(st, { 'content-type': 'application/json' }); r.end(JSON.stringify(o)); };
  if (q.headers.authorization !== 'Bearer token-de-teste-1234567890') return json({ success: false, errors: [{ message: 'Invalid token' }] }, 403);
  const u = new URL(q.url, 'http://x');
  if (u.pathname === '/zones') return json({ success: true, result: u.searchParams.get('name') === 'empresa.com.br' ? [{ id: 'z1' }] : [] });
  if (u.pathname === '/zones/z1/dns_records' && q.method === 'GET') return json({ success: true, result: registros.filter(x => x.type === u.searchParams.get('type') && x.name === u.searchParams.get('name')) });
  if (u.pathname === '/zones/z1/dns_records' && q.method === 'POST') { const x = { id: 'r' + registros.length, ...JSON.parse(corpo) }; registros.push(x); return json({ success: true, result: x }); }
  const m = /^\/zones\/z1\/dns_records\/(\w+)$/.exec(u.pathname);
  if (m && q.method === 'PUT') { Object.assign(registros.find(x => x.id === m[1]), JSON.parse(corpo)); return json({ success: true, result: {} }); }
  if (m && q.method === 'DELETE') { registros.splice(registros.findIndex(x => x.id === m[1]), 1); return json({ success: true, result: {} }); }
  json({ success: false, errors: [{ message: 'rota' }] }, 404);
});
await new Promise(r => cf.listen(0, '127.0.0.1', r));
const api = `http://127.0.0.1:${cf.address().port}`;
const c = D.cloudflare({ token: 'token-de-teste-1234567890', api });
await c.apontar('sonda.empresa.com.br', '192.168.0.50');
await c.apontar('sonda.empresa.com.br', '192.168.0.51', true);
assert.equal(registros.length, 1, 'não duplica o registro A');
assert.deepEqual([registros[0].content, registros[0].proxied], ['192.168.0.51', true], 'atualiza o IP e liga o proxy');
assert.ok(chamadas.includes('GET /zones?name=sonda.empresa.com.br') && chamadas.includes('GET /zones?name=empresa.com.br'), 'descobre a zona subindo os níveis');
const idTxt = await c.incluirTxt('_acme-challenge.sonda.empresa.com.br', 'abc');
await c.removerTxt('_acme-challenge.sonda.empresa.com.br', idTxt);
assert.equal(registros.length, 1, 'TXT criado e apagado');
await assert.rejects(D.cloudflare({ token: 'outro-token-qualquer-123456', api }).apontar('sonda.empresa.com.br', '1.1.1.1'), /Zone → DNS → Edit/, 'token sem permissão explica o que falta');
cf.close();

// --- Let's Encrypt de verdade (Pebble), se disponível ---
if (process.env.SONDA_TESTE_PEBBLE) {
  const desafio = 'http://127.0.0.1:8055';
  const pedido = await D.pedirCertificado({ diretorio: 'https://127.0.0.1:14000/dir', email: 'ti@empresa.com.br', chaveConta: D.chavePem(D.novaChave()), nomes: ['sonda.empresa.com.br'] });
  for (const r of pedido.registros) await fetch(desafio + '/set-txt', { method: 'POST', body: JSON.stringify({ host: r.nome + '.', value: r.valor }) });
  assert.ok(await D.esperarTxt(['127.0.0.1:8053'], pedido.registros, () => {}, 20000), 'TXT publicado no DNS de teste');
  const emitido = await pedido.concluir();
  const info = D.lerCertificado(emitido.cert);
  assert.deepEqual(info.nomes, ['sonda.empresa.com.br']);
  assert.ok(!info.autoassinado && /Pebble/i.test(info.emissor), "emitido pela CA de teste do Let's Encrypt: " + info.emissor);
  console.log("ok: certificado emitido pelo Pebble (Let's Encrypt de teste)");
} else console.log('(Pebble não configurado: emissão real do Let\'s Encrypt não testada aqui)');

await rm(process.env.SONDA_DADOS, { recursive: true, force: true });
console.log('ok: certificado próprio, DNS da empresa (RFC 2136 + TSIG) e Cloudflare');
