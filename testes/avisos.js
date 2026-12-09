// Avisos: e-mail (SMTP com STARTTLS e login), Teams e Telegram contra servidores de mentira; cálculo da agenda.
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.SONDA_DADOS = await mkdtemp(join(tmpdir(), 'sonda-avisos-'));
const D = await import('../app/dominio.js');
const A = await import('../app/avisos.js');
const P = await import('../app/paginas.js');
const { cert, chave } = D.autoassinado(['localhost']);
const MSG = { titulo: 'Portal: 2 falhas novas, 1 crítica', linhas: ['• [Alta] Injeção de SQL', '• [Média] Falta CSP'], link: 'https://sonda.empresa.com.br/varreduras/1' };

// --- Servidor de e-mail de mentira ---
function servidorSmtp({ senhaCerta = 'senha-do-email' } = {}) {
  const recebidas = [];
  const srv = net.createServer(cru => {
    let sock = cru; let buf = ''; let dados = null; let seguro = false; const m = { para: [] };
    const w = t => sock.write(t + '\r\n');
    const linha = l => {
      if (dados !== null) { if (l === '.') { recebidas.push({ ...m, dados }); dados = null; w('250 aceito'); } else dados += l + '\r\n'; return; }
      const c = l.split(' ')[0].toUpperCase();
      if (c === 'EHLO') { w('250-teste'); w(seguro ? '250-AUTH PLAIN LOGIN' : '250-STARTTLS'); w('250 OK'); }
      else if (c === 'STARTTLS') {
        w('220 pode');
        cru.removeAllListeners('data');
        sock = new tls.TLSSocket(cru, { isServer: true, cert, key: chave }); seguro = true; ligar(sock);
      } else if (c === 'AUTH') {
        const [, usuario, senha] = Buffer.from(l.split(' ')[2], 'base64').toString().split('\0');
        Object.assign(m, { usuario, senha, seguroNoLogin: seguro });
        w(senha === senhaCerta ? '235 ok' : '535 5.7.8 autenticação falhou');
      } else if (c === 'MAIL') { if (!seguro) return w('530 precisa STARTTLS'); m.de = l; w('250 ok'); }
      else if (c === 'RCPT') { m.para.push(l); w('250 ok'); }
      else if (c === 'DATA') { dados = ''; w('354 manda'); }
      else if (c === 'QUIT') { w('221 tchau'); sock.end(); }
      else w('500 ?');
    };
    const ligar = s => { s.on('data', d => { buf += d.toString('latin1'); let i; while ((i = buf.indexOf('\r\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 2); linha(l); } }); s.on('error', () => {}); };
    ligar(cru); w('220 teste ESMTP');
  });
  return new Promise(r => srv.listen(0, '127.0.0.1', () => r({ srv, porta: srv.address().port, recebidas })));
}

const smtp = await servidorSmtp();
const cfg = { servidor: '127.0.0.1', porta: smtp.porta, seguranca: 'starttls', usuario: 'sonda@empresa.com.br', senha: 'senha-do-email', de: 'sonda@empresa.com.br', para: 'ti@empresa.com.br, seg@empresa.com.br', inseguro: true };
await A.enviarEmail(cfg, MSG);
const [email] = smtp.recebidas;
assert.ok(email.seguroNoLogin, 'a senha só vai depois do STARTTLS');
assert.equal(email.usuario, 'sonda@empresa.com.br'); assert.equal(email.senha, 'senha-do-email');
assert.equal(email.para.length, 2, 'manda para os dois destinatários');
assert.match(email.dados, /^Subject: =\?UTF-8\?B\?/m, 'assunto com acento codificado');
const assunto = Buffer.from(/^Subject: =\?UTF-8\?B\?([^?]+)\?=/m.exec(email.dados)[1], 'base64').toString();
assert.equal(assunto, MSG.titulo);
const corpo = Buffer.from(email.dados.split('\r\n\r\n')[1].replace(/\s/g, ''), 'base64').toString();
assert.ok(corpo.includes('Injeção de SQL') && corpo.includes(MSG.link), 'corpo com as falhas e o link');

await assert.rejects(A.enviarEmail({ ...cfg, inseguro: false }, MSG), /certificado/, 'certificado não confiável é recusado e explicado');
await assert.rejects(A.enviarEmail({ ...cfg, senha: 'errada-123' }, MSG), e => /usuário ou a senha/.test(e.message) && !e.message.includes('errada-123') && !e.message.includes(Buffer.from('\0sonda@empresa.com.br\0errada-123').toString('base64')), 'senha errada: explica sem mostrar a senha');
await assert.rejects(A.enviarEmail({ ...cfg, seguranca: 'nenhuma' }, MSG), /iria aberta/, 'não manda senha sem criptografia');
await assert.rejects(A.enviarEmail({ ...cfg, de: 'x@empresa.com.br\r\nBcc: a@b.com' }, MSG), /E-mail inválido/, 'não deixa injetar cabeçalho');
await assert.rejects(A.enviarEmail({ ...cfg, porta: 1 }, MSG), /recusou a conexão|não respondeu/, 'porta errada é explicada');
smtp.srv.close();

// --- Telegram e Teams de mentira ---
const pedidos = [];
let respostaTelegram = { status: 200, corpo: { ok: true } };
const api = http.createServer(async (req, res) => {
  let b = ''; for await (const p of req) b += p;
  pedidos.push({ url: req.url, corpo: JSON.parse(b), bruto: b, cab: req.headers });
  if (req.url === '/recusa') { res.writeHead(404); return res.end('no_service'); }
  if (req.url.startsWith('/bot')) { res.writeHead(respostaTelegram.status, { 'content-type': 'application/json' }); return res.end(JSON.stringify(respostaTelegram.corpo)); }
  res.writeHead(202); res.end();
});
await new Promise(r => api.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${api.address().port}`;
process.env.SONDA_API_TELEGRAM = base;
const token = '123456789:' + 'A'.repeat(35);
await A.enviarTelegram({ token, chat: '-1001234567890' }, MSG);
assert.equal(pedidos[0].url, `/bot${token}/sendMessage`);
assert.equal(pedidos[0].corpo.chat_id, '-1001234567890');
assert.ok(pedidos[0].corpo.text.startsWith(MSG.titulo) && pedidos[0].corpo.text.includes(MSG.link));
respostaTelegram = { status: 401, corpo: { ok: false, description: 'Unauthorized' } };
await assert.rejects(A.enviarTelegram({ token, chat: '-100' }, MSG), e => /não reconheceu o token/.test(e.message) && !e.message.includes(token), 'token errado, sem mostrar o token');
await assert.rejects(A.enviarTelegram({ token: 'nada', chat: '1' }, MSG), /Token do bot/);

assert.ok(A.urlTeamsValida('https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x'), 'aceita o webhook do Teams');
assert.ok(!A.urlTeamsValida('https://site-qualquer.com/hook') && !A.urlTeamsValida('http://prod-1.westus.logic.azure.com/x'), 'recusa outro site e HTTP');
process.env.SONDA_TEAMS_LIVRE = '1';
await A.enviarTeams(base + '/teams', MSG);
const cartao = pedidos.at(-1).corpo.attachments[0];
assert.equal(cartao.contentType, 'application/vnd.microsoft.card.adaptive');
assert.equal(cartao.content.body[0].text, MSG.titulo);
assert.equal(cartao.content.actions[0].url, MSG.link);
// Slack
assert.ok(A.urlSlackValida('https://hooks.slack.com/services/T000/B000/XXXX'));
delete process.env.SONDA_TEAMS_LIVRE;
assert.ok(!A.urlSlackValida('https://hooks.slack.com.golpe.com/services/T/B/X') && !A.urlSlackValida('http://hooks.slack.com/services/T/B/X'), 'Slack: só hooks.slack.com em HTTPS');
process.env.SONDA_TEAMS_LIVRE = '1';
await A.enviarSlack(base + '/slack', { ...MSG, titulo: 'Falha <nova> & grave' });
assert.ok(pedidos.at(-1).corpo.text.startsWith('*Falha &lt;nova&gt; &amp; grave*') && pedidos.at(-1).corpo.text.includes(`<${MSG.link}|Abrir na Sonda>`), 'Slack: título em negrito, escapado, e link');
await assert.rejects(A.enviarSlack(base + '/recusa', MSG), /webhook foi apagado/, 'Slack: webhook apagado');
// Webhook genérico com assinatura
const { createHmac } = await import('node:crypto');
await A.enviarWebhook({ url: base + '/hook', segredo: 'segredo-hook' }, MSG);
const hook = pedidos.at(-1);
assert.equal(hook.corpo.origem, 'sonda'); assert.equal(hook.corpo.titulo, MSG.titulo); assert.deepEqual(hook.corpo.linhas, MSG.linhas);
assert.equal(hook.cab['x-sonda-assinatura'], 'sha256=' + createHmac('sha256', 'segredo-hook').update(hook.bruto).digest('hex'), 'webhook: assinatura HMAC do corpo');
await A.enviarWebhook({ url: base + '/hook2' }, MSG);
assert.equal(pedidos.at(-1).cab['x-sonda-assinatura'], undefined, 'sem segredo, sem assinatura');
await assert.rejects(A.enviarWebhook({ url: base + '/recusa' }, MSG), /HTTP 404/);
assert.ok(!A.urlWebhookValida('https://usuario:senha@exemplo.com.br/x') && !A.urlWebhookValida('ftp://exemplo.com.br'), 'webhook: sem senha na URL e só http(s)');
api.close();

// --- Agenda: próxima execução ---
const L = (a, m, d, h = 0, mi = 0) => new Date(a, m - 1, d, h, mi); // hora local do servidor
const prox = (agenda, depois) => P.proximaExecucao(agenda, depois).getTime();
assert.equal(prox({ freq: 'diaria', hora: '02:00' }, L(2026, 12, 8, 10)), L(2026, 12, 9, 2).getTime(), 'todo dia: amanhã às 2h');
assert.equal(prox({ freq: 'diaria', hora: '23:30' }, L(2026, 12, 8, 10)), L(2026, 12, 8, 23, 30).getTime(), 'todo dia: ainda hoje');
assert.equal(prox({ freq: 'semanal', dia: 1, hora: '02:00' }, L(2026, 12, 8, 10)), L(2026, 12, 14, 2).getTime(), 'toda segunda: a próxima segunda');
assert.equal(prox({ freq: 'semanal', dia: 2, hora: '12:00' }, L(2026, 12, 8, 10)), L(2026, 12, 8, 12).getTime(), 'toda terça: hoje mais tarde (08/12/2026 é terça)');
assert.equal(prox({ freq: 'mensal', dia: 5, hora: '03:00' }, L(2026, 12, 8, 10)), L(2027, 1, 5, 3).getTime(), 'todo dia 5: vira o ano');
assert.equal(prox({ freq: 'mensal', dia: 28, hora: '03:00' }, L(2027, 1, 31, 10)), L(2027, 2, 28, 3).getTime(), 'dia 28 em fevereiro');

console.log('ok: avisos por e-mail (STARTTLS e login), Teams, Telegram, Slack e webhook; cálculo da agenda');
