// Avisos da Sonda: e-mail (SMTP), Microsoft Teams, Telegram, Slack e webhook genérico. Node puro, sem dependências.
// Uma mensagem é { titulo, linhas: [texto], link }. Cada função lança um erro com explicação em português.
import net from 'node:net';
import tls from 'node:tls';
import { randomBytes, createHmac } from 'node:crypto';

// Endereço de e-mail simples: sem espaços, quebras de linha nem caracteres que mudam o cabeçalho.
export const emailValido = e => /^[^\s@<>()",;:\\[\]]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(e) && e.length <= 254;
export const tokenTelegramValido = t => /^\d{5,15}:[A-Za-z0-9_-]{30,60}$/.test(t);
export const chatTelegramValido = c => /^-?\d{1,20}$/.test(c) || /^@[A-Za-z0-9_]{5,32}$/.test(c);
// Webhook do Teams (fluxo "Quando uma solicitação de webhook do Teams for recebida"): só HTTPS e só domínios da Microsoft.
const HOSTS_TEAMS = /(\.logic\.azure\.com|\.powerplatform\.com|\.powerautomate\.com|\.webhook\.office\.com)$/i;
export function urlTeamsValida(texto) {
  let u; try { u = new URL(texto); } catch { return false; }
  if (process.env.SONDA_TEAMS_LIVRE === '1' && /^https?:$/.test(u.protocol)) return true; // só nos testes
  return u.protocol === 'https:' && !u.username && !u.password && HOSTS_TEAMS.test(u.hostname);
}

// Slack: "Incoming Webhook" do aplicativo do Slack (hooks.slack.com/services/...).
export function urlSlackValida(texto) {
  let u; try { u = new URL(texto); } catch { return false; }
  if (process.env.SONDA_TEAMS_LIVRE === '1' && /^https?:$/.test(u.protocol)) return true; // só nos testes
  return u.protocol === 'https:' && !u.username && !u.password && u.hostname === 'hooks.slack.com' && /^\/services\/[A-Za-z0-9/_-]+$/.test(u.pathname);
}
// Webhook genérico: qualquer endereço http(s) sem usuário e senha na URL (pode ser um servidor interno de automação).
export function urlWebhookValida(texto) {
  let u; try { u = new URL(texto); } catch { return false; }
  return /^https?:$/.test(u.protocol) && !u.username && !u.password && texto.length <= 1000;
}

const textoSimples = m => [m.titulo, '', ...m.linhas, ...(m.link ? ['', m.link] : [])].join('\n');

// ---------- E-mail (SMTP) ----------
// Lê as respostas do servidor (uma resposta pode ter várias linhas: "250-..." e a última "250 ...").
function leitor() {
  let buf = ''; let erro = null; let esperando = null; const prontas = [];
  const tentar = () => {
    for (;;) {
      let pos = 0; let fim = -1; const linhas = [];
      for (;;) {
        const i = buf.indexOf('\r\n', pos); if (i < 0) break;
        const l = buf.slice(pos, i); linhas.push(l); pos = i + 2;
        if (/^\d{3}(?: |$)/.test(l)) { fim = pos; break; }
      }
      if (fim < 0) break;
      buf = buf.slice(fim);
      prontas.push({ codigo: Number(linhas.at(-1).slice(0, 3)), texto: linhas.map(l => l.slice(4)).join('\n') });
    }
    if (esperando && (prontas.length || erro)) { const e = esperando; esperando = null; if (prontas.length) e.ok(prontas.shift()); else e.falha(erro); }
  };
  const ouvir = { data: d => { buf += d.toString('latin1'); if (buf.length > 1e6) erro = new Error('Resposta grande demais do servidor de e-mail.'); tentar(); },
    error: e => { erro ||= e; tentar(); }, close: () => { erro ||= new Error('O servidor de e-mail fechou a conexão.'); tentar(); } };
  return {
    ligar(s) { for (const [ev, fn] of Object.entries(ouvir)) s.on(ev, fn); s.setTimeout(20000, () => s.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }))); },
    soltar(s) { for (const [ev, fn] of Object.entries(ouvir)) s.off(ev, fn); s.setTimeout(0); },
    proxima: () => new Promise((ok, falha) => { esperando = { ok, falha }; tentar(); }),
  };
}

const b64 = t => Buffer.from(t, 'utf8').toString('base64');
const cabecalhoUtf8 = t => /^[\x20-\x7e]*$/.test(t) ? t : `=?UTF-8?B?${b64(t)}?=`;

function explicarSmtp(e, cfg) {
  const onde = `${cfg.servidor}:${cfg.porta}`;
  if (e.code === 'ENOTFOUND' || e.code === 'EAI_AGAIN') return `Não achei o servidor de e-mail "${cfg.servidor}" no DNS.`;
  if (e.code === 'ECONNREFUSED') return `O servidor ${onde} recusou a conexão. Confira o endereço e a porta.`;
  if (e.code === 'ETIMEDOUT' || e.code === 'ECONNRESET') return `O servidor ${onde} não respondeu. Confira a porta e se o firewall libera a saída da Sonda para ele.`;
  if (/certificate|self.signed|unable to verify|altnames/i.test(e.message)) return `O certificado do servidor de e-mail não foi aceito (${e.message}). Se ele usa certificado interno da empresa, marque "Aceitar certificado interno".`;
  if (/wrong version number|packet length/i.test(e.message)) return 'A criptografia escolhida não bate com a porta. Normalmente: porta 587 = STARTTLS; porta 465 = TLS direto.';
  return e.message;
}

export async function enviarEmail(cfg, msg) {
  const para = String(cfg.para || '').split(/[,;\s]+/).filter(Boolean);
  if (!para.length) throw new Error('Informe pelo menos um destinatário.');
  for (const e of [cfg.de, ...para]) if (!emailValido(e)) throw new Error(`E-mail inválido: ${e}`);
  if (cfg.usuario && cfg.seguranca === 'nenhuma') throw new Error('Sem criptografia, a senha do e-mail iria aberta pela rede. Use STARTTLS ou TLS.');
  const servername = net.isIP(cfg.servidor) ? undefined : cfg.servidor;
  const l = leitor();
  let sock = cfg.seguranca === 'tls'
    ? tls.connect({ host: cfg.servidor, port: cfg.porta, servername, rejectUnauthorized: !cfg.inseguro })
    : net.connect({ host: cfg.servidor, port: cfg.porta });
  l.ligar(sock);
  // nome: o que aparece no erro. Nunca o comando inteiro (no login ele leva a senha).
  const enviar = async (linha, codigos, nome) => {
    if (linha != null) sock.write(linha + '\r\n');
    const r = await l.proxima();
    if (!codigos.includes(r.codigo)) {
      const comando = nome || (linha == null ? 'conexão' : linha.split(/[ :]/)[0]);
      if (r.codigo === 535 || (comando === 'login' && r.codigo >= 500)) throw new Error(`O servidor de e-mail recusou o usuário ou a senha (${r.codigo} ${r.texto.split('\n')[0]}). No Microsoft 365, a conta precisa ter o "SMTP autenticado" ligado.`);
      throw new Error(`O servidor de e-mail respondeu ${r.codigo} ao ${comando}: ${r.texto.split('\n')[0]}`);
    }
    return r;
  };
  try {
    await enviar(null, [220]);
    let ehlo = await enviar('EHLO sonda', [250]);
    if (cfg.seguranca === 'starttls') {
      if (!/^STARTTLS\b/im.test(ehlo.texto)) throw new Error('O servidor de e-mail não oferece STARTTLS nesta porta. Tente TLS direto (porta 465).');
      await enviar('STARTTLS', [220]);
      l.soltar(sock);
      sock = tls.connect({ socket: sock, servername, rejectUnauthorized: !cfg.inseguro });
      await new Promise((ok, falha) => { sock.once('secureConnect', ok); sock.once('error', falha); });
      l.ligar(sock);
      ehlo = await enviar('EHLO sonda', [250]);
    }
    if (cfg.usuario) {
      const auth = /^AUTH[ =](.*)$/im.exec(ehlo.texto)?.[1] || '';
      if (/\bPLAIN\b/i.test(auth) || !/\bLOGIN\b/i.test(auth)) await enviar('AUTH PLAIN ' + b64(`\0${cfg.usuario}\0${cfg.senha || ''}`), [235], 'login');
      else { await enviar('AUTH LOGIN', [334], 'login'); await enviar(b64(cfg.usuario), [334], 'login'); await enviar(b64(cfg.senha || ''), [235], 'login'); }
    }
    await enviar(`MAIL FROM:<${cfg.de}>`, [250]);
    for (const p of para) await enviar(`RCPT TO:<${p}>`, [250, 251]);
    await enviar('DATA', [354]);
    const corpo = b64(textoSimples(msg)).replace(/.{1,76}/g, '$&\r\n');
    const dominio = cfg.de.split('@')[1];
    await enviar([
      `From: Sonda <${cfg.de}>`, `To: ${para.join(', ')}`, `Subject: ${cabecalhoUtf8(msg.titulo)}`, `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${randomBytes(12).toString('hex')}@${dominio}>`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64', 'Auto-Submitted: auto-generated', '', corpo + '.',
    ].join('\r\n'), [250], 'envio da mensagem');
    sock.write('QUIT\r\n');
  } catch (e) {
    throw new Error(explicarSmtp(e, cfg));
  } finally {
    setTimeout(() => sock.destroy(), 500).unref();
  }
}

// ---------- Teams ----------
export async function enviarTeams(url, msg) {
  if (!urlTeamsValida(url)) throw new Error('Endereço do webhook do Teams inválido.');
  const card = {
    $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4',
    body: [{ type: 'TextBlock', text: msg.titulo, weight: 'Bolder', size: 'Medium', wrap: true },
      ...msg.linhas.map(t => ({ type: 'TextBlock', text: t, wrap: true, spacing: 'Small' }))],
    actions: msg.link ? [{ type: 'Action.OpenUrl', title: 'Abrir na Sonda', url: msg.link }] : [],
  };
  let r;
  try {
    r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(20000),
      body: JSON.stringify({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: card }] }) });
  } catch (e) { throw new Error(`Não consegui falar com o Teams (${e.cause?.code || e.name}). Confira se o servidor da Sonda acessa a internet.`); }
  if (!r.ok) throw new Error(`O Teams recusou o aviso (HTTP ${r.status}). Confira se o fluxo do webhook ainda existe e está ligado.`);
}

// ---------- Slack ----------
// Texto no formato do Slack: *negrito* e <link|texto>. Caracteres especiais escapados.
const slackEsc = t => String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
export async function enviarSlack(url, msg) {
  if (!urlSlackValida(url)) throw new Error('Endereço do webhook do Slack inválido.');
  const texto = [`*${slackEsc(msg.titulo)}*`, ...msg.linhas.map(slackEsc), ...(msg.link ? [`<${msg.link}|Abrir na Sonda>`] : [])].join('\n').slice(0, 3800);
  let r;
  try { r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(20000), body: JSON.stringify({ text: texto }) }); }
  catch (e) { throw new Error(`Não consegui falar com o Slack (${e.cause?.code || e.name}). Confira se o servidor da Sonda acessa a internet.`); }
  if (!r.ok) {
    const corpo = (await r.text().catch(() => '')).slice(0, 80);
    throw new Error(`O Slack recusou o aviso (HTTP ${r.status}${corpo ? `: ${corpo}` : ''}). ${/no_service|invalid_token|channel_not_found/.test(corpo) ? 'O webhook foi apagado ou o canal não existe mais: gere outro no app do Slack.' : 'Confira o endereço do webhook.'}`);
  }
}

// ---------- Webhook genérico ----------
// POST com JSON. Com segredo, vai o cabeçalho X-Sonda-Assinatura: sha256=<HMAC-SHA256 do corpo>, para o destino conferir a origem.
export async function enviarWebhook({ url, segredo }, msg) {
  if (!urlWebhookValida(url)) throw new Error('Endereço do webhook inválido.');
  const corpo = JSON.stringify({ origem: 'sonda', titulo: msg.titulo, linhas: msg.linhas, texto: textoSimples(msg), link: msg.link || null, enviadoEm: new Date().toISOString() });
  const h = { 'content-type': 'application/json', 'user-agent': 'Sonda' };
  if (segredo) h['x-sonda-assinatura'] = 'sha256=' + createHmac('sha256', segredo).update(corpo).digest('hex');
  let r;
  try { r = await fetch(url, { method: 'POST', headers: h, body: corpo, redirect: 'manual', signal: AbortSignal.timeout(20000) }); }
  catch (e) { throw new Error(`Não consegui falar com o webhook (${e.cause?.code || e.name}). Confira o endereço e se o servidor da Sonda alcança esse destino.`); }
  if (r.status < 200 || r.status >= 300) throw new Error(`O webhook respondeu HTTP ${r.status}. A Sonda espera uma resposta 2xx.`);
}

// ---------- Telegram ----------
export async function enviarTelegram({ token, chat }, msg) {
  if (!tokenTelegramValido(token)) throw new Error('Token do bot do Telegram inválido.');
  if (!chatTelegramValido(String(chat))) throw new Error('Chat do Telegram inválido. Use o número do chat ou @nome_do_canal.');
  const api = process.env.SONDA_API_TELEGRAM || 'https://api.telegram.org';
  let r;
  try {
    r = await fetch(`${api}/bot${token}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(20000),
      body: JSON.stringify({ chat_id: chat, text: textoSimples(msg).slice(0, 4000), disable_web_page_preview: true }) });
  } catch (e) { throw new Error(`Não consegui falar com o Telegram (${e.cause?.code || e.name}). Confira se o servidor da Sonda acessa a internet.`); }
  const j = await r.json().catch(() => ({}));
  if (!j.ok) {
    if (r.status === 401) throw new Error('O Telegram não reconheceu o token do bot.');
    if (r.status === 400 || r.status === 403) throw new Error(`O Telegram recusou: ${String(j.description || r.status).slice(0, 150)}. O bot precisa estar no grupo ou canal (e ser admin, em canal), e alguém precisa ter mandado uma mensagem para ele antes.`);
    throw new Error(`O Telegram respondeu HTTP ${r.status}.`);
  }
}
