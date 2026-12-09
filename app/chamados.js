// Chamados: abre um item no Jira, no GLPI ou no Azure DevOps a partir de uma falha. Node puro, sem dependências.
// cfg = { tipo: jira|glpi|azure, url, projeto, tipoItem, usuario, token, appToken, inseguro }
// Cada função lança um erro com explicação em português. O token nunca entra na mensagem de erro.
import http from 'node:http';
import https from 'node:https';

export const TIPOS = { jira: 'Jira', glpi: 'GLPI', azure: 'Azure DevOps' };
const PADRAO_ITEM = { jira: 'Bug', azure: 'Bug' };
// Nos testes, SONDA_CHAMADOS_LIVRE=1 aceita http (servidor falso local).
const livre = () => process.env.SONDA_CHAMADOS_LIVRE === '1';

// Endereço base: https, sem usuário/senha embutidos e sem barra no fim.
export function urlChamadosValida(texto) {
  let u; try { u = new URL(String(texto || '').trim()); } catch { return null; }
  if (u.username || u.password || u.search || u.hash) return null;
  if (u.protocol !== 'https:' && !(livre() && u.protocol === 'http:')) return null;
  return u.href.replace(/\/+$/, '');
}
export const projetoValido = (tipo, p) => tipo === 'glpi' || (tipo === 'jira' ? /^[A-Z][A-Z0-9_]{0,49}$/.test(p) : /^[^/\\:?#%*|"<>.]{1,64}$/.test(p));
export const tipoItemValido = t => /^[\p{L}\p{N} _-]{1,40}$/u.test(t);

function chamar(url, { method = 'GET', headers = {}, corpo, inseguro = false, tipoCorpo = 'application/json' } = {}) {
  return new Promise((ok, falha) => {
    const u = new URL(url);
    const dados = corpo == null ? null : Buffer.from(JSON.stringify(corpo));
    const r = (u.protocol === 'https:' ? https : http).request(u, {
      method, rejectUnauthorized: !inseguro, timeout: 20000,
      headers: { accept: 'application/json', 'user-agent': 'Sonda', ...(dados && { 'content-type': tipoCorpo, 'content-length': dados.length }), ...headers },
    }, resp => {
      const partes = []; let n = 0;
      resp.on('data', d => { n += d.length; if (n < 1e6) partes.push(d); });
      resp.on('end', () => { const texto = Buffer.concat(partes).toString('utf8'); let json = null; try { json = JSON.parse(texto); } catch { /* não é JSON */ } ok({ status: resp.statusCode, json }); });
      resp.on('error', () => falha(new Error('A conexão caiu no meio da resposta.')));
    });
    r.on('timeout', () => r.destroy(Object.assign(new Error('tempo esgotado'), { code: 'tempo esgotado' })));
    r.on('error', e => falha(new Error(/CERT|SELF_SIGNED|UNABLE_TO/.test(e.code || '')
      ? 'O certificado HTTPS do servidor de chamados não é confiável. Se ele é interno da empresa, marque "aceitar certificado interno".'
      : `Não consegui falar com o servidor de chamados (${e.code || 'erro de rede'}). Confira o endereço e se o servidor da Sonda alcança ele.`)));
    r.end(dados);
  });
}

// Texto de erro que o servidor devolveu, limpo e curto.
function detalhe(j) {
  if (!j) return '';
  const partes = Array.isArray(j) ? j.slice(1, 2) : [...(j.errorMessages || []), ...Object.values(j.errors || {}), j.message].filter(Boolean);
  return partes.map(String).join(' ').replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 200);
}
function recusa(nome, r) {
  if (r.status === 401) return new Error(`${nome} recusou o login (HTTP 401). Confira o usuário e o token.`);
  if (r.status === 403) return new Error(`${nome} negou a permissão (HTTP 403). O dono do token precisa poder criar itens nesse projeto.`);
  if (r.status === 404) return new Error(`${nome} não achou o endereço ou o projeto (HTTP 404). Confira os dois.`);
  const d = detalhe(r.json);
  return new Error(`${nome} recusou (HTTP ${r.status})${d ? `: ${d}` : ''}.`);
}
const b64 = t => Buffer.from(t, 'utf8').toString('base64');
const escHtml = t => String(t).replace(/[&<>"]/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[ch]);
const paraHtml = t => escHtml(t).replace(/\n/g, '<br>');

// ---------- Jira (Cloud ou Server/Data Center) ----------
// Com e-mail/usuário: token de API (Cloud) em Basic. Sem usuário: token pessoal (Server/DC) em Bearer.
const authJira = cfg => cfg.usuario ? 'Basic ' + b64(`${cfg.usuario}:${cfg.token}`) : 'Bearer ' + cfg.token;
async function jira(cfg, item) {
  const h = { authorization: authJira(cfg) };
  if (!item) {
    const r = await chamar(`${cfg.url}/rest/api/2/project/${encodeURIComponent(cfg.projeto)}`, { headers: h, inseguro: cfg.inseguro });
    if (r.status !== 200) throw recusa('O Jira', r);
    return `Conectado ao projeto ${r.json?.name || cfg.projeto}.`;
  }
  const r = await chamar(`${cfg.url}/rest/api/2/issue`, { method: 'POST', headers: h, inseguro: cfg.inseguro, corpo: { fields: {
    project: { key: cfg.projeto }, summary: item.titulo, description: item.texto, issuetype: { name: cfg.tipoItem || PADRAO_ITEM.jira }, labels: ['sonda'],
  } } });
  if (r.status !== 201 || !r.json?.key) throw recusa('O Jira', r);
  return { chave: r.json.key, url: `${cfg.url}/browse/${encodeURIComponent(r.json.key)}` };
}

// ---------- GLPI (API REST: .../apirest.php) ----------
const URGENCIA = { 'crítica': 5, 'alta': 4, 'média': 3, 'baixa': 2, 'info': 1 };
async function glpi(cfg, item) {
  const base = { ...(cfg.appToken && { 'app-token': cfg.appToken }) };
  const ini = await chamar(`${cfg.url}/initSession`, { headers: { ...base, authorization: `user_token ${cfg.token}` }, inseguro: cfg.inseguro });
  if (ini.status !== 200 || !ini.json?.session_token) throw recusa('O GLPI', ini);
  const h = { ...base, 'session-token': ini.json.session_token };
  try {
    if (!item) return 'Conectado ao GLPI.';
    const r = await chamar(`${cfg.url}/Ticket`, { method: 'POST', headers: h, inseguro: cfg.inseguro, corpo: { input: {
      name: item.titulo, content: paraHtml(item.texto), type: 1, urgency: URGENCIA[item.sev] || 3,
    } } });
    if (r.status !== 201 || !r.json?.id) throw recusa('O GLPI', r);
    return { chave: `#${r.json.id}`, url: `${cfg.url.replace(/\/apirest\.php$/i, '')}/front/ticket.form.php?id=${encodeURIComponent(r.json.id)}` };
  } finally {
    await chamar(`${cfg.url}/killSession`, { headers: h, inseguro: cfg.inseguro }).catch(() => {});
  }
}

// ---------- Azure DevOps (Boards) ----------
async function azure(cfg, item) {
  const h = { authorization: 'Basic ' + b64(':' + cfg.token) };
  const proj = encodeURIComponent(cfg.projeto);
  if (!item) {
    const r = await chamar(`${cfg.url}/_apis/projects/${proj}?api-version=7.0`, { headers: h, inseguro: cfg.inseguro });
    if (r.status !== 200) throw recusa('O Azure DevOps', r.status === 203 ? { status: 401 } : r); // 203 = página de login: token inválido
    return `Conectado ao projeto ${r.json?.name || cfg.projeto}.`;
  }
  const tipo = cfg.tipoItem || PADRAO_ITEM.azure;
  // Em Bug o texto vai em "Passos para reproduzir"; nos outros tipos, na descrição.
  const campoTexto = tipo.toLowerCase() === 'bug' ? 'Microsoft.VSTS.TCM.ReproSteps' : 'System.Description';
  const r = await chamar(`${cfg.url}/${proj}/_apis/wit/workitems/${encodeURIComponent('$' + tipo)}?api-version=7.0`, {
    method: 'POST', headers: h, inseguro: cfg.inseguro, tipoCorpo: 'application/json-patch+json',
    corpo: [
      { op: 'add', path: '/fields/System.Title', value: item.titulo },
      { op: 'add', path: `/fields/${campoTexto}`, value: paraHtml(item.texto) },
      { op: 'add', path: '/fields/System.Tags', value: 'Sonda' },
    ],
  });
  if (r.status === 203) throw recusa('O Azure DevOps', { status: 401 });
  if (r.status !== 200 || !r.json?.id) throw recusa('O Azure DevOps', r);
  return { chave: `#${r.json.id}`, url: r.json._links?.html?.href || `${cfg.url}/${proj}/_workitems/edit/${r.json.id}` };
}

// ---------- Comentário num chamado já aberto (ex.: a falha sumiu) ----------
const COMENTAR = {
  async jira(cfg, chave, texto) {
    const r = await chamar(`${cfg.url}/rest/api/2/issue/${encodeURIComponent(chave)}/comment`, { method: 'POST', headers: { authorization: authJira(cfg) }, inseguro: cfg.inseguro, corpo: { body: texto } });
    if (r.status !== 201) throw recusa('O Jira', r);
  },
  async glpi(cfg, chave, texto) {
    const id = String(chave).replace(/^#/, '');
    const base = { ...(cfg.appToken && { 'app-token': cfg.appToken }) };
    const ini = await chamar(`${cfg.url}/initSession`, { headers: { ...base, authorization: `user_token ${cfg.token}` }, inseguro: cfg.inseguro });
    if (ini.status !== 200 || !ini.json?.session_token) throw recusa('O GLPI', ini);
    const h = { ...base, 'session-token': ini.json.session_token };
    try {
      const r = await chamar(`${cfg.url}/Ticket/${encodeURIComponent(id)}/ITILFollowup`, { method: 'POST', headers: h, inseguro: cfg.inseguro, corpo: { input: { itemtype: 'Ticket', items_id: Number(id), content: paraHtml(texto) } } });
      if (r.status !== 201) throw recusa('O GLPI', r);
    } finally { await chamar(`${cfg.url}/killSession`, { headers: h, inseguro: cfg.inseguro }).catch(() => {}); }
  },
  async azure(cfg, chave, texto) {
    const id = String(chave).replace(/^#/, '');
    const r = await chamar(`${cfg.url}/${encodeURIComponent(cfg.projeto)}/_apis/wit/workItems/${encodeURIComponent(id)}/comments?api-version=7.0-preview.3`, { method: 'POST', headers: { authorization: 'Basic ' + b64(':' + cfg.token) }, inseguro: cfg.inseguro, corpo: { text: paraHtml(texto) } });
    if (r.status === 203) throw recusa('O Azure DevOps', { status: 401 });
    if (r.status !== 200) throw recusa('O Azure DevOps', r);
  },
};
export async function comentarChamado(cfg, chave, texto) {
  if (!COMENTAR[cfg?.tipo]) throw new Error('Nenhum sistema de chamados configurado.');
  await COMENTAR[cfg.tipo](cfg, chave, texto);
}

const FUNCOES = { jira, glpi, azure };
// Confere endereço, projeto e token sem criar nada. Devolve um texto curto.
export async function testarChamados(cfg) {
  if (!FUNCOES[cfg?.tipo]) throw new Error('Escolha o sistema de chamados.');
  return FUNCOES[cfg.tipo](cfg, null);
}
// item = { titulo, texto, sev }. Devolve { chave, url }.
export async function abrirChamado(cfg, item) {
  if (!FUNCOES[cfg?.tipo]) throw new Error('Nenhum sistema de chamados configurado.');
  const x = await FUNCOES[cfg.tipo](cfg, item);
  if (!/^https?:\/\//.test(x.url)) x.url = '';
  x.chave = String(x.chave).slice(0, 40);
  return x;
}
