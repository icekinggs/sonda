// Atualização pelo GitHub: compara o commit em uso com o último do ramo e, com um clique,
// baixa só os arquivos do sistema para dados/versoes/<commit>. O iniciar.js passa a rodar dali.
import { readFileSync } from 'node:fs';
import { mkdir, writeFile, readdir, rm, stat } from 'node:fs/promises';
import { gunzipSync } from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { join, dirname, resolve } from 'node:path';
import { DIR, cifrar, decifrar, trocarArquivo } from './banco.js';
import { FONTES_COMPONENTES, VERSAO_OK, usarBaseExterna } from './scanner.js';

const API = process.env.SONDA_API_GITHUB || 'https://api.github.com';
const ARQ_CONFIG = join(DIR, 'atualizacao.json');
// Arquivos que formam o sistema. Só estes são extraídos do pacote (nada de caminho arbitrário).
const ARQUIVOS = ['server.js', 'scanner.js', 'banco.js', 'paginas.js', 'atualizacao.js', 'dominio.js', 'avisos.js', 'chamados.js', 'estilo.css', 'package.json',
  'fontes/ibm-plex-sans-var.woff2', 'fontes/ibm-plex-mono-400.woff2', 'fontes/ibm-plex-mono-500.woff2'];
// No repositório, o sistema fica na pasta app/ (antes ficava na raiz). Aqui no servidor, sempre na raiz da versão.
const noServidor = relativo => relativo.startsWith('app/') ? relativo.slice(4) : relativo;
const OBRIGATORIOS = ['server.js', 'scanner.js', 'banco.js', 'paginas.js', 'atualizacao.js', 'estilo.css'];

export const versaoAtual = (() => {
  let v; try { v = JSON.parse(readFileSync(join(import.meta.dirname, 'versao.json'), 'utf8')); } catch { v = { commit: null }; }
  for (const p of ['package.json', '../package.json']) { // instalado: junto do código; no repositório: na raiz, acima de app/
    try { v.numero = JSON.parse(readFileSync(join(import.meta.dirname, p), 'utf8')).version; break; } catch { /* tenta o próximo */ }
  }
  return v;
})();

let config = { repo: 'icekinggs/sonda', ramo: 'main', token: null };
try { config = { ...config, ...JSON.parse(readFileSync(ARQ_CONFIG, 'utf8')) }; } catch { /* usa o padrão */ }
export const configuracao = () => ({ repo: config.repo, ramo: config.ramo, temToken: !!config.token });
export async function configurar({ repo, ramo, token }) {
  config.repo = repo; config.ramo = ramo;
  if (token === '') config.token = null; else if (token) config.token = cifrar(token);
  await writeFile(ARQ_CONFIG, JSON.stringify(config), { mode: 0o600 });
  estado.erro = null;
}

export const estado = { verificadoEm: null, ultimo: null, novidades: [], erro: null, falhou: null, go: null };
try { estado.falhou = JSON.parse(readFileSync(join(DIR, 'atualizacao-falhou.json'), 'utf8')); } catch { /* nenhuma falha */ }
// Sonda 2 (Go): um programa só, no lugar do Node. A troca muda o serviço do sistema, então precisa do
// administrador do servidor rodar o instalador uma vez; a atualização por esta tela não serve para ela.
export const ehVersaoGo = numero => Number(/^(\d+)\.\d+\.\d+$/.exec(numero || '')?.[1]) >= 2;
if (ehVersaoGo(versaoAtual.numero)) versaoAtual.numero = null; // package.json de um commit da Sonda 2: este código é o da ponte
export const temNovidade = () => !!estado.ultimo && estado.ultimo.sha !== versaoAtual.commit && !estado.ultimo.go;

// Release mais recente da Sonda 2 no GitHub: número, página e instaladores (só endereços do próprio GitHub).
async function procurarVersaoGo() {
  const r = await github(`/repos/${config.repo}/releases/latest`).catch(() => null);
  const numero = /^v?(\d+\.\d+\.\d+)$/.exec(r?.tag_name || '')?.[1];
  if (!numero || !ehVersaoGo(numero) || r.draft || r.prerelease) return null;
  const doGithub = u => typeof u === 'string' && u.startsWith(`https://github.com/${config.repo}/`) ? u : null;
  const ativo = re => doGithub(r.assets?.find(a => re.test(a?.name || ''))?.browser_download_url);
  return { numero, pagina: doGithub(r.html_url) || `https://github.com/${config.repo}/releases/latest`, data: r.published_at || null,
    windows: ativo(/^Sonda-Setup-\d+\.\d+\.\d+\.exe$/), linux: ativo(/^instalar-linux\.sh$/) };
}

async function github(caminho, tipo = 'json') {
  const r = await fetch(API + caminho, {
    headers: { 'user-agent': 'sonda', accept: 'application/vnd.github+json', ...(config.token && { authorization: 'Bearer ' + decifrar(config.token) }) },
    signal: AbortSignal.timeout(60000),
  });
  if (r.status === 404) throw new Error(config.token ? `Repositório ${config.repo} ou ramo ${config.ramo} não encontrado (ou o token não tem acesso).` : `Repositório ${config.repo} não encontrado. Se ele for privado, informe um token de acesso.`);
  if (r.status === 401) throw new Error('O GitHub recusou o token (vencido ou revogado).');
  if (!r.ok) throw new Error(`GitHub respondeu HTTP ${r.status}.`);
  return tipo === 'json' ? r.json() : Buffer.from(await r.arrayBuffer());
}

export async function verificar() {
  try {
    const c = await github(`/repos/${config.repo}/commits/${encodeURIComponent(config.ramo)}`);
    estado.ultimo = { sha: c.sha, mensagem: c.commit.message.split('\n')[0], data: c.commit.committer?.date };
    estado.novidades = [];
    if (temNovidade()) {
      const pkg = await github(`/repos/${config.repo}/contents/package.json?ref=${c.sha}`).catch(() => null);
      try { estado.ultimo.numero = JSON.parse(Buffer.from(pkg.content, 'base64').toString('utf8')).version; } catch { /* sem número */ }
      if (ehVersaoGo(estado.ultimo.numero)) estado.ultimo.go = true;
    }
    estado.go = await procurarVersaoGo();
    if (temNovidade() && versaoAtual.commit) {
      const cmp = await github(`/repos/${config.repo}/compare/${versaoAtual.commit}...${c.sha}`).catch(() => null);
      estado.novidades = (cmp?.commits || []).reverse().slice(0, 30).map(x => ({ sha: x.sha, mensagem: x.commit.message.split('\n')[0], itens: lerNota(x.commit.message).itens, data: x.commit.committer?.date }));
    }
    if (!estado.novidades.length && temNovidade()) estado.novidades = [{ ...estado.ultimo, itens: lerNota(c.commit.message).itens }];
    estado.erro = null;
  } catch (e) { estado.erro = e.message; }
  estado.verificadoEm = new Date().toISOString();
}

// Nota de atualização: o que mudou entre a versão anterior e a atual, tirado das mensagens de commit
// (1ª linha = título, linhas "- " = itens). Busca uma vez no GitHub e guarda em dados/notas-<commit>.json.
export let notas = null;
const lerNota = m => {
  const [titulo, ...resto] = m.split('\n');
  return { titulo: titulo.trim(), itens: resto.map(l => l.trim()).filter(l => l.startsWith('- ')).map(l => l.slice(2)) };
};
export async function carregarNotas() {
  let ativa; try { ativa = JSON.parse(readFileSync(join(DIR, 'versao-ativa.json'), 'utf8')); } catch { return; }
  const sha = versaoAtual.commit;
  if (!sha || ativa.commit !== sha || !ativa.anterior || ativa.anterior === sha) return; // não veio de uma atualização
  const cache = join(DIR, `notas-${sha}.json`);
  try { notas = JSON.parse(readFileSync(cache, 'utf8')); return; } catch { /* ainda não buscou */ }
  try {
    const cmp = await github(`/repos/${config.repo}/compare/${ativa.anterior}...${sha}`).catch(() => null);
    // Versão anterior sumiu do repositório: mostra só a mensagem da versão atual.
    const commits = cmp?.commits?.length ? cmp.commits.reverse().slice(0, 15) : [await github(`/repos/${config.repo}/commits/${sha}`)];
    notas = commits.map(x => lerNota(x.commit.message)).filter(n => n.titulo);
    await writeFile(cache, JSON.stringify(notas));
  } catch { /* sem GitHub agora: tenta de novo na próxima vez que o servidor subir */ }
}

// Lê um .tar (formato do GitHub, com cabeçalhos pax) e devolve { nome, dados } de cada arquivo comum.
export function* lerTar(buf) {
  let pos = 0; let nomeLongo = null;
  while (pos + 512 <= buf.length) {
    const h = buf.subarray(pos, pos + 512);
    if (h.every(b => b === 0)) break;
    const txt = (a, b) => h.subarray(a, b).toString('utf8').replace(/\0[\s\S]*$/, '');
    const tamanho = parseInt(txt(124, 136).trim() || '0', 8);
    const tipo = h[156] ? String.fromCharCode(h[156]) : '0';
    const prefixo = txt(345, 500);
    let nome = (prefixo ? prefixo + '/' : '') + txt(0, 100);
    const dados = buf.subarray(pos + 512, pos + 512 + tamanho);
    pos += 512 + Math.ceil(tamanho / 512) * 512;
    if (tipo === 'x') { nomeLongo = /\d+ path=([^\n]+)\n/.exec(dados.toString('utf8'))?.[1] || null; continue; }
    if (tipo !== '0') continue;
    if (nomeLongo) { nome = nomeLongo; nomeLongo = null; }
    yield { nome, dados };
  }
}

export async function aplicar() {
  if (estado.ultimo?.go) throw new Error('a Sonda 2 se instala pelo instalador novo (veja o quadro "Sonda 2" nesta tela).');
  if (!temNovidade()) throw new Error('Já está na versão mais nova.');
  const sha = estado.ultimo.sha;
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error('Commit inválido.');
  const pacote = gunzipSync(await github(`/repos/${config.repo}/tarball/${sha}`, 'bin'));
  const destino = join(DIR, 'versoes', sha);
  await rm(destino, { recursive: true, force: true });
  await mkdir(destino, { recursive: true });
  const achados = new Set();
  for (const { nome, dados } of lerTar(pacote)) {
    const relativo = noServidor(nome.split('/').slice(1).join('/')); // tira a pasta "dono-repo-commit/"
    if (!ARQUIVOS.includes(relativo)) continue;
    await mkdir(dirname(join(destino, relativo)), { recursive: true });
    await writeFile(join(destino, relativo), dados);
    achados.add(relativo);
  }
  const faltando = OBRIGATORIOS.filter(f => !achados.has(f));
  if (faltando.length) { await rm(destino, { recursive: true, force: true }); throw new Error('Pacote incompleto, faltam: ' + faltando.join(', ')); }
  for (const f of OBRIGATORIOS.filter(f => f.endsWith('.js'))) {
    const r = spawnSync(process.execPath, ['--check', join(destino, f)], { encoding: 'utf8' });
    if (r.status !== 0) { await rm(destino, { recursive: true, force: true }); throw new Error(`Erro de sintaxe em ${f} na versão nova; atualização cancelada.`); }
  }
  await writeFile(join(destino, 'versao.json'), JSON.stringify({ commit: sha, data: estado.ultimo.data }));
  await writeFile(join(DIR, 'versao-ativa.json'), JSON.stringify({ commit: sha, anterior: versaoAtual.commit }));
  await rm(join(DIR, 'atualizacao-falhou.json'), { force: true });
  // guarda só as 3 versões mais recentes
  const pastas = await readdir(join(DIR, 'versoes')).catch(() => []);
  const comData = await Promise.all(pastas.map(async p => ({ p, t: (await stat(join(DIR, 'versoes', p))).mtimeMs })));
  for (const { p } of comData.sort((a, b) => b.t - a.t).slice(3)) if (p !== versaoAtual.commit) await rm(join(DIR, 'versoes', p), { recursive: true, force: true });
  return sha;
}

export const rodandoComInicializador = () => typeof process.send === 'function';

// Versões antigas do atualizador só baixavam a lista de arquivos que conheciam. Se esta versão chegou
// assim e falta um arquivo novo, baixa do mesmo commit só o que falta. Devolve true se completou.
export async function completarArquivos() {
  const sha = versaoAtual.commit; const aqui = import.meta.dirname;
  if (!sha || !/^[0-9a-f]{40}$/.test(sha) || resolve(aqui).toLowerCase() !== resolve(DIR, 'versoes', sha).toLowerCase()) return false; // só na pasta baixada
  const faltando = ARQUIVOS.filter(f => f.endsWith('.js')).filter(f => { try { readFileSync(join(aqui, f)); return false; } catch { return true; } });
  if (!faltando.length) return false;
  const pacote = gunzipSync(await github(`/repos/${config.repo}/tarball/${sha}`, 'bin'));
  let gravados = 0;
  for (const { nome, dados } of lerTar(pacote)) {
    const relativo = noServidor(nome.split('/').slice(1).join('/'));
    if (!faltando.includes(relativo)) continue;
    await writeFile(join(aqui, relativo), dados);
    if (spawnSync(process.execPath, ['--check', join(aqui, relativo)]).status !== 0) { await rm(join(aqui, relativo), { force: true }); continue; }
    gravados++;
  }
  return gravados > 0;
}

// ---------- Base de falhas conhecidas ----------
// Todo dia a Sonda baixa a lista de CVEs e as datas de fim de suporte dos componentes que ela reconhece
// (jQuery, PHP, Apache...). Só vai o nome do componente: nada sobre os sistemas varridos sai do servidor.
//   OSV (api.osv.dev)        bibliotecas JavaScript, pelo nome no npm
//   NVD (nvd.nist.gov)       servidores (Apache, nginx, PHP, OpenSSL, IIS), pelo CPE; já marca as exploradas na prática (CISA)
//   endoflife.date           até quando cada ramo recebe correções
// Se uma fonte falhar, o componente fica com o que já tinha. Sem base nenhuma, vale a lista embutida no scanner.js.
const URL_OSV = process.env.SONDA_OSV_URL || 'https://api.osv.dev/v1/query';
const URL_NVD = process.env.SONDA_NVD_URL || 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const URL_EOL = process.env.SONDA_EOL_URL || 'https://endoflife.date/api/v1/products/';
const PAUSA_NVD = Number(process.env.SONDA_NVD_PAUSA ?? 7000); // sem chave, a NVD aceita 5 consultas a cada 30 segundos
const ARQ_BASE = join(DIR, 'base-falhas.json');
const SEV_FONTE = { CRITICAL: 'crítica', HIGH: 'alta', MODERATE: 'média', MEDIUM: 'média', LOW: 'baixa' };
const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;

export const estadoBase = { geradaEm: null, total: 0, componentes: 0, falhou: [], erro: null, rodando: false, tentouEm: null };
function resumirBase(base) {
  const ids = new Set(); let comps = 0;
  for (const c of Object.values(base.componentes || {})) { if (c.falhas?.length || c.ciclos) comps++; for (const f of c.falhas || []) ids.add(f[0]); }
  Object.assign(estadoBase, { geradaEm: base.geradaEm || null, total: ids.size, componentes: comps, falhou: base.falhou || [] });
}
try { const b = JSON.parse(readFileSync(ARQ_BASE, 'utf8')); if (usarBaseExterna(b)) resumirBase(b); } catch { /* ainda não baixou: vale a lista embutida */ }

// Primeira frase, sem quebras, até 200 caracteres.
const frase = t => { const s = String(t || '').replace(/\s+/g, ' ').trim(); const p = /^(.{30,200}?\.)\s/.exec(s + ' '); return p ? p[1] : s.length > 200 ? s.slice(0, 197) + '…' : s; };

async function baixarJson(url, opcoes = {}) {
  const r = await fetch(url, { ...opcoes, headers: { 'user-agent': 'sonda', accept: 'application/json', ...opcoes.headers }, signal: AbortSignal.timeout(120000) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// OSV -> [[cve, gravidade, faixas, resumo]]. Os eventos vêm em ordem: introduced abre a faixa; fixed (exclusive) ou last_affected (inclusive) fecha.
export function falhasDoOsv(vulns, pacote) {
  const porId = new Map();
  for (const v of vulns || []) {
    if (v.withdrawn) continue;
    const id = [v.id, ...(v.aliases || [])].find(x => CVE_ID.test(x)); if (!id) continue;
    const faixas = [];
    for (const a of v.affected || []) {
      if (a.package?.ecosystem !== 'npm' || a.package?.name !== pacote) continue;
      for (const r of a.ranges || []) {
        if (r.type !== 'SEMVER' && r.type !== 'ECOSYSTEM') continue;
        let desde;
        for (const e of r.events || []) {
          if ('introduced' in e) desde = e.introduced === '0' ? null : e.introduced;
          else if (desde !== undefined && ('fixed' in e || 'last_affected' in e)) { faixas.push('fixed' in e ? [desde, e.fixed] : [desde, e.last_affected, 'i']); desde = undefined; }
        }
        if (desde !== undefined) faixas.push([desde, null]);
      }
    }
    const boas = faixas.filter(([de, ate]) => (de == null || VERSAO_OK.test(de)) && (ate == null || VERSAO_OK.test(ate)));
    if (!boas.length) continue;
    const sev = SEV_FONTE[String(v.database_specific?.severity || '').toUpperCase()] || 'média';
    const ant = porId.get(id);
    if (ant) ant[2].push(...boas); else porId.set(id, [id, sev, boas, frase(v.summary || v.details)]);
  }
  return [...porId.values()];
}

// NVD -> [[cve, gravidade, faixas, resumo, explorada]]. Só conta o CPE do próprio produto (nginx, não nginx_plus).
export function falhasDaNvd(vulns, cpes) {
  const meus = new Set(cpes); const saida = [];
  for (const { cve } of vulns || []) {
    if (!cve || !CVE_ID.test(cve.id) || /rejected/i.test(cve.vulnStatus || '')) continue;
    const faixas = [];
    for (const conf of cve.configurations || []) for (const no of conf.nodes || []) for (const m of no.cpeMatch || []) {
      if (!m.vulnerable || no.negate) continue;
      const p = String(m.criteria || '').split(':'); if (!meus.has(p[3] + ':' + p[4])) continue;
      const versao = p[5], extra = p[6];
      if (versao === '*' || versao === '-') {
        const de = m.versionStartIncluding || m.versionStartExcluding || null, ate = m.versionEndExcluding || m.versionEndIncluding || null;
        if (!de && !ate) continue; // "todas as versões": vago demais, geraria alarme em todo servidor
        const marcas = (m.versionEndIncluding ? 'i' : '') + (m.versionStartExcluding ? 'x' : '');
        faixas.push(marcas ? [de, ate, marcas] : [de, ate]);
      } else if (extra === '*' || extra === '-') faixas.push([versao, versao, 'i']); // versão exata (pré-lançamentos como rc1 ficam de fora)
    }
    const boas = faixas.filter(([de, ate]) => (de == null || VERSAO_OK.test(de)) && (ate == null || VERSAO_OK.test(ate)));
    if (!boas.length) continue;
    const mt = cve.metrics || {};
    const nota = mt.cvssMetricV31?.[0]?.cvssData?.baseSeverity || mt.cvssMetricV40?.[0]?.cvssData?.baseSeverity || mt.cvssMetricV30?.[0]?.cvssData?.baseSeverity || mt.cvssMetricV2?.[0]?.baseSeverity;
    const descricao = (cve.descriptions || []).find(d => d.lang === 'en')?.value;
    saida.push([cve.id, SEV_FONTE[String(nota || '').toUpperCase()] || 'média', boas, frase(descricao), !!cve.cisaExploitAdd]);
  }
  return saida;
}

// endoflife.date -> { ramo: data de fim | true (acabou, data desconhecida) }. Ramo ainda sem data de fim vira 9999-12-31.
export function ciclosDoEol(json) {
  const ciclos = {};
  for (const r of json?.result?.releases || []) {
    if (!/^\d+(?:\.\d+){0,2}$/.test(r.name || '')) continue;
    ciclos[r.name] = /^\d{4}-\d{2}-\d{2}$/.test(r.eolFrom || '') ? r.eolFrom : r.isEol ? true : '9999-12-31';
  }
  return Object.keys(ciclos).length ? ciclos : null;
}

async function baixarComponente(fonte) {
  const comp = {};
  if (fonte.npm) {
    const vulns = []; let pagina;
    for (let i = 0; i < 20; i++) {
      const j = await baixarJson(URL_OSV, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name: fonte.npm, ecosystem: 'npm' }, ...(pagina && { page_token: pagina }) }) });
      vulns.push(...(j?.vulns || [])); pagina = j?.next_page_token; if (!pagina) break;
    }
    comp.falhas = falhasDoOsv(vulns, fonte.npm);
  }
  if (fonte.cpe) {
    comp.falhas = [];
    for (const cpe of fonte.cpe) {
      for (let inicio = 0, total = 1; inicio < total && inicio < 20000;) {
        if (PAUSA_NVD) await new Promise(r => setTimeout(r, PAUSA_NVD));
        const j = await baixarJson(`${URL_NVD}?virtualMatchString=${encodeURIComponent('cpe:2.3:a:' + cpe)}&resultsPerPage=2000&startIndex=${inicio}`);
        if (!j) break;
        total = j.totalResults || 0; inicio += j.vulnerabilities?.length || total;
        const vistos = new Set(comp.falhas.map(f => f[0]));
        comp.falhas.push(...falhasDaNvd(j.vulnerabilities, fonte.cpe).filter(f => !vistos.has(f[0])));
      }
    }
  }
  if (fonte.eol) comp.ciclos = ciclosDoEol(await baixarJson(URL_EOL + encodeURIComponent(fonte.eol)));
  return comp;
}

// Baixa tudo de novo. Devolve o estado; nunca lança erro (a varredura segue com a base que já tinha).
export async function atualizarBase() {
  if (estadoBase.rodando) return estadoBase;
  estadoBase.rodando = true; estadoBase.tentouEm = new Date().toISOString(); estadoBase.erro = null;
  try {
    let anterior = {}; try { anterior = JSON.parse(readFileSync(ARQ_BASE, 'utf8')).componentes || {}; } catch { /* primeira vez */ }
    const componentes = {}; const falhou = [];
    for (const [chave, fonte] of Object.entries(FONTES_COMPONENTES)) {
      if (!fonte.npm && !fonte.cpe && !fonte.eol) continue;
      try { componentes[chave] = await baixarComponente(fonte); } catch (e) {
        falhou.push(fonte.nome); if (anterior[chave]) componentes[chave] = anterior[chave];
        console.error(`Base de falhas (${fonte.nome}):`, e.message);
      }
    }
    if (falhou.length === Object.keys(FONTES_COMPONENTES).length) throw new Error('nenhuma fonte respondeu (o servidor tem acesso à internet?)');
    const base = { geradaEm: new Date().toISOString(), falhou, componentes };
    await writeFile(ARQ_BASE + '.tmp', JSON.stringify(base));
    await trocarArquivo(ARQ_BASE + '.tmp', ARQ_BASE);
    usarBaseExterna(base); resumirBase(base);
  } catch (e) { estadoBase.erro = e.message; } finally { estadoBase.rodando = false; }
  return estadoBase;
}
// A base vale por um dia.
export const baseVencida = (agora = Date.now()) => !estadoBase.geradaEm || agora - Date.parse(estadoBase.geradaEm) > 22 * 3600e3;
