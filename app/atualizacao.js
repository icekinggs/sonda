// Atualização pelo GitHub: compara o commit em uso com o último do ramo e, com um clique,
// baixa só os arquivos do sistema para dados/versoes/<commit>. O iniciar.js passa a rodar dali.
import { readFileSync } from 'node:fs';
import { mkdir, writeFile, readdir, rm, stat } from 'node:fs/promises';
import { gunzipSync } from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { join, dirname, resolve } from 'node:path';
import { DIR, cifrar, decifrar } from './banco.js';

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

export const estado = { verificadoEm: null, ultimo: null, novidades: [], erro: null, falhou: null };
try { estado.falhou = JSON.parse(readFileSync(join(DIR, 'atualizacao-falhou.json'), 'utf8')); } catch { /* nenhuma falha */ }
export const temNovidade = () => !!estado.ultimo && estado.ultimo.sha !== versaoAtual.commit;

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
    }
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
