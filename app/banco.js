// Dados em arquivos JSON: nada para instalar, funciona igual no Windows e no Linux.
import { readFile, writeFile, rename, mkdir, appendFile, readdir, unlink } from 'node:fs/promises';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes, scrypt, timingSafeEqual, createCipheriv, createDecipheriv } from 'node:crypto';
import { promisify } from 'node:util';

const arg = process.argv.indexOf('--dados');
export const DIR = resolve(arg > 0 ? process.argv[arg + 1] : process.env.SONDA_DADOS || join(import.meta.dirname, 'dados'));
const PASTA_VARREDURAS = join(DIR, 'varreduras');
await mkdir(PASTA_VARREDURAS, { recursive: true });

async function lerJson(arquivo, padrao) {
  try { return JSON.parse(await readFile(arquivo, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return padrao; throw e; }
}
// Troca o temporário pelo arquivo. No Windows falha (EPERM/EBUSY) se outro programa, como o antivírus,
// está lendo o arquivo naquele instante: tenta de novo por até 2 segundos.
export async function trocarArquivo(de, para) {
  for (let i = 0; ; i++) {
    try { return await rename(de, para); } catch (e) {
      if (i >= 20 || !['EPERM', 'EBUSY', 'EACCES'].includes(e.code)) throw e;
      await new Promise(r => setTimeout(r, 100));
    }
  }
}
// Grava num temporário e renomeia: se a máquina cair no meio, o arquivo antigo continua inteiro.
// A fila por arquivo evita duas gravações simultâneas no mesmo .tmp.
const filas = new Map();
function gravar(arquivo, valor) {
  const p = (filas.get(arquivo) || Promise.resolve()).then(async () => {
    await writeFile(arquivo + '.tmp', JSON.stringify(valor, null, 1));
    await trocarArquivo(arquivo + '.tmp', arquivo);
  }).catch(e => console.error('Falha ao gravar', arquivo, e));
  filas.set(arquivo, p);
  return p;
}

export const config = {
  host: '0.0.0.0', porta: 8095, https: null, maxSimultaneas: 2,
  ...await lerJson(join(DIR, 'config.json'), {}),
};
// O que o administrador muda pela tela (Configurações). Separado do config.json, que é do instalador.
// prazos: dias para corrigir cada gravidade, contados da primeira varredura que encontrou a falha.
export const PRAZOS_PADRAO = { 'crítica': 7, 'alta': 30, 'média': 90, 'baixa': 180 };
const prefLidas = await lerJson(join(DIR, 'preferencias.json'), {});
export const preferencias = { empresa: '', ...prefLidas, prazos: { ...PRAZOS_PADRAO, ...prefLidas.prazos } };
export const salvarPreferencias = () => gravar(join(DIR, 'preferencias.json'), preferencias);
// Fuso horário das telas, dos relatórios e da agenda. Servidor em UTC (comum em Linux de nuvem): Brasília por padrão.
export const FUSO_SERVIDOR = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
export const FUSOS = {
  'America/Sao_Paulo': 'Brasília (UTC−3)', 'America/Noronha': 'Fernando de Noronha (UTC−2)', 'America/Manaus': 'Amazonas e Roraima (UTC−4)',
  'America/Cuiaba': 'Mato Grosso e Mato Grosso do Sul (UTC−4)', 'America/Porto_Velho': 'Rondônia (UTC−4)', 'America/Rio_Branco': 'Acre (UTC−5)', UTC: 'UTC',
};
const SEM_FUSO = ['utc', 'etc/utc', 'etc/gmt', 'gmt', 'etc/universal', 'universal', 'zulu', 'etc/zulu'];
export const fusoPadrao = () => SEM_FUSO.includes(FUSO_SERVIDOR.toLowerCase()) ? 'America/Sao_Paulo' : FUSO_SERVIDOR;
export const fusoAtual = () => preferencias.fuso || fusoPadrao();
export function aplicarFuso() { process.env.TZ = fusoAtual(); }
aplicarFuso();

export const usuarios = await lerJson(join(DIR, 'usuarios.json'), []);
export const sistemas = await lerJson(join(DIR, 'sistemas.json'), []);
export const salvarUsuarios = () => gravar(join(DIR, 'usuarios.json'), usuarios);
export const salvarSistemas = () => gravar(join(DIR, 'sistemas.json'), sistemas);

// Tratamento das falhas, por sistema e por tipo de falha: vale também para as próximas varreduras.
// { [sistemaId]: { [idDaFalha]: { estado: 'em_correcao' | 'risco_aceito' | 'falso_positivo', nota, por, nome, em } } }
export const tratamentos = await lerJson(join(DIR, 'tratamentos.json'), {});
export const salvarTratamentos = () => gravar(join(DIR, 'tratamentos.json'), tratamentos);

export const varreduras = new Map();
for (const f of await readdir(PASTA_VARREDURAS)) {
  if (!f.endsWith('.json')) continue;
  const v = await lerJson(join(PASTA_VARREDURAS, f), null);
  if (!v) continue;
  if (v.situacao === 'rodando') Object.assign(v, { situacao: 'interrompida', fase: undefined });
  varreduras.set(v.id, v);
}
export const salvarVarredura = v => gravar(join(PASTA_VARREDURAS, v.id + '.json'), v);
export async function excluirVarredura(id) {
  varreduras.delete(id);
  await filas.get(join(PASTA_VARREDURAS, id + '.json'));
  await unlink(join(PASTA_VARREDURAS, id + '.json')).catch(() => {});
}

const ARQ_AUDITORIA = join(DIR, 'auditoria.jsonl');
export const auditar = (usuario, acao, detalhe = '', ip = '') =>
  appendFile(ARQ_AUDITORIA, JSON.stringify({ em: new Date().toISOString(), usuario, acao, detalhe, ip }) + '\n').catch(e => console.error('Falha na auditoria', e));
export async function lerAuditoria(max = 500) {
  const txt = await readFile(ARQ_AUDITORIA, 'utf8').catch(() => '');
  return txt.trim().split('\n').filter(Boolean).slice(-max).reverse().map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

const scryptA = promisify(scrypt);
export async function hashSenha(senha) {
  const sal = randomBytes(16).toString('hex');
  return { sal, hash: (await scryptA(senha, sal, 64)).toString('hex') };
}
export async function confereSenha(senha, u) {
  // Sem usuário, calcula mesmo assim: o tempo de resposta não revela se o login existe.
  const h = await scryptA(String(senha), u?.sal || 'x'.repeat(32), 64);
  return !!u && timingSafeEqual(h, Buffer.from(u.hash, 'hex'));
}

// Senhas de login dos sistemas e o token do GitHub ficam cifrados (AES-256-GCM). A chave fica num arquivo
// separado: uma cópia de sistemas.json ou um JSON exportado sozinho não entrega as senhas.
const ARQ_CHAVE = join(DIR, 'chave.bin');
let chave;
try { chave = readFileSync(ARQ_CHAVE); } catch { chave = randomBytes(32); writeFileSync(ARQ_CHAVE, chave, { mode: 0o600 }); }
export function cifrar(texto) {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', chave, iv);
  const dados = Buffer.concat([c.update(String(texto), 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), dados].map(x => x.toString('base64')).join('.');
}
export function decifrar(s) {
  const [iv, tag, dados] = s.split('.').map(x => Buffer.from(x, 'base64'));
  const d = createDecipheriv('aes-256-gcm', chave, iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(dados), d.final()]).toString('utf8');
}
