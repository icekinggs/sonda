// Dados em arquivos JSON: nada para instalar, funciona igual no Windows e no Linux.
import { readFile, writeFile, rename, mkdir, appendFile, readdir, unlink } from 'node:fs/promises';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes, scrypt, timingSafeEqual, createCipheriv, createDecipheriv, createHmac, createHash } from 'node:crypto';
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

// Verificação em duas etapas: código de 6 dígitos de um app autenticador (TOTP, RFC 6238)
// e o QR code para cadastrar no app, desenhado aqui mesmo (sem biblioteca e sem JavaScript na página).

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(buf) {
  let bits = 0, valor = 0, out = '';
  for (const b of buf) { valor = (valor << 8) | b; bits += 8; while (bits >= 5) { out += B32[(valor >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += B32[(valor << (5 - bits)) & 31];
  return out;
}
function deBase32(txt) {
  let bits = 0, valor = 0; const out = [];
  for (const ch of txt.replace(/[\s=-]/g, '').toUpperCase()) {
    const i = B32.indexOf(ch); if (i < 0) throw new Error('segredo inválido');
    valor = (valor << 5) | i; bits += 5;
    if (bits >= 8) { out.push((valor >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export const novoSegredo = () => base32(randomBytes(20));
const PASSO = 30e3;
export function codigoEm(segredo, passo) {
  const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(passo));
  const h = createHmac('sha1', deBase32(segredo)).update(c).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}
export const codigoAgora = (segredo, agora = Date.now()) => codigoEm(segredo, Math.floor(agora / PASSO));
// Aceita o código de agora e o de 30 s antes ou depois (relógio do celular adiantado ou atrasado).
// Devolve o passo usado; código de passo já usado não vale de novo (quem viu por cima do ombro não reaproveita).
export function conferirCodigo(segredo, codigo, ultimoPasso = 0, agora = Date.now()) {
  const dado = Buffer.from(String(codigo || '').replace(/\s/g, ''));
  if (!/^\d{6}$/.test(dado.toString())) return null;
  const p0 = Math.floor(agora / PASSO);
  for (const p of [p0, p0 - 1, p0 + 1]) {
    if (p <= ultimoPasso) continue;
    if (timingSafeEqual(dado, Buffer.from(codigoEm(segredo, p)))) return p;
  }
  return null;
}

// Códigos de recuperação: para quando o celular some. Cada um vale uma vez; guardamos só o hash.
const limpar = c => String(c || '').toUpperCase().replace(/0/g, 'O').replace(/1/g, 'I').replace(/8/g, 'B').replace(/[^A-Z2-7]/g, '');
export const hashRecuperacao = c => createHash('sha256').update('sonda-recuperacao:' + limpar(c)).digest('hex');
export function novosCodigosRecuperacao(n = 8) {
  const codigos = Array.from({ length: n }, () => base32(randomBytes(5)).replace(/(.{4})(.{4})/, '$1-$2'));
  return { codigos, hashes: codigos.map(hashRecuperacao) };
}
// Devolve a lista sem o código usado, ou null se não bate com nenhum.
export function usarRecuperacao(hashes = [], codigo) {
  if (limpar(codigo).length !== 8) return null;
  const h = hashRecuperacao(codigo);
  const i = hashes.findIndex(x => timingSafeEqual(Buffer.from(x), Buffer.from(h)));
  return i < 0 ? null : hashes.filter((_, j) => j !== i);
}

export const enderecoApp = ({ segredo, conta, emissor = 'Sonda' }) =>
  `otpauth://totp/${encodeURIComponent(emissor)}:${encodeURIComponent(conta)}?secret=${segredo}&issuer=${encodeURIComponent(emissor)}&algorithm=SHA1&digits=6&period=30`;

// ---------- QR code (modo byte, correção M, versões 1 a 10) ----------
const ECC_M = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
const BLOCOS_M = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
const modulosDados = v => { let r = (16 * v + 128) * v + 64; if (v >= 2) { const n = Math.floor(v / 7) + 2; r -= (25 * n - 10) * n - 55; if (v >= 7) r -= 36; } return r; };
const capacidade = v => Math.floor(modulosDados(v) / 8) - ECC_M[v] * BLOCOS_M[v];
const bit = (x, i) => ((x >>> i) & 1) !== 0;
function gfMul(x, y) { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; } return z; }
function divisorRs(grau) {
  const r = Array(grau - 1).fill(0).concat([1]); let raiz = 1;
  for (let i = 0; i < grau; i++) { for (let j = 0; j < r.length; j++) { r[j] = gfMul(r[j], raiz); if (j + 1 < r.length) r[j] ^= r[j + 1]; } raiz = gfMul(raiz, 2); }
  return r;
}
function restoRs(dados, div) {
  const r = div.map(() => 0);
  for (const b of dados) { const f = b ^ r.shift(); r.push(0); div.forEach((c, i) => { r[i] ^= gfMul(c, f); }); }
  return r;
}

export function qr(texto) {
  const bytes = [...Buffer.from(texto, 'utf8')];
  let v = 1; for (; v <= 10; v++) if (4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= capacidade(v) * 8) break;
  if (v > 10) throw new Error('texto grande demais para o QR');
  // Dados: modo byte, tamanho, bytes, terminador e enchimento.
  const bits = [];
  const por = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  por(4, 4); por(bytes.length, v < 10 ? 8 : 16); bytes.forEach(b => por(b, 8));
  const cap = capacidade(v) * 8;
  por(0, Math.min(4, cap - bits.length)); por(0, (8 - bits.length % 8) % 8);
  for (let p = 0xec; bits.length < cap; p ^= 0xec ^ 0x11) por(p, 8);
  const dados = []; for (let i = 0; i < bits.length; i += 8) dados.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  // Correção de erro por bloco e intercalação.
  const nb = BLOCOS_M[v], ecc = ECC_M[v], brutos = Math.floor(modulosDados(v) / 8);
  const curtos = nb - brutos % nb, tamCurto = Math.floor(brutos / nb), div = divisorRs(ecc);
  const blocos = []; let k = 0;
  for (let i = 0; i < nb; i++) {
    const d = dados.slice(k, k + tamCurto - ecc + (i < curtos ? 0 : 1)); k += d.length;
    const e = restoRs(d, div); if (i < curtos) d.push(0); blocos.push(d.concat(e));
  }
  const final = [];
  for (let i = 0; i < blocos[0].length; i++) blocos.forEach((b, j) => { if (i !== tamCurto - ecc || j >= curtos) final.push(b[i]); });

  const n = v * 4 + 17;
  const m = Array.from({ length: n }, () => Array(n).fill(false));
  const fixo = Array.from({ length: n }, () => Array(n).fill(false));
  const pos = (x, y, escuro) => { m[y][x] = escuro; fixo[y][x] = true; };
  for (let i = 0; i < n; i++) { pos(6, i, i % 2 === 0); pos(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]])
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy;
      if (x >= 0 && x < n && y >= 0 && y < n) pos(x, y, d !== 2 && d !== 4);
    }
  if (v >= 2) {
    const na = Math.floor(v / 7) + 2, passo = Math.ceil((v * 4 + 4) / (na * 2 - 2)) * 2, ps = [6];
    for (let p = n - 7; ps.length < na; p -= passo) ps.splice(1, 0, p);
    ps.forEach((a, i) => ps.forEach((b, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === na - 1) || (i === na - 1 && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) pos(a + dx, b + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
  }
  const formato = mascara => {
    const d = mascara; // correção M = 00
    let r = d; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
    const b = ((d << 10) | r) ^ 0x5412;
    for (let i = 0; i <= 5; i++) pos(8, i, bit(b, i));
    pos(8, 7, bit(b, 6)); pos(8, 8, bit(b, 7)); pos(7, 8, bit(b, 8));
    for (let i = 9; i < 15; i++) pos(14 - i, 8, bit(b, i));
    for (let i = 0; i < 8; i++) pos(n - 1 - i, 8, bit(b, i));
    for (let i = 8; i < 15; i++) pos(8, n - 15 + i, bit(b, i));
    pos(8, n - 8, true);
  };
  formato(0);
  if (v >= 7) {
    let r = v; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const b = (v << 12) | r;
    for (let i = 0; i < 18; i++) { const a = n - 11 + i % 3, c = Math.floor(i / 3); pos(a, c, bit(b, i)); pos(c, a, bit(b, i)); }
  }
  let i = 0;
  for (let dir = n - 1; dir >= 1; dir -= 2) {
    if (dir === 6) dir = 5;
    for (let vert = 0; vert < n; vert++) for (let j = 0; j < 2; j++) {
      const x = dir - j, y = ((dir + 1) & 2) === 0 ? n - 1 - vert : vert;
      if (!fixo[y][x] && i < final.length * 8) { m[y][x] = bit(final[i >>> 3], 7 - (i & 7)); i++; }
    }
  }
  const MASCARAS = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, x => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => x * y % 2 + x * y % 3 === 0,
    (x, y) => (x * y % 2 + x * y % 3) % 2 === 0, (x, y) => ((x + y) % 2 + x * y % 3) % 2 === 0];
  const aplicar = k => { for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (!fixo[y][x] && MASCARAS[k](x, y)) m[y][x] = !m[y][x]; };
  // Escolhe a máscara com menos penalidade (sequências longas, blocos 2x2 e desequilíbrio de cor).
  const penalidade = () => {
    let p = 0, escuros = 0;
    for (let a = 0; a < n; a++) for (const lin of [true, false]) {
      let corrida = 1;
      for (let b = 1; b <= n; b++) {
        const atual = b < n && (lin ? m[a][b] : m[b][a]), ant = lin ? m[a][b - 1] : m[b - 1][a];
        if (b < n && atual === ant) corrida++; else { if (corrida >= 5) p += corrida - 2; corrida = 1; }
      }
    }
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
      if (m[y][x]) escuros++;
      if (x < n - 1 && y < n - 1 && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) p += 3;
    }
    return p + Math.floor(Math.abs(escuros * 20 - n * n * 10) / (n * n)) * 10;
  };
  let melhor = 0, menor = Infinity;
  for (let k = 0; k < 8; k++) { aplicar(k); formato(k); const p = penalidade(); if (p < menor) { menor = p; melhor = k; } aplicar(k); }
  aplicar(melhor); formato(melhor);
  return m;
}

// SVG do QR, com 4 módulos de margem branca (o leitor precisa dela).
export function qrSvg(texto, rotulo = 'QR code') {
  const m = qr(texto), n = m.length, t = n + 8;
  let d = '';
  m.forEach((lin, y) => lin.forEach((esc, x) => { if (esc) d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  return `<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${t} ${t}" role="img" aria-label="${rotulo}" shape-rendering="crispEdges"><rect width="${t}" height="${t}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
