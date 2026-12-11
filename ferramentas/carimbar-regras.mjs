// Carimba as regras embutidas: grava internal/regras/padrao/pacote.json com a data de agora e o resumo (SHA-256) do
// conteúdo dos outros .json da pasta, se o conteúdo mudou. Um pacote de regras baixado só vale se for mais novo que
// esse carimbo. Mesmo cálculo de regras.ResumoConteudo (Go) e de go run ./cmd/empacotar-regras -carimbar.
// Uso: node ferramentas/carimbar-regras.mjs   (os exportadores de regras já chamam no fim)
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const pasta = new URL('../internal/regras/padrao/', import.meta.url);
const MANIFESTO = 'pacote.json';

export async function carimbar(agora = new Date()) {
  const nomes = (await readdir(pasta)).filter((n) => n.endsWith('.json') && n !== MANIFESTO).sort();
  const h = createHash('sha256');
  for (const n of nomes) {
    const b = (await readFile(new URL(n, pasta))).filter((c) => c !== 13); // sem \r
    h.update(Buffer.from(n));
    h.update(Buffer.from([0]));
    h.update(b);
    h.update(Buffer.from([0]));
  }
  const conteudo = h.digest('hex');
  let atual = {};
  try { atual = JSON.parse(await readFile(new URL(MANIFESTO, pasta), 'utf8')); } catch { /* sem carimbo ainda */ }
  if (atual.conteudo === conteudo) return false;
  const geradoEm = agora.toISOString().replace(/\.\d{3}Z$/, 'Z');
  await writeFile(new URL(MANIFESTO, pasta), JSON.stringify({ versao: 1, geradoEm, conteudo }, null, 1) + '\n');
  console.log('carimbado: pacote.json', geradoEm);
  return true;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await carimbar();
