// Tira do scanner.js (versão em JavaScript) o conhecimento que vira arquivo de regras na versão em Go.
// Uso: node ferramentas/exportar-regras.mjs   (grava em internal/regras/padrao/)
import { writeFile, readFile } from 'node:fs/promises';
import { carimbar } from './carimbar-regras.mjs';
const S = await import('../app/scanner.js');
const pasta = new URL('../internal/regras/padrao/', import.meta.url);
const gravar = (nome, valor) => writeFile(new URL(nome, pasta), JSON.stringify(valor, null, 1) + '\n');
// TAGS_NUCLEI não é exportada: lê do código-fonte e transforma as expressões em texto.
const fonte = await readFile(new URL('../app/scanner.js', import.meta.url), 'utf8');
const bloco = /const TAGS_NUCLEI = \[([^]*?)\n\];/.exec(fonte)[1];
const tags = [...bloco.matchAll(/\[\/(.+?)\/, n\('(A\d\d)', \[([^\]]*)\](, true)?\)\]/g)].map(m => ({ expressao: m[1], owasp: m[2], pci: m[3] ? m[3].split(',').map(x => x.trim().replace(/'/g, '')) : [], dados: !!m[4] }));
if (tags.length !== 7) throw new Error('TAGS_NUCLEI: esperava 7, achei ' + tags.length);
await gravar('falhas.json', { versao: 1, gravidades: S.SEVERIDADES, catalogo: S.CATALOGO });
await gravar('normas.json', { versao: 1, owasp: S.OWASP, pci: S.PCI, lgpd: S.LGPD, porFalha: S.NORMAS, tagsNuclei: tags, cwe: S.CWE, cweNomes: S.CWE_NOMES });
await gravar('perfis.json', { versao: 1, perfis: S.PERFIS });
console.log('ok:', Object.keys(S.CATALOGO).length, 'falhas,', Object.keys(S.NORMAS).length, 'normas,', Object.keys(S.PERFIS).length, 'perfis');
await carimbar(); // regras mudaram: data nova no padrao/pacote.json
