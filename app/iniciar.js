// Inicializador: é isto que o serviço roda. Sobe o server.js e o mantém de pé.
// - Usa a versão baixada pela atualização (pasta de dados/versoes) se houver; senão, a que veio no instalador.
// - Código de saída 75 = "acabei de atualizar": reinicia na hora com a versão nova.
// - Se a versão nova cair 3 vezes seguidas logo ao subir, volta sozinho para a anterior.
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';

export const REINICIAR = 75;
const args = process.argv.slice(2);
const i = args.indexOf('--dados');
const DIR = resolve(i >= 0 ? args[i + 1] : process.env.SONDA_DADOS || join(import.meta.dirname, 'dados'));
const ATIVA = join(DIR, 'versao-ativa.json');
const SHA = /^[0-9a-f]{40}$/;

function ativa() {
  try { return JSON.parse(readFileSync(ATIVA, 'utf8')); } catch { return null; }
}
function pasta() {
  const v = ativa();
  const d = v && SHA.test(v.commit) && join(DIR, 'versoes', v.commit);
  return d && existsSync(join(d, 'server.js')) ? d : import.meta.dirname;
}

let filho = null; let quedas = 0; let parando = false;
function rodar() {
  const dir = pasta(); const inicio = Date.now();
  // canal ipc: se este processo morrer, o servidor percebe e sai junto (não fica preso na porta)
  filho = spawn(process.execPath, [join(dir, 'server.js'), ...args], { stdio: ['inherit', 'inherit', 'inherit', 'ipc'] });
  filho.on('exit', codigo => {
    if (parando) return process.exit(0);
    if (codigo === REINICIAR) { quedas = 0; return rodar(); }
    if (codigo === 0) return process.exit(0);
    quedas = Date.now() - inicio < 20000 ? quedas + 1 : 1;
    const v = ativa();
    if (quedas >= 3 && v && dir !== import.meta.dirname) {
      console.error(`A versão ${v.commit.slice(0, 7)} não subiu. Voltando para a anterior.`);
      writeFileSync(join(DIR, 'atualizacao-falhou.json'), JSON.stringify({ commit: v.commit, em: new Date().toISOString() }));
      if (v.anterior && SHA.test(v.anterior)) writeFileSync(ATIVA, JSON.stringify({ commit: v.anterior, anterior: null }));
      else rmSync(ATIVA, { force: true });
      quedas = 0;
    }
    setTimeout(rodar, quedas ? 2000 : 0);
  });
}
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => { parando = true; filho ? filho.kill('SIGINT') : process.exit(0); });
rodar();
