// Gera dados com o código JavaScript para conferir que a versão em Go lê tudo igual (internal/banco/compat_test.go).
// Uso: node testes/gerar-dados-js.mjs <pasta>
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
const pasta = process.argv[2];
process.argv.push('--dados', pasta);
const db = await import('../app/banco.js');
const senha = await db.hashSenha('Senha forte ção 123!');
db.usuarios.push({ id: 'u1', login: 'admin', nome: 'Ana', papel: 'admin', ativo: true, ...senha });
await db.salvarUsuarios();
const textos = ['simples', 'com <tag> & "aspas" e \\barra', 'acentuação ção ÃÕ', 'quebra\nlinha\ttab', 'controle \u0001\u001f', 'separadores \u2028\u2029', 'emoji 🔒', ''];
for (const t of textos) await db.auditar('admin', 'teste', t, '127.0.0.1');
await db.auditar('admin', 'sem_ip');
const backup = await db.gerarBackup('senha-do-backup-123', { geradoPor: 'teste' });
await writeFile(join(pasta, '..', 'js.sonda-backup'), backup);
await writeFile(join(pasta, '..', 'js.json'), JSON.stringify({
  senha: 'Senha forte ção 123!', cifrado: db.cifrar('segredo com ção e 🔒'), claro: 'segredo com ção e 🔒',
  totp: [['JBSWY3DPEHPK3PXP', 1, db.codigoEm('JBSWY3DPEHPK3PXP', 1)], ['GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59 / 30 | 0, db.codigoEm('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1)], ['GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 37037036, db.codigoEm('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 37037036)]],
  base32: db.base32(Buffer.from('Sonda 2FA!')), recuperacao: db.hashRecuperacao('abcd-1o8z'),
  app: db.enderecoApp({ segredo: 'ABC', conta: 'ana souza@empresa (teste)', emissor: 'Sonda Empresa' }),
  conferencia: await db.conferirAuditoria(),
}));
