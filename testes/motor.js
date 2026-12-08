// Confere se a varredura acha cada falha do site vulnerável de mentira.
import assert from 'node:assert/strict';
import { varrer } from '../scanner.js';
import { criarSite } from './site-vulneravel.js';

const site = await criarSite();
const { visitados } = site;
const { achados, paginas } = await varrer({ alvo: site.url });
site.fechar();
const tem = (id, trecho = '') => achados.some(a => a.id === id && a.url.includes(trecho));

for (const [id, onde] of [['sem_https'], ['sem_csp'], ['sem_clickjacking'], ['versao_exposta'], ['cookie_sem_httponly'], ['cors_aberto'],
  ['arquivo_sensivel', '/.env'], ['xss_refletido', '/busca'], ['sqli', '/produto'], ['open_redirect', '/ir'],
  ['path_traversal', '/ver'], ['ssti', '/ola'], ['erro_detalhado']]) assert.ok(tem(id, onde), `deveria achar ${id} ${onde ?? ''}`);
assert.ok(!tem('xss_refletido', '/seguro'), 'página que escapa a saída não pode dar XSS');
assert.ok(!tem('arquivo_sensivel', '/.git'), 'não pode acusar arquivo que não existe');
assert.ok(!visitados.includes('/logout'), 'não pode clicar em sair (derrubaria a sessão)');
assert.ok(!visitados.includes('/logo.png'), 'não precisa baixar imagens');


console.log(`ok: ${achados.length} achados em ${paginas} páginas`);
for (const a of achados) console.log(' ', a.id.padEnd(22), a.url);

// Sistema dentro de um caminho, com login automático e sessão que expira no meio.
const s2 = await criarSite();
const r2 = await varrer({ alvo: s2.url + 'app/painel', base: s2.url + 'app', login: { url: s2.url + 'app/login', usuario: 'teste', senha: 'segredo123' } });
s2.fechar();
assert.ok(r2.sessao?.ok, 'login automático: ' + r2.sessao?.detalhe);
assert.ok(r2.achados.some(a => a.id === 'sqli' && a.url.includes('/app/relatorio')), 'acha falha na área logada');
assert.ok(s2.logins.ok >= 2, 'entra de novo quando a sessão cai');
assert.equal(s2.logins.errado, 0, 'nunca testa injeção no formulário de login (bloquearia o usuário)');
assert.ok(!s2.visitados.includes('/fora') && !s2.visitados.includes('/busca'), 'não sai do caminho do sistema');
assert.ok(!s2.visitados.includes('/app/sair'), 'não clica em sair');
assert.ok(s2.visitados.includes('/app/.env') && s2.visitados.includes('/.env'), 'procura arquivos na raiz e na pasta do sistema');

const s3 = await criarSite();
const r3 = await varrer({ alvo: s3.url + 'app/painel', base: s3.url + 'app', login: { url: s3.url + 'app/login', usuario: 'teste', senha: 'errada' } });
s3.fechar();
assert.ok(!r3.sessao.ok && /recusados/.test(r3.sessao.detalhe), 'avisa quando a senha está errada');
console.log('ok: sistema em caminho com login automático');

// Login certo, mas a página seguinte dá HTTP 500: considera logado e avisa.
const s4 = await criarSite();
const r4 = await varrer({ alvo: s4.url + 'app/painel', base: s4.url + 'app', login: { url: s4.url + 'app/login', usuario: 'teste500', senha: 'segredo123' }, soLogin: true });
s4.fechar();
assert.ok(r4.sessao.ok && /HTTP 500/.test(r4.sessao.detalhe), 'entrou mesmo com erro 500 depois do login: ' + r4.sessao.detalhe);
console.log('ok: login com erro 500 na página seguinte');

// Quando o login quebra de verdade, o relatório mostra a pista da página de erro.
const s5 = await criarSite();
const r5 = await varrer({ alvo: s5.url + 'app/painel', base: s5.url + 'app', login: { url: s5.url + 'app/login', usuario: 'quebra', senha: 'segredo123' }, soLogin: true });
s5.fechar();
assert.ok(!r5.sessao.ok && /NullReferenceException em LoginController/.test(r5.sessao.detalhe), 'mostra a pista do erro: ' + r5.sessao.detalhe);
console.log('ok: login igual ao de navegador e pista do erro');
