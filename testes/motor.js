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
  ['path_traversal', '/ver'], ['ssti', '/ola'], ['erro_detalhado'],
  // verificações novas
  ['sqli_cego_bool', '/bool'], ['sqli_cego', '/lento'], ['cmd_injection', '/ping'], ['crlf_injection', '/crlf'],
  ['graphql_introspection', '/graphql'], ['host_header'], ['jwt_fraco'],
  ['segredo_js', '/app.js'], ['lib_desatualizada', '/app.js'], ['sourcemap_exposto', '/app.js.map'],
  ['sem_sri', '/']]) assert.ok(tem(id, onde), `deveria achar ${id} ${onde ?? ''}`);
assert.ok(!tem('xss_refletido', '/seguro'), 'página que escapa a saída não pode dar XSS');
assert.ok(!tem('arquivo_sensivel', '/.git'), 'não pode acusar arquivo que não existe');
assert.ok(!visitados.includes('/logout'), 'não pode clicar em sair (derrubaria a sessão)');
assert.ok(!visitados.includes('/logo.png'), 'não precisa baixar imagens');
assert.ok(visitados.includes('/secreto') && visitados.includes('/mapeado'), 'acha páginas sem link pelo robots.txt e sitemap');
assert.ok(!tem('sqli_cego', '/bool') && !tem('cmd_injection', '/lento'), 'detecção por tempo não pode acusar página que não atrasa');


console.log(`ok: ${achados.length} achados em ${paginas} páginas`);
for (const a of achados) console.log(' ', a.id.padEnd(22), a.url);

// Sistema dentro de um caminho, com login automático e sessão que expira no meio.
const s2 = await criarSite();
const r2 = await varrer({ alvo: s2.url + 'app/painel', base: s2.url + 'app', login: { url: s2.url + 'app/login', usuario: 'teste', senha: 'segredo123' } });
s2.fechar();
assert.ok(r2.sessao?.ok, 'login automático: ' + r2.sessao?.detalhe);
assert.ok(r2.achados.some(a => a.id === 'sqli' && a.url.includes('/app/relatorio')), 'acha falha na área logada');
assert.ok(r2.achados.some(a => a.id === 'sem_csrf' && a.url.includes('/app/salvar')), 'acha formulário logado sem token CSRF');
assert.ok(r2.achados.some(a => a.id === 'cache_logado'), 'avisa que página logada pode ser cacheada');
assert.ok(!r2.achados.some(a => a.id === 'sessao_fixa'), 'sessão que troca no login não pode ser acusada de fixation');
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

// Força bruta (opt-in): o login do site nunca bloqueia, então deve acusar a falha,
// e as 6 tentativas usam um usuário inexistente (nunca mexem numa conta real).
const s6 = await criarSite();
const r6 = await varrer({ alvo: s6.url + 'app/painel', base: s6.url + 'app', login: { url: s6.url + 'app/login', usuario: 'teste', senha: 'segredo123' }, testarForca: true });
s6.fechar();
assert.ok(r6.achados?.some(a => a.id === 'forca_bruta'), 'acusa login sem limite de tentativas');
assert.ok(s6.logins.errado >= 6, 'testou várias senhas erradas');
assert.ok(s6.logins.ok >= 1, 'depois da força bruta, entrou com a senha certa');
console.log('ok: força bruta com usuário inexistente');
