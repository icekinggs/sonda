// Confere se a varredura acha cada falha do site vulnerável de mentira.
import assert from 'node:assert/strict';
import { varrer, acharNavegador, componentesEm, normasDe, referenciasDe, dominioDeEmail, avaliarEmail, conferirEmail, riscoTomada, conferirPortas } from '../app/scanner.js';
import { criarSite, SEGREDO_2FA } from './site-vulneravel.js';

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
  ['segredo_js', '/app.js'], ['componente:jquery', '/app.js'], ['sourcemap_exposto', '/app.js.map'],
  ['componente:php'], ['componente:lodash'], ['componente:bootstrap'],
  ['sem_sri', '/']]) assert.ok(tem(id, onde), `deveria achar ${id} ${onde ?? ''}`);
assert.ok(!tem('xss_refletido', '/seguro'), 'página que escapa a saída não pode dar XSS');

// Componentes com falha conhecida (CVE) e sem suporte
{
  const um = id => achados.find(a => a.id === id);
  const php = um('componente:php');
  assert.equal(php.info.sev, 'crítica', 'PHP 7.2.1 tem CVE crítica');
  assert.match(php.evidencia, /CVE-2019-11043/); assert.match(php.evidencia, /Sem suporte/); assert.match(php.evidencia, /x-powered-by: PHP\/7\.2\.1/);
  assert.match(php.info.correcao, /versão com suporte \(8\.\d/, 'sugere um ramo do PHP que ainda tem suporte');
  assert.match(um('componente:jquery').info.correcao, /3\.5\.0/, 'jQuery: versão que corrige');
  assert.match(um('componente:lodash').evidencia, /CVE-2021-23337/);
  assert.equal(achados.filter(a => a.id === 'componente:lodash').length, 1, 'script de CDN conta uma vez só');
  assert.ok(normasDe('componente:php')?.owasp === 'A06', 'componente entra no OWASP A06');
  const ver = (t, onde) => componentesEm(t, onde, '2026-12-08').map(c => c.chave);
  // nada a acusar: versões em dia e textos parecidos que não são a biblioteca
  for (const [t, onde] of [['/*! jQuery v3.7.1 | (c) */', 'js'], ['* Requires jQuery v1.7.2 or later', 'js'], ['/** @license Angular v16.2.0', 'js'],
    ['/npm/@angular/core@16.0.0/x.js', 'url'], ['/jquery-migrate-3.0.0.min.js', 'url'], ['/npm/vue@3.4.0', 'url'], ['/npm/bootstrap@5.3.3/x.js', 'url'],
    ['server: nginx/1.28.0', 'cabecalho'], ['x-powered-by: PHP/8.3.14', 'cabecalho'], ['server: Microsoft-IIS/10.0', 'cabecalho']])
    assert.deepEqual(ver(t, onde), [], `não pode acusar: ${t}`);
  assert.deepEqual(ver('server: Apache/2.4.49 (Unix) OpenSSL/1.0.1f', 'cabecalho'), ['apache', 'openssl'], 'lê mais de um componente no cabeçalho');
  assert.deepEqual(ver('@license AngularJS v1.8.2', 'js'), ['angularjs'], 'AngularJS é fim de vida');
  assert.deepEqual(ver('server: Microsoft-IIS/8.5', 'cabecalho'), ['iis'], 'IIS 8.5 (Windows 2012 R2) sem suporte');
  const [ubuntu] = componentesEm('server: Apache/2.4.49 (Ubuntu)', 'cabecalho', '2026-12-08');
  assert.ok(ubuntu.distro && ubuntu.sev === 'média', 'pacote de distribuição: gravidade limitada a média');
  // CVE e CWE de cada falha
  const refJq = referenciasDe('componente:jquery', um('componente:jquery').info, [um('componente:jquery').evidencia]);
  assert.ok(refJq.cves.some(x => x.id === 'CVE-2020-11022' && x.sev && x.resumo) && refJq.cwes.includes(1395), 'componente traz CVEs com gravidade e resumo');
  const antigo = referenciasDe('componente:jquery', { sev: 'média' }, ['Visto em: x\nCVE-2019-11358 (média): poluição de protótipo']);
  assert.ok(antigo.cves[0]?.id === 'CVE-2019-11358' && antigo.cves[0].resumo, 'relatório antigo: lê os CVEs da evidência');
  assert.deepEqual(referenciasDe('xss_refletido', null, []), { cves: [], cwes: [79] }, 'falha comum traz o CWE');
  assert.deepEqual(ver('server: nginx/1.26.2', 'cabecalho'), ['nginx'], 'nginx 1.26.2: CVE-2025-23419');
}
assert.ok(!tem('arquivo_sensivel', '/.git'), 'não pode acusar arquivo que não existe');
assert.ok(!visitados.includes('/logout'), 'não pode clicar em sair (derrubaria a sessão)');
assert.ok(!visitados.includes('/logo.png'), 'não precisa baixar imagens');
assert.ok(visitados.includes('/secreto') && visitados.includes('/mapeado'), 'acha páginas sem link pelo robots.txt e sitemap');
assert.ok(!tem('sqli_cego', '/bool') && !tem('cmd_injection', '/lento'), 'detecção por tempo não pode acusar página que não atrasa');

// Reteste: refaz só a checagem de uma falha, nos locais onde ela apareceu.
{
  const s = await criarSite();
  const mudar = a => ({ ...a, url: a.url.replace(site.url, s.url), ...(a.ponto && { ponto: { ...a.ponto, url: a.ponto.url.replace(site.url, s.url) } }) });
  const itens = id => achados.filter(a => a.id === id).map(mudar);
  assert.ok(itens('sqli')[0].ponto, 'a falha guarda onde o parâmetro foi testado');
  for (const id of ['sqli', 'xss_refletido', 'sem_csp', 'arquivo_sensivel', 'cors_aberto', 'sourcemap_exposto', 'componente:jquery', 'componente:php', 'componente:lodash']) {
    const r = await varrer({ alvo: s.url, reteste: { id, itens: itens(id) } });
    assert.ok(r.achados.length && r.achados.every(a => a.id === id), `reteste confirma ${id} que continua`);
  }
  // "Corrigida": o mesmo teste num ponto que escapa a saída não acha nada.
  const xss = itens('xss_refletido').find(a => a.url.includes('/busca'));
  const corrigida = { ...xss, url: xss.url.replace('/busca', '/seguro'), ponto: { ...xss.ponto, url: xss.ponto.url.replace('/busca', '/seguro') } };
  assert.equal((await varrer({ alvo: s.url, reteste: { id: 'xss_refletido', itens: [corrigida] } })).achados.length, 0, 'reteste não acha falha corrigida');
  // Relatório antigo, sem o ponto guardado: lê do texto do local.
  const { ponto, ...semPonto } = itens('sqli').find(a => a.url.includes('/produto'));
  assert.ok((await varrer({ alvo: s.url, reteste: { id: 'sqli', itens: [semPonto] } })).achados.length, 'reteste de relatório antigo');
  assert.ok(!s.visitados.includes('/secreto'), 'reteste não rastreia o site de novo');
  s.fechar();
  console.log('ok: reteste de uma falha (continua, corrigida e relatório antigo)');
}

// APIs (OpenAPI em JSON) e telas montadas por JavaScript (navegador sem janela).
{
  const s = await criarSite();
  const r = await varrer({ alvo: s.url + 'spa', base: s.url, maxPaginas: 3, testarPost: true });
  const tem2 = (id, trecho) => r.achados.some(a => a.id === id && a.url.includes(trecho));
  assert.ok(r.api?.ok, 'acha e lê a especificação OpenAPI: ' + r.api?.detalhe);
  assert.ok(tem2('api_doc_exposta', '/openapi.json'), 'avisa a documentação da API aberta');
  assert.ok(tem2('sqli', '/api/busca'), 'testa parâmetro de query da API');
  assert.ok(tem2('sqli', 'POST ') && tem2('sqli', '/api/pedidos'), 'testa campo do corpo JSON da API');
  assert.ok(tem2('api_sem_autenticacao', '/api/conta'), 'rota que exige token mas responde sem nada');
  assert.ok(!s.visitados.includes('/api/excluir-tudo'), 'não chama rota de API perigosa');
  const pedido = r.achados.find(a => a.id === 'sqli' && a.url.includes('/api/pedidos'));
  assert.ok(pedido.ponto?.json, 'guarda que o teste foi no corpo JSON');
  assert.ok((await varrer({ alvo: s.url, reteste: { id: 'sqli', itens: [pedido] } })).achados.length, 'reteste de falha em corpo JSON');
  if (acharNavegador() && typeof WebSocket !== 'undefined') {
    assert.ok(r.navegador?.ok, 'usa o navegador: ' + r.navegador?.detalhe);
    assert.ok(tem2('sqli', '/api/itens'), 'acha a API que só aparece quando o JavaScript roda');
    assert.ok(s.visitados.includes('/spa/detalhe'), 'rastreia o link que o JavaScript criou');
    console.log('ok: APIs (OpenAPI) e telas montadas por JavaScript no navegador');
  } else console.log('ok: APIs (OpenAPI); sem Edge/Chrome nesta máquina: navegador não testado');
  s.fechar();
}

assert.ok(tem('ssrf', '/miniatura'), 'SSRF que devolve o conteúdo');
assert.ok(tem('ssrf', '/avisar'), 'SSRF cego (o servidor só chama o endereço)');
assert.ok(!tem('ssrf', '/foto'), 'parâmetro que não busca nada não é acusado de SSRF');
console.log(`ok: ${achados.length} achados em ${paginas} páginas`);
for (const a of achados) console.log(' ', a.id.padEnd(22), a.url);

// Sistema dentro de um caminho, com login automático e sessão que expira no meio.
const s2 = await criarSite();
const r2 = await varrer({ alvo: s2.url + 'app/painel', base: s2.url + 'app', login: { url: s2.url + 'app/login', usuario: 'teste', senha: 'segredo123' }, login2: { usuario: 'comum', senha: 'comum123' } });
s2.fechar();
assert.ok(r2.sessao?.ok, 'login automático: ' + r2.sessao?.detalhe);
assert.ok(r2.achados.some(a => a.id === 'sqli' && a.url.includes('/app/relatorio')), 'acha falha na área logada');
assert.ok(r2.achados.some(a => a.id === 'sem_csrf' && a.url.includes('/app/salvar')), 'acha formulário logado sem token CSRF');
assert.ok(r2.achados.some(a => a.id === 'cache_logado'), 'avisa que página logada pode ser cacheada');
assert.ok(!r2.achados.some(a => a.id === 'sessao_fixa'), 'sessão que troca no login não pode ser acusada de fixation');
assert.ok(s2.logins.ok >= 2, 'entra de novo quando a sessão cai');
assert.ok(r2.sessao2?.ok, 'entra também com o usuário comum: ' + r2.sessao2?.detalhe);
assert.ok(r2.achados.some(a => a.id === 'acesso_indevido' && a.url.endsWith('/app/admin')), 'usuário comum abre a administração digitando o endereço');
assert.ok(!r2.achados.some(a => a.id === 'acesso_indevido' && !a.url.endsWith('/app/admin')), 'páginas que o comum também vê não são acusadas');
assert.ok(r2.achados.some(a => a.id === 'sem_autenticacao' && a.url.endsWith('/app/extrato')), 'página logada que abre sem login');
assert.ok(!r2.achados.some(a => a.id === 'sem_autenticacao' && !a.url.endsWith('/app/extrato')), 'páginas protegidas não são acusadas de abrir sem login');
console.log('ok: controle de acesso (sem login e usuário comum)');
assert.equal(s2.logins.errado, 0, 'nunca testa injeção no formulário de login (bloquearia o usuário)');
assert.ok(!s2.visitados.includes('/fora') && !s2.visitados.includes('/busca'), 'não sai do caminho do sistema');
assert.ok(!s2.visitados.includes('/app/sair'), 'não clica em sair');
assert.ok(s2.visitados.includes('/app/.env') && s2.visitados.includes('/.env'), 'procura arquivos na raiz e na pasta do sistema');

const s3 = await criarSite();
const r3 = await varrer({ alvo: s3.url + 'app/painel', base: s3.url + 'app', login: { url: s3.url + 'app/login', usuario: 'teste', senha: 'errada' } });
s3.fechar();
assert.ok(!r3.sessao.ok && /recusados/.test(r3.sessao.detalhe), 'avisa quando a senha está errada');
console.log('ok: sistema em caminho com login automático');

// Login com código de verificação (2 fatores) e login pelo navegador (SSO em várias etapas).
{
  const s = await criarSite();
  const sem = await varrer({ alvo: s.url + 'app/painel', base: s.url + 'app', login: { url: s.url + 'app/login', usuario: 'teste2fa', senha: 'segredo123' }, soLogin: true });
  assert.ok(!sem.sessao.ok && /código de verificação/.test(sem.sessao.detalhe), 'sem o segredo, explica que o login pede o código: ' + sem.sessao.detalhe);
  const com = await varrer({ alvo: s.url + 'app/painel', base: s.url + 'app', login: { url: s.url + 'app/login', usuario: 'teste2fa', senha: 'segredo123', totp: SEGREDO_2FA }, soLogin: true });
  assert.ok(com.sessao.ok && /código de verificação/.test(com.sessao.detalhe), 'entra com o código gerado do segredo: ' + com.sessao.detalhe);
  if (acharNavegador() && typeof WebSocket !== 'undefined') {
    const sso = await varrer({ alvo: s.url + 'app/painel', base: s.url + 'app', maxPaginas: 5, login: { url: s.url + 'app/sso', usuario: 'teste@exemplo.com.br', senha: 'sso123', totp: SEGREDO_2FA, navegador: true } });
    assert.ok(sso.sessao.ok, 'SSO pelo navegador: ' + sso.sessao.detalhe);
    assert.ok(s.visitados.filter(p => p === '/app/painel').length >= 2, 'depois do SSO, a varredura segue logada');
    const errada = await varrer({ alvo: s.url + 'app/painel', base: s.url + 'app', login: { url: s.url + 'app/sso', usuario: 'teste@exemplo.com.br', senha: 'errada', totp: SEGREDO_2FA, navegador: true }, soLogin: true });
    assert.ok(!errada.sessao.ok && /parou/.test(errada.sessao.detalhe), 'senha errada no SSO não passa: ' + errada.sessao.detalhe);
    console.log('ok: login com código de verificação e SSO pelo navegador');
  } else console.log('ok: login com código de verificação; sem Edge/Chrome nesta máquina: SSO não testado');
  s.fechar();
}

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
assert.ok(!r6.achados.some(a => a.id === 'enumeracao_login'), 'login que diz sempre "senha incorreta" não revela usuários');

// Login e "esqueci a senha" que revelam quem tem conta (A07 e A04).
{
  const s = await criarSite();
  const r = await varrer({ alvo: s.url + 'enum/painel', base: s.url + 'enum', login: { url: s.url + 'enum/login', usuario: 'teste', senha: 'segredo123' }, testarForca: true, testarPost: true, maxPaginas: 10 });
  const enu = r.achados.find(a => a.id === 'enumeracao_login');
  assert.ok(enu && /Usuário não encontrado/.test(enu.evidencia) && /Senha incorreta/.test(enu.evidencia), 'login revela quem tem conta: ' + enu?.evidencia);
  const rec = r.achados.find(a => a.id === 'recuperacao_revela');
  assert.ok(rec && /Não há conta/.test(rec.evidencia) && /Enviamos/.test(rec.evidencia), 'esqueci a senha revela quem tem conta: ' + rec?.evidencia);
  const sem = await varrer({ alvo: s.url + 'enum/painel', base: s.url + 'enum', login: { url: s.url + 'enum/login', usuario: 'teste', senha: 'segredo123' }, maxPaginas: 10 });
  assert.ok(!sem.achados.some(a => ['enumeracao_login', 'recuperacao_revela'].includes(a.id)), 'sem as opções, não mexe no login nem na recuperação');
  const de = await varrer({ alvo: s.url, login: { url: s.url + 'enum/login', usuario: 'teste', senha: 'segredo123' }, reteste: { id: 'recuperacao_revela', itens: [rec] } });
  assert.ok(de.achados.length === 1, 'testar de novo a recuperação de senha');
  s.fechar();
  console.log('ok: login e recuperação de senha que revelam quem tem conta');
}

// HTTPS moderno (ECDSA, TLS 1.2/1.3, só ECDHE): nenhum alerta falso de cifra, chave ou sigilo. Prazo do certificado por faixa.
{
  const https = await import('node:https');
  const { autoassinado } = await import('../app/dominio.js');
  const { prazoCertificado } = await import('../app/scanner.js');
  const { cert, chave } = autoassinado(['localhost'], 400);
  const srv = https.createServer({ cert, key: chave, minVersion: 'TLSv1.2' }, (req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html><body>ok</body></html>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const r7 = await varrer({ alvo: `https://localhost:${srv.address().port}/`, maxPaginas: 1, navegador: 'nao' });
  srv.close();
  const ids7 = new Set(r7.achados.map(a => a.id));
  assert.ok(ids7.has('tls_invalido'), 'certificado autoassinado é inválido');
  for (const id of ['tls_antigo', 'tls_cifra_fraca', 'tls_sem_pfs', 'tls_chave_fraca', 'tls_expirando']) assert.ok(!ids7.has(id), 'HTTPS moderno não pode acusar ' + id);
  const vence = dias => ({ valid_to: new Date(Date.now() + dias * 864e5 + 3600e3).toUTCString(), issuer: { O: 'Teste' } });
  assert.deepEqual([40, 30, 15, 7, 0].map(d => prazoCertificado(vence(d)).sev), [null, 'baixa', 'média', 'alta', 'alta'], 'gravidade do prazo: 30 baixa, 15 média, 7 alta');
  console.log('ok: HTTPS (cifras, chave, sigilo de encaminhamento e prazo do certificado)');
}

// --- E-mail do domínio: SPF e DMARC ---
{
  assert.deepEqual(['portal.empresa.com.br', 'app.exemplo.com', 'a.b.empresa.co.uk', 'exemplo.com.br', '127.0.0.1', 'intranet', 'app.empresa.local', 'sub.gov.br'].map(dominioDeEmail),
    ['empresa.com.br', 'exemplo.com', 'empresa.co.uk', 'exemplo.com.br', '', '', '', 'sub.gov.br'], 'domínio do e-mail a partir do nome do site');
  const ids = r => r.map(a => `${a.id}:${a.sev || 'média'}`).sort();
  const mx = [{ exchange: 'mx.exemplo.com.br', priority: 10 }];
  assert.deepEqual(ids(avaliarEmail('exemplo.com.br', { txt: [['v=spf1 include:_spf.exemplo.net -all']], dmarc: [['v=DMARC1; p=reject']], mx })), [], 'SPF com -all e DMARC reject: nada');
  assert.deepEqual(ids(avaliarEmail('exemplo.com.br', { txt: [['outro texto']], dmarc: [], mx })), ['email_sem_dmarc:média', 'email_sem_spf:média'], 'sem SPF e sem DMARC');
  assert.deepEqual(ids(avaliarEmail('exemplo.com.br', { txt: [['v=spf1 +all']], dmarc: [['v=DMARC1; p=none; rua=mailto:x@exemplo.com.br']], mx })), ['email_sem_dmarc:baixa', 'email_sem_spf:alta'], '+all é alta; p=none é baixa');
  assert.deepEqual(ids(avaliarEmail('exemplo.com.br', { txt: [['v=spf1 ', 'include:a ?all']], dmarc: [['v=DMARC1;p=quarantine']], mx })), ['email_sem_spf:média'], '?all não recusa ninguém (TXT em pedaços é juntado)');
  assert.deepEqual(ids(avaliarEmail('exemplo.com.br', { txt: [['v=spf1 -all'], ['v=spf1 include:b ~all']], dmarc: [['v=DMARC1; p=reject']], mx })), ['email_sem_spf:média'], 'dois registros SPF é inválido');
  assert.deepEqual(ids(avaliarEmail('exemplo.com.br', { txt: [], dmarc: [], mx: [] })), ['email_sem_dmarc:baixa', 'email_sem_spf:baixa'], 'domínio sem MX: baixa');
  const erro = c => Object.assign(new Error(c), { code: c });
  const dnsFalso = tabela => ({ resolveTxt: async n => { if (tabela[n]) return tabela[n]; throw erro('ENODATA'); }, resolveMx: async () => tabela.mx || [], resolveNs: async () => tabela.ns || [] });
  assert.deepEqual(ids(await conferirEmail('portal.exemplo.com.br', dnsFalso({ 'exemplo.com.br': [['v=spf1 mx ~all']], mx }))), ['email_sem_dmarc:média'], 'consulta o domínio da empresa e o _dmarc');
  assert.deepEqual(await conferirEmail('portal.naoexiste.com.br', dnsFalso({})), [], 'domínio fora do DNS público: não acusa');
  assert.deepEqual(await conferirEmail('portal.exemplo.com.br', { resolveTxt: async () => { throw erro('ETIMEOUT'); }, resolveMx: async () => [], resolveNs: async () => [] }), [], 'DNS fora do ar: não acusa');
  console.log('ok: e-mail do domínio (SPF e DMARC)');
}

// --- Subdomínio que pode ser tomado ---
{
  const erro = c => Object.assign(new Error(c), { code: c });
  // tabela: nome → CNAME (string) | 'NX' (não existe) | ausente (existe sem CNAME)
  const dnsFalso = t => ({ resolveCname: async n => { if (t[n] === 'NX') throw erro('ENOTFOUND'); if (t[n]) return [t[n]]; throw erro('ENODATA'); } });
  const paginas = {}; let buscas = 0;
  const buscar = async url => { buscas++; return { text: async () => paginas[url] || 'ok' }; };
  const dns = dnsFalso({ 'antigo.exemplo.com.br': 'app-antigo.azurewebsites.net', 'app-antigo.azurewebsites.net': 'NX', 'portal.exemplo.com.br': 'portal.azurewebsites.net',
    'site.exemplo.com.br': 'empresa.github.io', 'blog.exemplo.com.br': 'outra.github.io', 'x.exemplo.com.br': 'y.dominio-sumido.com.br', 'y.dominio-sumido.com.br': 'NX', 'sumido.exemplo.com.br': 'NX' });
  paginas['https://site.exemplo.com.br/'] = "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>";
  const t1 = await riscoTomada('antigo.exemplo.com.br', { dns, buscar });
  assert.ok(t1?.sev === 'alta' && t1.provedor === 'Microsoft Azure' && /não existe mais/.test(t1.motivo), 'CNAME para Azure que não existe: alta');
  assert.equal(await riscoTomada('portal.exemplo.com.br', { dns, buscar }), null, 'Azure que existe: nada');
  assert.equal(buscas, 0, 'Azure não precisa abrir a página');
  assert.match((await riscoTomada('site.exemplo.com.br', { dns, buscar }))?.motivo || '', /GitHub Pages.*There isn't a GitHub Pages site here/, 'GitHub Pages sem site: alta');
  assert.equal(await riscoTomada('blog.exemplo.com.br', { dns, buscar }), null, 'GitHub Pages com site: nada');
  assert.equal((await riscoTomada('x.exemplo.com.br', { dns, buscar }))?.sev, 'média', 'CNAME pendurado fora de provedor conhecido: média');
  assert.equal(await riscoTomada('sumido.exemplo.com.br', { dns, buscar }), null, 'nome que simplesmente não existe: nada');
  assert.equal(await riscoTomada('sem-cname.exemplo.com.br', { dns, buscar }), null, 'sem CNAME: nada');
  console.log('ok: subdomínio que pode ser tomado');
}

// --- Portas de serviços internos ---
{
  const net = await import('node:net'); const http = await import('node:http');
  const tcp = responder => new Promise(ok => { const s = net.createServer(c => { c.on('data', d => { const r = responder(String(d)); if (r) c.end(r); }); c.on('error', () => {}); }); s.listen(0, '127.0.0.1', () => ok(s)); });
  const redisAberto = await tcp(d => d.startsWith('PING') ? '+PONG\r\n' : '');
  const redisComSenha = await tcp(d => d.startsWith('PING') ? '-NOAUTH Authentication required.\r\n' : '');
  const banco = await tcp(() => '');
  const elastic = await new Promise(ok => { const s = http.createServer((q, r) => { r.setHeader('content-type', 'application/json'); r.end(JSON.stringify({ name: 'no', cluster_name: 'producao' })); }); s.listen(0, '127.0.0.1', () => ok(s)); });
  const fechada = await new Promise(ok => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => ok(p)); }); });
  const p = s => s.address().port;
  const r = await conferirPortas('127.0.0.1', [[p(redisAberto), 'Redis', 'redis'], [p(redisComSenha), 'Redis', 'redis'], [p(banco), 'MySQL/MariaDB'], [p(elastic), 'Elasticsearch', 'http:/:cluster_name'], [fechada, 'PostgreSQL']]);
  const por = id => r.filter(a => a.id === id).map(a => a.evidencia);
  assert.equal(por('servico_sem_senha').length, 2, 'Redis sem senha e Elasticsearch aberto');
  assert.ok(por('servico_sem_senha').some(e => e.includes('Redis respondeu PING sem pedir senha')) && por('servico_sem_senha').some(e => e.includes('Elasticsearch GET / respondeu')));
  assert.deepEqual(por('porta_exposta').map(e => e.replace(/\d+/, 'N')).sort(), ['Porta N aberta: MySQL/MariaDB', 'Porta N aberta: Redis'], 'Redis com senha e MySQL: só porta exposta');
  assert.ok(!r.some(a => a.evidencia.includes('PostgreSQL')), 'porta fechada não aparece');
  assert.deepEqual(await conferirPortas('127.0.0.1'), [], 'a própria máquina só com lista explícita');
  for (const s of [redisAberto, redisComSenha, banco, elastic]) s.close();
  console.log('ok: portas de serviços internos');
}

// --- Base de falhas baixada (OSV, NVD, endoflife.date) ---
{
  const { usarBaseExterna } = await import('../app/scanner.js');
  const { falhasDoOsv, falhasDaNvd, ciclosDoEol } = await import('../app/atualizacao.js');
  const osv = falhasDoOsv([
    { id: 'GHSA-1', aliases: ['CVE-2099-0001'], summary: 'XSS in thing. More text.', database_specific: { severity: 'HIGH' },
      affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.8.0' }, { introduced: '4.0.0' }, { last_affected: '4.0.1' }] }] },
        { package: { name: 'jquery', ecosystem: 'NuGet' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }] },
    { id: 'GHSA-2', aliases: [], summary: 'sem CVE', affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] },
    { id: 'GHSA-3', aliases: ['CVE-2099-0003'], withdrawn: '2024-01-01', affected: [] },
  ], 'jquery');
  assert.deepEqual(osv, [['CVE-2099-0001', 'alta', [[null, '3.8.0'], ['4.0.0', '4.0.1', 'i']], 'XSS in thing. More text.']], 'OSV: faixas do npm, sem CVE e retirada ficam de fora');
  const nvd = falhasDaNvd([
    { cve: { id: 'CVE-2099-1000', vulnStatus: 'Analyzed', cisaExploitAdd: '2099-01-01', descriptions: [{ lang: 'en', value: 'Bad bug.' }], metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'CRITICAL' } }] },
      configurations: [{ nodes: [{ cpeMatch: [
        { vulnerable: true, criteria: 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*', versionStartIncluding: '1.20.0', versionEndIncluding: '1.29.9' },
        { vulnerable: true, criteria: 'cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*', versionEndExcluding: '99' },
        { vulnerable: true, criteria: 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*' },
        { vulnerable: true, criteria: 'cpe:2.3:a:f5:nginx:1.19.0:rc1:*:*:*:*:*:*' },
        { vulnerable: true, criteria: 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*' }] }] }] } },
    { cve: { id: 'CVE-2099-1001', vulnStatus: 'Rejected', configurations: [] } },
  ], ['f5:nginx']);
  assert.deepEqual(nvd, [['CVE-2099-1000', 'crítica', [['1.20.0', '1.29.9', 'i'], ['1.18.0', '1.18.0', 'i']], 'Bad bug.', true]], 'NVD: só o produto certo, versão exata, sem rc nem "todas"');
  assert.deepEqual(ciclosDoEol({ result: { releases: [{ name: '1.31', eolFrom: null, isEol: false }, { name: '1.20', eolFrom: '2022-05-24', isEol: true }, { name: '1.2', eolFrom: null, isEol: true }, { name: 'x' }] } }),
    { '1.31': '9999-12-31', '1.20': '2022-05-24', '1.2': true }, 'endoflife: data, sem data e "acabou sem data"');

  assert.ok(usarBaseExterna({ geradaEm: 'x', componentes: { nginx: { falhas: nvd, ciclos: { '1.31': '9999-12-31', '1.30': '9999-12-31', '1.24': '2024-04-23', '1.2': true } },
    jquery: { falhas: [...osv, ['CVE-2020-11022', 'média', [[null, '3.5.0']], 'texto em inglês'], ['ruim', 'xyz', 'nada']] } } }));
  const [ng] = componentesEm('server: nginx/1.24.0', 'cabecalho', '2026-12-08');
  assert.ok(ng.falhas.some(f => f[0] === 'CVE-2099-1000' && f[4]) && ng.semSuporte?.ramo === '1.24' && ng.ramoBom === '1.30', 'base nova: CVE, fim de suporte e para onde ir');
  assert.equal(ng.falhas[0][0], 'CVE-2099-1000', 'explorada na prática vem primeiro');
  assert.equal(componentesEm('server: nginx/1.2.9', 'cabecalho', '2026-12-08')[0]?.semSuporte?.ate, null, 'fim de suporte sem data');
  const [jq] = componentesEm('/js/jquery-3.4.1.min.js', 'url', '2026-12-08');
  assert.equal(jq.falhas.find(f => f[0] === 'CVE-2020-11022')[3], 'XSS ao passar HTML para .html(), .append() e parecidos', 'falha já conhecida mantém o resumo em português');
  assert.equal(jq.corrigida, '3.8.0', 'versão que corrige vem da base nova');
  assert.deepEqual(componentesEm('/js/jquery-4.0.1.min.js', 'url', '2026-12-08')[0]?.falhas.map(f => f[0]), ['CVE-2099-0001'], 'último afetado conta (inclusive)');
  assert.deepEqual(componentesEm('/js/jquery-4.0.2.min.js', 'url', '2026-12-08'), [], 'depois do último afetado: nada');
  assert.ok(componentesEm('server: nginx/1.26.3', 'cabecalho', '2026-12-08').length === 1, 'versão em dia na lista embutida, com CVE na nova');
  assert.ok(!usarBaseExterna({ lixo: 1 }) && componentesEm('server: nginx/1.26.3', 'cabecalho', '2026-12-08').length === 0, 'arquivo estragado: volta para a lista embutida');
  console.log('ok: base de falhas baixada (OSV, NVD, fim de suporte)');
}
