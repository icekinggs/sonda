// Site propositalmente vulnerável, usado só nos testes. Nunca rode isto exposto na rede.
import http from 'node:http';
import { createHmac } from 'node:crypto';

// Código de 6 dígitos (TOTP) para o usuário com 2 fatores e para o SSO de mentira.
export const SEGREDO_2FA = 'JBSWY3DPEHPK3PXPJBSWY3DP';
export function codigo2fa(segredo = SEGREDO_2FA, agora = Date.now()) {
  let bits = ''; const bytes = [];
  for (const ch of segredo) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0');
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(Math.floor(agora / 30e3)));
  const h = createHmac('sha1', Buffer.from(bytes)).update(c).digest(); const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

export async function criarSite() {
  const esc = s => s.replace(/[<>"'&]/g, c => `&#${c.charCodeAt(0)};`);
  const visitados = [];
  const pendentes2fa = new Set(); const tickets = new Map();
  const sessoes = new Map(); /* sessão → usuário */ const logins = { ok: 0, errado: 0 }; let expirou = false;
  // JWT sem assinatura (alg: none): token forjável que o "sistema" emite num cookie.
  const b64url = o => Buffer.from(JSON.stringify(o)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const jwtNone = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ usuario: 'admin' })}.`;
  const espera = ms => new Promise(r => setTimeout(r, ms));
const srv = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'); const q = k => u.searchParams.get(k) ?? '';
  visitados.push(u.pathname);
  if (req.headers.origin) res.setHeader('access-control-allow-origin', req.headers.origin), res.setHeader('access-control-allow-credentials', 'true');
  const html = (b, h = {}) => { res.writeHead(200, { 'content-type': 'text/html', ...h }); res.end(`<html><body>${b}</body></html>`); };
  const json = o => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
  const erroSql = () => { res.writeHead(500, { 'content-type': 'application/json' }); res.end('{"erro":"SQLSTATE[42000]: Syntax error or access violation near \'\'\'"}'); };
  // Sistema com login em /app/ (como homologacao.empresa.com.br/portal)
  const sid = /sid=(\w+)/.exec(req.headers.cookie || '')?.[1];
  const formLogin = erro => html(`${erro ? '<p>Senha incorreta</p>' : ''}<form method="post" action="/app/login"><input type="hidden" name="csrf" value="tok123">
    <input type="text" name="usuario"><input type="password" name="senha"><input type="checkbox" name="manterConectado" value="true"><button>Entrar</button></form>`);
  if (u.pathname === '/app/login') {
    if (req.method !== 'POST') return formLogin();
    let corpo = ''; for await (const p of req) corpo += p;
    const f = new URLSearchParams(corpo);
    const SENHAS = { teste2fa: 'segredo123', teste: 'segredo123', teste500: 'segredo123', quebra: 'segredo123', comum: 'comum123' };
    if (f.get('csrf') !== 'tok123' || SENHAS[f.get('usuario')] !== f.get('senha')) { logins.errado++; return formLogin(true); }
    // Como o sistema real em IIS: com usuário e senha certos, quebra (500, sem sessão) se o pedido não parecer de navegador
    const naoNavegador = f.has('manterConectado') || !req.headers.referer || !/Mozilla/.test(req.headers['user-agent'] || '');
    if (naoNavegador || f.get('usuario') === 'quebra') { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('<html><head><title>NullReferenceException em LoginController</title></head><body>Erro</body></html>'); }
    // "teste2fa": depois da senha, pede o código do app autenticador.
    if (f.get('usuario') === 'teste2fa') { const p = Math.random().toString(36).slice(2); pendentes2fa.add(p); return html(`<p>Verificação em duas etapas: digite o código do app autenticador.</p><form method="post" action="/app/codigo"><input type="hidden" name="pendente" value="${p}"><input type="text" name="codigo" autocomplete="one-time-code" inputmode="numeric"><button>Verificar</button></form>`); }
    const t = Math.random().toString(36).slice(2); sessoes.set(t, f.get('usuario')); logins.ok++;
    // "teste500": entra, mas a página depois do login quebra (aconteceu num sistema real em IIS)
    res.writeHead(302, { location: f.get('usuario') === 'teste500' ? '/app/quebrada' : '/app/painel', 'set-cookie': `sid=${t}; Path=/app; HttpOnly` }); return res.end();
  }
  if (u.pathname === '/app/codigo' && req.method === 'POST') {
    let corpo = ''; for await (const p of req) corpo += p;
    const f = new URLSearchParams(corpo);
    if (!pendentes2fa.has(f.get('pendente')) || f.get('codigo') !== codigo2fa()) { logins.errado++; return html('<p>Código de verificação incorreto.</p><form method="post" action="/app/codigo"><input type="text" name="codigo"><button>Verificar</button></form>'); }
    pendentes2fa.delete(f.get('pendente'));
    const t = Math.random().toString(36).slice(2); sessoes.set(t, 'teste2fa'); logins.ok++;
    res.writeHead(302, { location: '/app/painel', 'set-cookie': `sid=${t}; Path=/app; HttpOnly` }); return res.end();
  }
  // SSO de mentira (como o login da Microsoft): e-mail → senha → código → "continuar conectado?" → volta ao sistema.
  if (u.pathname === '/app/sso') { res.writeHead(302, { location: '/idp/login?volta=/app/sso-retorno' }); return res.end(); }
  if (u.pathname === '/app/sso-retorno') {
    const usuario = tickets.get(q('ticket')); tickets.delete(q('ticket'));
    if (!usuario) { res.writeHead(302, { location: '/app/sso' }); return res.end(); }
    const t = Math.random().toString(36).slice(2); sessoes.set(t, usuario); logins.ok++;
    res.writeHead(302, { location: '/app/painel', 'set-cookie': `sid=${t}; Path=/app; HttpOnly` }); return res.end();
  }
  if (u.pathname === '/idp/login' || u.pathname === '/idp/fim') {
    if (req.method !== 'POST') return html('<h1>Entrar</h1><form method="post" action="/idp/login"><input type="email" name="loginfmt" placeholder="E-mail"><input type="submit" value="Próximo"></form>');
    let corpo = ''; for await (const p of req) corpo += p;
    const f = new URLSearchParams(corpo); const conta = f.get('loginfmt') || '';
    const oculto = `<input type="hidden" name="loginfmt" value="${esc(conta)}">`;
    if (u.pathname === '/idp/fim') { const t = Math.random().toString(36).slice(2); tickets.set(t, conta); res.writeHead(302, { location: '/app/sso-retorno?ticket=' + t }); return res.end(); }
    if (f.has('otc')) return f.get('otc') === codigo2fa() ? html(`<p>Continuar conectado?</p><form method="post" action="/idp/fim">${oculto}<input type="submit" value="Não"><input type="submit" value="Sim"></form>`) : html('<p>Código errado</p>');
    if (f.has('passwd')) return f.get('passwd') === 'sso123' && conta === 'teste@exemplo.com.br' ? html(`<p>Digite o código do app</p><form method="post" action="/idp/login">${oculto}<input type="text" name="otc" placeholder="Código"><input type="submit" value="Verificar"></form>`) : html(`<p>Senha incorreta</p><form method="post" action="/idp/login">${oculto}<input type="password" name="passwd"><input type="submit" value="Entrar"></form>`);
    return html(`<h1>Digite a senha</h1><form method="post" action="/idp/login">${oculto}<input type="password" name="passwd" placeholder="Senha"><input type="submit" value="Entrar"></form>`);
  }
  // Área que revela quem tem conta: no login e no "esqueci a senha".
  if (u.pathname.startsWith('/enum/')) {
    let corpo = ''; for await (const p of req) corpo += p;
    const f = new URLSearchParams(corpo); const tok = Math.random().toString(36).slice(2) + '9x';
    const form = msg => html(`${msg ? `<p>${msg}</p>` : ''}<form method="post" action="/enum/login"><input type="hidden" name="tok" value="${tok}"><input type="text" name="usuario"><input type="password" name="senha"><button>Entrar</button></form><a href="/enum/esqueci-senha">esqueci</a>`);
    if (u.pathname === '/enum/login') {
      if (req.method !== 'POST') return form();
      if (f.get('usuario') !== 'teste') return form('Usuário não encontrado.');
      if (f.get('senha') !== 'segredo123') return form('Senha incorreta.');
      const t = Math.random().toString(36).slice(2); sessoes.set(t, 'teste');
      res.writeHead(302, { location: '/enum/painel', 'set-cookie': `sid=${t}; Path=/enum; HttpOnly` }); return res.end();
    }
    if (u.pathname === '/enum/esqueci-senha') {
      if (req.method !== 'POST') return html('<form method="post" action="/enum/esqueci-senha"><input type="text" name="login"><button>Recuperar</button></form>');
      return html(f.get('login') === 'teste' ? '<p>Enviamos o link para o seu e-mail.</p>' : '<p>Não há conta com esse login.</p>');
    }
    if (!sessoes.has(sid)) { res.writeHead(302, { location: '/enum/login' }); return res.end(); }
    return html('<a href="/enum/esqueci-senha">esqueci a senha</a><a href="/enum/sair">sair</a>');
  }
  // Esqueceram de exigir login nesta página: abre para qualquer um, com o conteúdo da área logada.
  if (u.pathname === '/app/extrato') return html('Extrato da conta 12345: saldo R$ 1.000,00 <a href="/app/sair">sair</a>');
  if (u.pathname === '/app' || u.pathname.startsWith('/app/')) {
    if (!sessoes.has(sid)) { res.writeHead(302, { location: '/app/login' }); return res.end(); }
    const usuario = sessoes.get(sid);
    // Só o menu esconde a administração do usuário comum: a página em si não confere o perfil.
    if (u.pathname === '/app/admin') return html('<h1>Administração</h1><p>Usuários cadastrados: teste, comum. Permissões e configurações do sistema.</p><a href="/app/sair">sair</a>');
    if (u.pathname === '/app/quebrada') { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('Erro interno'); }
    if (u.pathname === '/app/painel') return html(`<a href="/app/relatorio?mes=1">r</a><a href="/app/perfil">perfil</a><a href="/app/extrato">extrato</a>${usuario === 'comum' ? '' : '<a href="/app/admin">administração</a>'}<a href="/fora">fora</a><a href="/app/sair">sair</a>`);
    // Formulário que altera dados sem token anti-CSRF (área logada)
    if (u.pathname === '/app/perfil') return html('<form method="post" action="/app/salvar"><input name="nome" value="x"><button>Salvar</button></form>');
    if (u.pathname === '/app/relatorio') {
      if (!expirou) { expirou = true; sessoes.clear(); res.writeHead(302, { location: '/app/login' }); return res.end(); } // sessão expira uma vez
      if (u.searchParams.get('mes').includes("'")) { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('ORA-00933: SQL command not properly ended'); }
      return html('Relatório do mês');
    }
  }
  // SSRF: busca o endereço que mandarem. /miniatura devolve o conteúdo; /avisar só chama (cego); /foto não busca nada.
  if (u.pathname === '/miniatura' || u.pathname === '/avisar') {
    let txt = ''; try { const r = await fetch(q(u.pathname === '/miniatura' ? 'imagem' : 'webhook'), { signal: AbortSignal.timeout(2000) }); txt = await r.text(); } catch { /* endereço inválido */ }
    return html(u.pathname === '/miniatura' ? `<pre>${esc(txt.slice(0, 200))}</pre>` : 'Aviso enviado.');
  }
  if (u.pathname === '/foto') return html('<img src="/logo.png">');
  switch (u.pathname) {
    case '/': return html(`<link rel="canonical" href="http://${req.headers.host}/">
      <a href="/busca?q=a">b</a><a href="/produto?id=1">p</a><a href="/produto?id=2">p2</a>
      <a href="/ir?url=/">i</a><a href="/ver?arquivo=a.txt">v</a><a href="/seguro?q=x">s</a><a href="/ola?nome=x">o</a>
      <a href="/bool?id=1">bo</a><a href="/lento?id=1">le</a><a href="/ping?host=a">pi</a><a href="/crlf?x=1">cr</a><a href="/miniatura?imagem=http://127.0.0.1/a.png">mi</a><a href="/avisar?webhook=http://127.0.0.1/x">wh</a><a href="/foto?arquivo=a.png">fo</a>
      <a href="/quebrado">q</a><a href="/logout">sair</a><img src="/logo.png">
      <script src="/app.js"></script><script src="https://cdn.ext.example/x.js"></script>
      <script src="https://cdn.ext.example/ajax/libs/lodash.js/4.17.15/lodash.min.js"></script>
      <link rel="stylesheet" href="https://cdn.ext.example/npm/bootstrap@3.3.7/dist/css/bootstrap.min.css">`,
      { 'set-cookie': ['sessionid=1; Path=/', `token=${jwtNone}; Path=/`], 'x-powered-by': 'PHP/7.2.1' });
    // JavaScript com segredo, biblioteca velha e source map
    case '/app.js': res.writeHead(200, { 'content-type': 'application/javascript' });
      return res.end('/*! jQuery v3.1.0 */\nvar aws="AKIAIOSFODNN7EXAMPLE";\n//# sourceMappingURL=/app.js.map');
    case '/app.js.map': res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"version":3,"sources":["src/app.ts"],"mappings":""}');
    // robots.txt e sitemap revelam páginas sem link
    case '/robots.txt': res.writeHead(200, { 'content-type': 'text/plain' }); return res.end(`User-agent: *\nDisallow: /secreto\nSitemap: http://${req.headers.host}/sitemap.xml`);
    case '/sitemap.xml': res.writeHead(200, { 'content-type': 'application/xml' }); return res.end(`<urlset><url><loc>http://${req.headers.host}/mapeado</loc></url></urlset>`);
    case '/secreto': return html('Área secreta sem link');
    case '/mapeado': return html('Página do sitemap');
    // SQLi cego booleano: condição falsa encurta a resposta
    case '/bool': return html(/'1'='2|1=2/.test(q('id')) ? 'x' : 'Registro completo com muitos detalhes do cliente aqui. '.repeat(4));
    // SQLi cego por tempo: respeita o pg_sleep/sleep/WAITFOR pedido
    case '/lento': { const m = /pg_sleep\((\d+)\)|sleep\((\d+)\)|DELAY '0:0:(\d+)'|RECEIVE_MESSAGE\([^,]+,(\d+)\)/i.exec(q('id')); await espera((+(m?.[1] || m?.[2] || m?.[3] || m?.[4]) || 0) * 1000); return html('ok'); }
    // Injeção de comando por tempo: respeita o sleep/ping pedido
    case '/ping': { const m = /sleep (\d+)|ping -n (\d+)/i.exec(q('host')); await espera((+(m?.[1] || m?.[2]) || 0) * 1000); return html('pong'); }
    // CRLF: reflete quebra de linha num cabeçalho de resposta
    case '/crlf': { const m = /Snd-Teste:\s*(\w+)/.exec(q('x')); if (m) res.setHeader('snd-teste', m[1]); return html('ok'); }
    // GraphQL com introspecção aberta
    case '/graphql': {
      if (req.method === 'POST') { let b = ''; for await (const p of req) b += p; if (b.includes('__schema')) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"data":{"__schema":{"types":[{"name":"Query"}]}}}'); } }
      res.writeHead(400, { 'content-type': 'application/json' }); return res.end('{}');
    }
    case '/busca': return html('Resultados para ' + q('q'));
    case '/seguro': return html('Resultados para ' + esc(q('q')));
    case '/ola': return html('Olá ' + esc(q('nome').replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, a, b) => a * b)));
    case '/produto':
      if (q('id').includes("'")) { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('You have an error in your SQL syntax; check the manual that corresponds to your MySQL server'); }
      return html('Produto');
    case '/quebrado': res.writeHead(500, { 'content-type': 'text/html' }); return res.end('Traceback (most recent call last):\n  File app.py');
    case '/ir': res.writeHead(302, { location: q('url').replace(/[\r\n]/g, '') }); return res.end();
    case '/ver': return html(q('arquivo').includes('etc/passwd') ? 'root:x:0:0:root:/root:/bin/bash' : 'conteudo');
    case '/.env': res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('APP_KEY=base64:abc\nDB_PASSWORD=segredo');
    // API documentada em OpenAPI: busca e pedido com erro de SQL; "conta" diz exigir token, mas não confere.
    case '/openapi.json': return json({
      openapi: '3.0.3', info: { title: 'API de teste', version: '1' }, servers: [{ url: '/' }],
      components: { securitySchemes: { token: { type: 'http', scheme: 'bearer' } }, schemas: { Pedido: { type: 'object', properties: { cliente: { type: 'string', example: 'Maria' }, quantidade: { type: 'integer' } } } } },
      paths: {
        '/api/busca': { get: { parameters: [{ name: 'termo', in: 'query', schema: { type: 'string' } }] } },
        '/api/pedidos': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Pedido' } } } } } },
        '/api/conta': { get: { security: [{ token: [] }] } },
        '/api/excluir-tudo': { post: { } },
      },
    });
    case '/api/busca': return q('termo').includes("'") ? erroSql() : json({ itens: [] });
    case '/api/pedidos': {
      let corpo = ''; for await (const p of req) corpo += p;
      let c = {}; try { c = JSON.parse(corpo || '{}'); } catch { /* corpo inválido */ }
      return String(c.cliente ?? '').includes("'") ? erroSql() : json({ ok: true });
    }
    case '/api/conta': return json({ titular: 'Maria', saldo: 1000 });
    // Tela montada por JavaScript: os dados vêm de uma API que só aparece quando o navegador roda o script.
    case '/spa': return html('<div id="root"></div><script>fetch("/api/itens?id=1").then(r => r.json()).then(d => { document.getElementById("root").innerHTML = \'<a href="/spa/detalhe">\' + d.nome + "</a>"; });</script>');
    case '/spa/detalhe': return html('Detalhe do item');
    case '/api/itens': return q('id').includes("'") ? erroSql() : json({ id: q('id'), nome: 'Item 1' });
    default: res.writeHead(404, { 'content-type': 'text/html' }); res.end('<h1>Página não encontrada</h1>');
  }
});
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}/`, visitados, logins, fechar: () => srv.close() };
}
