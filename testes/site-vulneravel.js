// Site propositalmente vulnerável, usado só nos testes. Nunca rode isto exposto na rede.
import http from 'node:http';

export async function criarSite() {
  const esc = s => s.replace(/[<>"'&]/g, c => `&#${c.charCodeAt(0)};`);
  const visitados = [];
  const sessoes = new Set(); const logins = { ok: 0, errado: 0 }; let expirou = false;
const srv = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'); const q = k => u.searchParams.get(k) ?? '';
  visitados.push(u.pathname);
  if (req.headers.origin) res.setHeader('access-control-allow-origin', req.headers.origin), res.setHeader('access-control-allow-credentials', 'true');
  const html = (b, h = {}) => { res.writeHead(200, { 'content-type': 'text/html', ...h }); res.end(`<html><body>${b}</body></html>`); };
  // Sistema com login em /app/ (como homologacao.empresa.com.br/motociclo)
  const sid = /sid=(\w+)/.exec(req.headers.cookie || '')?.[1];
  const formLogin = erro => html(`${erro ? '<p>Senha incorreta</p>' : ''}<form method="post" action="/app/login"><input type="hidden" name="csrf" value="tok123">
    <input type="text" name="usuario"><input type="password" name="senha"><input type="checkbox" name="manterConectado" value="true"><button>Entrar</button></form>`);
  if (u.pathname === '/app/login') {
    if (req.method !== 'POST') return formLogin();
    let corpo = ''; for await (const p of req) corpo += p;
    const f = new URLSearchParams(corpo);
    if (f.get('csrf') !== 'tok123' || !['teste', 'teste500', 'quebra'].includes(f.get('usuario')) || f.get('senha') !== 'segredo123') { logins.errado++; return formLogin(true); }
    // Como o sistema real em IIS: com usuário e senha certos, quebra (500, sem sessão) se o pedido não parecer de navegador
    const naoNavegador = f.has('manterConectado') || !req.headers.referer || !/Mozilla/.test(req.headers['user-agent'] || '');
    if (naoNavegador || f.get('usuario') === 'quebra') { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('<html><head><title>NullReferenceException em LoginController</title></head><body>Erro</body></html>'); }
    const t = Math.random().toString(36).slice(2); sessoes.add(t); logins.ok++;
    // "teste500": entra, mas a página depois do login quebra (aconteceu num sistema real em IIS)
    res.writeHead(302, { location: f.get('usuario') === 'teste500' ? '/app/quebrada' : '/app/painel', 'set-cookie': `sid=${t}; Path=/app; HttpOnly` }); return res.end();
  }
  if (u.pathname.startsWith('/app')) {
    if (!sessoes.has(sid)) { res.writeHead(302, { location: '/app/login' }); return res.end(); }
    if (u.pathname === '/app/quebrada') { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('Erro interno'); }
    if (u.pathname === '/app/painel') return html('<a href="/app/relatorio?mes=1">r</a><a href="/fora">fora</a><a href="/app/sair">sair</a>');
    if (u.pathname === '/app/relatorio') {
      if (!expirou) { expirou = true; sessoes.clear(); res.writeHead(302, { location: '/app/login' }); return res.end(); } // sessão expira uma vez
      if (u.searchParams.get('mes').includes("'")) { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('ORA-00933: SQL command not properly ended'); }
      return html('Relatório do mês');
    }
  }
  switch (u.pathname) {
    case '/': return html(`<a href="/busca?q=a">b</a><a href="/produto?id=1">p</a><a href="/produto?id=2">p2</a>
      <a href="/ir?url=/">i</a><a href="/ver?arquivo=a.txt">v</a><a href="/seguro?q=x">s</a><a href="/ola?nome=x">o</a>
      <a href="/quebrado">q</a><a href="/logout">sair</a><img src="/logo.png">`, { 'set-cookie': 'sessionid=1; Path=/', 'x-powered-by': 'PHP/7.2.1' });
    case '/busca': return html('Resultados para ' + q('q'));
    case '/seguro': return html('Resultados para ' + esc(q('q')));
    case '/ola': return html('Olá ' + esc(q('nome').replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, a, b) => a * b)));
    case '/produto':
      if (q('id').includes("'")) { res.writeHead(500, { 'content-type': 'text/html' }); return res.end('You have an error in your SQL syntax; check the manual that corresponds to your MySQL server'); }
      return html('Produto');
    case '/quebrado': res.writeHead(500, { 'content-type': 'text/html' }); return res.end('Traceback (most recent call last):\n  File app.py');
    case '/ir': res.writeHead(302, { location: q('url') }); return res.end();
    case '/ver': return html(q('arquivo').includes('etc/passwd') ? 'root:x:0:0:root:/root:/bin/bash' : 'conteudo');
    case '/.env': res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('APP_KEY=base64:abc\nDB_PASSWORD=segredo');
    default: res.writeHead(404, { 'content-type': 'text/html' }); res.end('<h1>Página não encontrada</h1>');
  }
});
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}/`, visitados, logins, fechar: () => srv.close() };
}
