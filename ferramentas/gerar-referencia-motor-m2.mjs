// Gera a referência da parte M2 do motor (formularios, links, attr, textoComparavel, respostasDiferentes,
// analisarJwt e rotasDaApi do app/scanner.js) para os testes da versão em Go (internal/motor/m2_referencia_test.go).
// Grava entradas e saídas em internal/motor/testdata/m2_referencia.json.
// Uso: node ferramentas/gerar-referencia-motor-m2.mjs
import { registerHooks } from 'node:module';
import { writeFile, mkdir } from 'node:fs/promises';
import { createHmac } from 'node:crypto';

// Funções internas do scanner.js que os testes conferem: exportadas só aqui, ao carregar o módulo.
const INTERNAS = ['formularios', 'links', 'attr', 'textoComparavel', 'respostasDiferentes', 'analisarJwt'];
registerHooks({
  load(url, ctx, next) {
    const r = next(url, ctx);
    return url.endsWith('/app/scanner.js') ? { ...r, source: String(r.source) + `\nexport { ${INTERNAS.join(', ')} };\n` } : r;
  },
});
const S = await import('../app/scanner.js');
const out = {};
const html = `
<form action="/entrar?x=1&amp;y=2" method="post">
  <input type="hidden" name="csrf_token" value="abc123">
  <input name="nome_completo">
  <input type="email" name="login_email">
  <input type="password" name="senha">
  <input type="password" name="senha2">
  <input type="text" name="otp" autocomplete="one-time-code">
  <input type="checkbox" name="lembrar">
  <input type="checkbox" name="aceito" checked>
  <input type="radio" name="cor" value="azul">
  <input type="radio" name="cor" value="verde" checked>
  <input type="radio" name="cor" value="roxo" checked>
  <input type="number" name="idade">
  <input type="submit" name="ok" value="Entrar">
  <input type='file' name='arq'>
  <textarea name="obs"></textarea>
  <select name=uf></select>
  <input name="2">
  <input name="10" value=x>
  <input name="campo" value="">
</form>
<form><input name="q"><input type="tel" name="state_code"><input type="TEXT" name="codigo_verificacao"></form>
<FORM ACTION="https://outro.exemplo.com/a b" METHOD=get><INPUT NAME=user></FORM>
<form action="http://[::1"><input name=a></form>`;
out.html = html; out.base = 'http://127.0.0.1:8080/app/pagina?id=1'; out.formularios = S.formularios(html, 'http://127.0.0.1:8080/app/pagina?id=1');
const lk = `<a href="/a">x</a><a href='b?x=1&amp;y=2#frag'>y</a><img src="//cdn.exemplo.com/i.png"><form action="?q=1">
<a href="javascript:void(0)">j</a><a href="mailto:a@b.com">m</a><a href="#topo">t</a><a href="HTTP://EXEMPLO.com:80/Caminho">c</a>
<a href="https://exemplo.com:443">c</a><a href=" /espaco ">e</a><a data-src="/dados">d</a><a href="/a">rep</a><a href="../sobe/./aqui">s</a>
<a href="\\barra\\invertida">b</a><a href="/com espaco?q=a b">q</a><a href="http://exemplo.com/ação">u</a>`;
out.htmlLinks = lk; out.links = [...S.links(lk, 'http://127.0.0.1:8080/app/pagina?id=1')];
out.attr = [['<a href="x" title=\'y\'', 'title'], ['  name=valor>', 'name'], ['data-name="no" name="sim"', 'name'], ['NAME = "A&amp;B"', 'name'], ['sem', 'name'], ['value=""', 'value']].map(([s, n]) => S.attr(s, n));
const r = (corpo, status = 200) => ({ corpo, status });
const a1 = r('<html><head><script>var x=1;</script><style>p{}</style></head><body><p>Usuário não encontrado. Tente de novo!</p><input name=csrf value=abc12345678><span>token a1b2c3d4e5f6 ok</span> &nbsp; fim:  ok</body></html>');
const b1 = r('<html><body><p>Senha incorreta. Tente de novo!</p><span>token zz99yy88xx77 ok</span> fim: ok</body></html>');
out.textos = [S.textoComparavel(a1), S.textoComparavel(b1, 'Senha'), S.textoComparavel(r('abc-12345678- --xyz-- -abcdefgh1 ab_cd_ef_1 x1234567 éabcdefgh12ç a\u00a0b')), S.textoComparavel(null)];
out.diferencas = [S.respostasDiferentes(a1, b1), S.respostasDiferentes(a1, a1), S.respostasDiferentes(a1, { ...a1, status: 500 }), S.respostasDiferentes(r('a'), r('b', 302)), S.respostasDiferentes(r('Olá mundo. ' + 'x'.repeat(200)), r('Olá mundo.'))];
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (alg, seg) => { const h = b64({ alg, typ: 'JWT' }) + '.' + b64({ sub: '1' }); return h + '.' + (seg && alg.startsWith('HS') ? createHmac({ HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' }[alg], seg).update(h).digest('base64url') : ''); };
out.jwts = [jwt('none'), jwt('NONE'), jwt('HS256', 'secret'), jwt('HS384', 'admin'), jwt('HS512', 'supersecret'), jwt('HS256', 'forte-de-verdade-123'), jwt('RS256').slice(0, -1) + 'abc', 'a.b', 'eyJhbGciOiJIUzI1NiJ9.e30.xxx', b64({ alg: ['none'] }) + '.e30.'];
out.jwtsResultado = out.jwts.map(S.analisarJwt);
out.specs = [
  { openapi: '3.0.3', info: { title: 'API de teste', version: '1' }, servers: [{ url: '/' }],
    components: { securitySchemes: { token: { type: 'http', scheme: 'bearer' } }, schemas: { Pedido: { type: 'object', properties: { cliente: { type: 'string', example: 'Maria' }, quantidade: { type: 'integer' } } } } },
    paths: { '/api/busca': { get: { parameters: [{ name: 'termo', in: 'query', schema: { type: 'string' } }] } },
      '/api/pedidos': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Pedido' } } } } } },
      '/api/conta': { get: { security: [{ token: [] }] } }, '/api/excluir-tudo': { post: { } } } },
  { openapi: '3.1.0', servers: [{ url: 'https://api.exemplo.com/{versao}/v1' }], security: [{ chave: [] }],
    components: { parameters: { Id: { name: 'id', in: 'path', schema: { type: 'string', format: 'uuid' } } }, schemas: {
      Base: { properties: { '2': { type: 'boolean' }, nome: { type: 'string', format: 'email' }, '1': { enum: ['a', 'b'] } } },
      Extra: { type: 'object', properties: { data: { type: 'string', format: 'date-time' }, lista: { type: 'array', items: { type: 'number' } }, fundo: { properties: { a: { properties: { b: { properties: { c: { properties: { d: { type: 'string' } } } } } } } } } } },
      Tudo: { allOf: [{ $ref: '#/components/schemas/Base' }, { $ref: '#/components/schemas/Extra' }] },
      Um: { oneOf: [{ type: 'integer', default: 7 }, { type: 'string' }] } } },
    paths: { '/itens/{id}/sub/{outro}': { parameters: [{ $ref: '#/components/parameters/Id' }],
        get: { security: [], parameters: [{ name: 'outro', in: 'path', example: 'a b/c' }, { name: 'z', in: 'query', schema: { $ref: '#/components/schemas/Um' } }, { name: '5', in: 'query', schema: { type: 'boolean' } }, { name: 'obj', in: 'query', schema: { type: 'object' } }, { name: 'nulo', in: 'query', example: null }, { name: 'num', in: 'query', example: 1.5e-7 }] },
        put: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Tudo' } } } } },
        patch: { requestBody: { content: { 'application/json': { schema: { type: 'array', items: { type: 'string' } } } } } },
        delete: {} } } },
  { swagger: '2.0', host: 'legado.exemplo.com:8443', basePath: '/api/', schemes: ['https'], security: [{ basic: [] }],
    definitions: { 'A/B': { type: 'object', properties: { x: { type: 'integer', example: 3 } } } },
    paths: { '/p': { post: { parameters: [{ name: 'corpo', in: 'body', schema: { $ref: '#/definitions/A~1B' } }, { name: 'q', in: 'query', type: 'string', default: 'padrao' }] }, get: { security: [{}] } } } },
  { swagger: '2.0', paths: { '/x': { get: {} } } },
];
out.rotas = out.specs.map(s => S.rotasDaApi(s, 'http://127.0.0.1:9000/docs/openapi.json'));
out.attrEntradas = [['<a href="x" title=\'y\'', 'title'], ['  name=valor>', 'name'], ['data-name="no" name="sim"', 'name'], ['NAME = "A&amp;B"', 'name'], ['sem', 'name'], ['value=""', 'value']];
out.textosEntradas = [[a1.corpo, []], [b1.corpo, ['Senha']], ['abc-12345678- --xyz-- -abcdefgh1 ab_cd_ef_1 x1234567 éabcdefgh12ç a\u00a0b', []], [null, []]];
out.diferencasEntradas = [[a1, b1], [a1, a1], [a1, { ...a1, status: 500 }], [r('a'), r('b', 302)], [r('Olá mundo. ' + 'x'.repeat(200)), r('Olá mundo.')]];
const pasta = new URL('../internal/motor/testdata/', import.meta.url);
await mkdir(pasta, { recursive: true });
await writeFile(new URL('m2_referencia.json', pasta), JSON.stringify(out, null, 1) + '\n');
console.log('ok: referência da parte M2 do motor');
