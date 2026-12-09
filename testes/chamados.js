// Chamados no Jira, GLPI e Azure DevOps contra servidores falsos locais.
import assert from 'node:assert/strict';
import http from 'node:http';
process.env.SONDA_CHAMADOS_LIVRE = '1';
const CH = await import('../app/chamados.js');

const pedidos = [];
const srv = http.createServer(async (req, res) => {
  let corpo = ''; for await (const p of req) corpo += p;
  pedidos.push({ metodo: req.method, url: req.url, h: req.headers, corpo: corpo ? JSON.parse(corpo) : null });
  const json = (s, o) => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
  const auth = req.headers.authorization || '';
  // Jira
  if (req.url.startsWith('/jira/')) {
    if (auth !== 'Basic ' + Buffer.from('sonda@exemplo.com:tok-jira').toString('base64')) return json(401, {});
    if (req.url === '/jira/rest/api/2/project/SEG') return json(200, { name: 'Segurança' });
    if (req.url === '/jira/rest/api/2/issue') return json(201, { key: 'SEG-42' });
    if (req.url === '/jira/rest/api/2/issue/SEG-42/comment') return json(201, { id: '1' });
    return json(404, { errorMessages: ['nada'] });
  }
  // GLPI
  if (req.url === '/glpi/apirest.php/initSession') return auth === 'user_token tok-glpi' ? json(200, { session_token: 'sess1' }) : json(401, ['ERROR_LOGIN', 'login inválido']);
  if (req.url === '/glpi/apirest.php/Ticket') return req.headers['session-token'] === 'sess1' ? json(201, { id: 77 }) : json(401, []);
  if (req.url === '/glpi/apirest.php/killSession') return json(200, {});
  if (req.url === '/glpi/apirest.php/Ticket/77/ITILFollowup') return req.headers['session-token'] === 'sess1' ? json(201, { id: 5 }) : json(401, []);
  // Azure DevOps
  if (req.url.startsWith('/org/')) {
    if (auth !== 'Basic ' + Buffer.from(':tok-azure').toString('base64')) { res.writeHead(203, { 'content-type': 'text/html' }); return res.end('<html>login</html>'); }
    if (req.url === '/org/_apis/projects/Portal%20Web?api-version=7.0') return json(200, { name: 'Portal Web' });
    if (req.url === '/org/Portal%20Web/_apis/wit/workItems/9/comments?api-version=7.0-preview.3') return json(200, { id: 3 });
    if (req.url === '/org/Portal%20Web/_apis/wit/workitems/%24Bug?api-version=7.0') return json(200, { id: 9, _links: { html: { href: 'https://dev.azure.com/org/Portal%20Web/_workitems/edit/9' } } });
    return json(400, { message: 'tipo de item não existe' });
  }
  json(404, {});
});
await new Promise(r => srv.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${srv.address().port}`;
const item = { titulo: '[Sonda] Portal: Possível SQL Injection', texto: 'O risco:\nalgo <b>grave</b>', sev: 'crítica' };

// Validações
assert.equal(CH.urlChamadosValida('https://u:s@x.com'), null, 'sem usuário e senha na URL');
assert.equal(CH.urlChamadosValida('ftp://x.com'), null);
assert.equal(CH.urlChamadosValida('https://x.com/a/'), 'https://x.com/a');
assert.ok(CH.projetoValido('jira', 'SEG') && !CH.projetoValido('jira', 'seg/../x'));
assert.ok(CH.projetoValido('azure', 'Portal Web') && !CH.projetoValido('azure', '../x'));

// Jira
const jira = { tipo: 'jira', url: base + '/jira', projeto: 'SEG', usuario: 'sonda@exemplo.com', token: 'tok-jira' };
assert.match(await CH.testarChamados(jira), /Segurança/);
assert.deepEqual(await CH.abrirChamado(jira, item), { chave: 'SEG-42', url: base + '/jira/browse/SEG-42' });
const pj = pedidos.find(p => p.url === '/jira/rest/api/2/issue').corpo.fields;
assert.equal(pj.project.key, 'SEG'); assert.equal(pj.issuetype.name, 'Bug'); assert.equal(pj.summary, item.titulo); assert.deepEqual(pj.labels, ['sonda']);
const erroJira = await CH.abrirChamado({ ...jira, token: 'errado-segredo' }, item).catch(e => e.message);
assert.match(erroJira, /recusou o login/); assert.ok(!erroJira.includes('errado-segredo'), 'o token não aparece no erro');

// GLPI
const glpi = { tipo: 'glpi', url: base + '/glpi/apirest.php', token: 'tok-glpi' };
assert.deepEqual(await CH.abrirChamado(glpi, item), { chave: '#77', url: base + '/glpi/front/ticket.form.php?id=77' });
const pg = pedidos.find(p => p.url === '/glpi/apirest.php/Ticket').corpo.input;
assert.equal(pg.urgency, 5, 'crítica vira urgência muito alta'); assert.ok(pg.content.includes('&lt;b&gt;grave&lt;/b&gt;<br>') || pg.content.includes('algo &lt;b&gt;'), 'texto escapado em HTML');
assert.ok(pedidos.some(p => p.url === '/glpi/apirest.php/killSession'), 'fecha a sessão do GLPI');
assert.match(await CH.testarChamados({ ...glpi, token: 'x' }).catch(e => e.message), /recusou o login/);

// Azure DevOps
const azure = { tipo: 'azure', url: base + '/org', projeto: 'Portal Web', token: 'tok-azure' };
assert.match(await CH.testarChamados(azure), /Portal Web/);
assert.equal((await CH.abrirChamado(azure, item)).chave, '#9');
const pa = pedidos.find(p => p.url.includes('workitems'));
assert.equal(pa.h['content-type'], 'application/json-patch+json');
assert.ok(pa.corpo.some(o => o.path === '/fields/Microsoft.VSTS.TCM.ReproSteps'), 'Bug leva o texto em passos para reproduzir');
assert.match(await CH.testarChamados({ ...azure, token: 'x' }).catch(e => e.message), /recusou o login/, '203 (página de login) é token inválido');
assert.match(await CH.abrirChamado({ ...azure, tipoItem: 'Epico' }, item).catch(e => e.message), /tipo de item não existe/, 'mostra o motivo que o servidor deu');

// Comentário quando a falha some
const nota = 'A Sonda não encontrou mais esta falha.';
await CH.comentarChamado(jira, 'SEG-42', nota);
assert.equal(pedidos.find(p => p.url === '/jira/rest/api/2/issue/SEG-42/comment').corpo.body, nota, 'Jira: comentário no chamado');
await CH.comentarChamado(glpi, '#77', nota);
const fg = pedidos.find(p => p.url === '/glpi/apirest.php/Ticket/77/ITILFollowup').corpo.input;
assert.ok(fg.items_id === 77 && fg.itemtype === 'Ticket' && fg.content.includes(nota), 'GLPI: acompanhamento no chamado');
await CH.comentarChamado(azure, '#9', nota);
assert.ok(pedidos.find(p => p.url.includes('/workItems/9/comments')).corpo.text.includes(nota), 'Azure DevOps: comentário no item');
await assert.rejects(CH.comentarChamado(jira, 'SEG-999', nota), /O Jira/, 'chamado que não existe: erro');

// Servidor fora do ar
assert.match(await CH.testarChamados({ ...jira, url: 'http://127.0.0.1:1' }).catch(e => e.message), /Não consegui falar/);
srv.close();
console.log('ok: chamados no Jira, GLPI e Azure DevOps (abrir e comentar)');
