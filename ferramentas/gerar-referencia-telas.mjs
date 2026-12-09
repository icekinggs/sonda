// Gera a referência da base das telas (app/paginas.js, até a moldura) para os testes da versão em Go (internal/telas).
// Grava os dados de exemplo em internal/telas/testdata/dados e as saídas em internal/telas/testdata/referencia.json.
// Uso: node ferramentas/gerar-referencia-telas.mjs
import { registerHooks } from 'node:module';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Funções internas do paginas.js que os testes conferem: exportadas só aqui, ao carregar o módulo.
const INTERNAS = ['dataCompleta', 'diaMes', 'hora', 'diaHora', 'relativa', 'quando', 'duracao', 'paraCampoData', 'campoCsrf', 'formBotao', 'confirmar',
  'nivel', 'gravidade', 'alerta', 'avisos', 'campo', 'cabecalho', 'migalha', 'iniciais', 'cabecaHtml', 'ic', 'contagem', 'abertos', 'seloEstado', 'ancora',
  'foraDoPrazo', 'prazoDe', 'abertaDesde', 'historicoAte', 'textoPrazo', 'resumoContagem', 'celulasContagem', 'thContagem', 'selo', 'detalheSituacao',
  'comSituacao', 'loginOk', 'lerFase', 'lerLocal', 'acesso', 'marcaAcesso', 'w5', 'semProtocolo', 'plural', 'curto', 'seloLogado'];
registerHooks({
  load(url, ctx, next) {
    const r = next(url, ctx);
    return url.endsWith('/app/paginas.js') ? { ...r, source: String(r.source) + `\nexport { ${INTERNAS.join(', ')} };\n` } : r;
  },
});

const AGORA = Date.parse('2026-12-09T15:00:00.000Z');
Date.now = () => AGORA;
const raiz = new URL('../internal/telas/testdata/', import.meta.url);
const COMMIT = 'abcdef1234567890abcdef1234567890abcdef12';

// ---------- Dados de exemplo ----------
const ach = (id, url, info) => ({ id, url, evidencia: 'ev', ...(info && { info }) });
const varr = (id, sistemaId, inicio, fim, achados, extra = {}) => ({ id, sistema: sistemaId, sistemaId, alvo: 'https://x', usuarioId: 'u-admin', inicio, fim, situacao: 'concluída', achados, logado: false, ...extra });
const nuclei = { sev: 'alta', titulo: 'Nuclei <x>', risco: 'r', correcao: 'c', tags: ['cve'] };
const varreduras = [
  varr('v1a', 's1', '2026-09-01T10:00:00.000Z', '2026-09-01T10:20:00.000Z', [ach('sqli', '/a'), ach('sqli', '/b'), ach('sem_csp', '/'), ach('desconhecida', '/z'), ach('versao_exposta', '/')]),
  varr('v1b', 's1', '2026-10-15T10:00:00.000Z', '2026-10-15T11:30:00.000Z', [ach('sem_csp', '/'), ach('xss_refletido', '/busca'), ach('nuclei:abc', '/n', nuclei), ach('versao_exposta', '/')]),
  varr('v1c', 's1', '2026-11-20T10:00:00.000Z', '2026-11-20T10:00:20.000Z', [ach('sem_csp', '/'), ach('xss_refletido', '/busca'), ach('xss_refletido', '/busca2'), ach('cors_aberto', '/api'), ach('api_doc_exposta', '/docs')]),
  varr('v1d', 's1', '2026-12-08T10:00:00.000Z', '2026-12-08T12:05:00.000Z', [ach('sem_csp', '/'), ach('cors_aberto', '/api'), ach('sem_nosniff', '/'), ach('sqli', '/c')], { logado: true, sessao: { ok: true } }),
  varr('v1e', 's1', '2026-12-09T09:00:00.000Z', '2026-12-09T09:01:00.000Z', [], { situacao: 'cancelada' }),
  varr('v1f', 's1', '2026-12-09T09:30:00.000Z', '2026-12-09T09:31:00.000Z', [], { situacao: 'falhou', paginas: 0 }),
  varr('v1g', 's1', '2026-12-09T09:40:00.000Z', '2026-12-09T09:41:00.000Z', [], { situacao: 'falhou', paginas: 3, erro: 'Erro bem comprido: ' + 'ção '.repeat(20) }),
  varr('v1h', 's1', '2026-12-09T09:50:00.000Z', undefined, [], { situacao: 'rodando', fase: 'Testando parâmetros (14 de 52)' }),
  varr('v2a', 's2', '2026-11-25T10:00:00.000Z', '2026-11-25T10:10:00.000Z', [ach('sem_hsts', '/'), ach('tls_antigo', '/'), ach('ssti', '/t')]),
  varr('v2b', 's2', '2026-12-05T10:00:00.000Z', '2026-12-05T10:10:00.000Z', [ach('sem_hsts', '/'), ach('cookie_sem_secure', '/')], { perfil: 'rapida', logado: true, sessao: { ok: false } }),
  varr('v4a', 's4', '2026-12-01T10:00:00.000Z', '2026-12-01T10:10:00.000Z', [ach('tls_expirando', '/'), ach('sem_referrer', '/')]),
  varr('v5a', 's5', '2026-10-01T10:00:00.000Z', null, [ach('segredo_exposto', '/.env'), ach('sem_csp', '/')]),
  varr('v5b', 's5', '2026-12-02T10:00:00.000Z', '2026-12-02T10:10:00.000Z', []),
];
const sistemas = [
  { id: 's1', nome: 'Loja', url: 'https://loja.exemplo', obs: '', responsavel: { nome: 'Carla', emails: ['carla@x'] }, inseguro: false, login: null, login2: null,
    agenda: { freq: 'semanal', hora: '03:30', dia: 1, max: 50, post: false, desde: '2026-11-01T10:00:00.000Z', ultima: '2026-12-07T06:30:00.000Z' },
    bloqueio: { de: '22:00', ate: '06:00' }, manutencao: { de: '2026-12-09T14:00:00.000Z', ate: '2026-12-09T18:00:00.000Z', motivo: 'troca de servidor' }, openapi: null, navegador: false },
  { id: 's2', nome: 'Portal & cia', url: 'http://portal', obs: '', responsavel: { nome: '', emails: ['dev@x'] }, inseguro: false, login: null, login2: null,
    agenda: { freq: 'mensal', hora: '23:15', dia: 31, max: 50, post: false, desde: '2026-11-01T10:00:00.000Z' },
    bloqueio: { de: '08:00', ate: '18:00' }, manutencao: { de: '2026-12-20T10:00:00.000Z', ate: '2026-12-21T10:00:00.000Z' }, openapi: null, navegador: false },
  { id: 's3', nome: 'Intranet', url: 'https://intra', obs: '', responsavel: null, inseguro: false, login: null, login2: null, agenda: { freq: 'diaria', hora: '00:00', max: 50, post: false, desde: '2026-12-09T02:59:00.000Z' }, bloqueio: null, manutencao: null, openapi: null, navegador: false },
  { id: 's4', nome: 'API', url: 'https://api', obs: '', responsavel: { nome: 'Carla', emails: [] }, inseguro: false, login: null, login2: null, agenda: null, bloqueio: null, manutencao: null, openapi: null, navegador: false },
  { id: 's5', nome: 'Álvaro', url: 'https://alv', obs: '', responsavel: { nome: 'Ábaco', emails: [] }, inseguro: false, login: null, login2: null, agenda: { freq: 'semanal', hora: '12:00', dia: 6, max: 50, post: false, desde: '2026-12-05T15:00:00.000Z' }, bloqueio: null, manutencao: null, openapi: null, navegador: false },
];
const usuarios = [
  { id: 'u-admin', nome: 'Ana Maria de Souza', login: 'ana', papel: 'admin', ativo: true, trocarSenha: false, notasVistas: COMMIT, sal: '', hash: '' },
  { id: 'u-analista', nome: '  bruno <script> ', login: 'bruno', papel: 'analista', ativo: true, trocarSenha: false, sal: '', hash: '' },
  { id: 'u-troca', nome: 'Caio', login: 'caio', papel: 'admin', ativo: true, trocarSenha: true, sal: '', hash: '' },
];
const tratamentos = {
  s1: { cors_aberto: { estado: 'falso_positivo', nota: '', por: 'u-admin', nome: 'Ana', em: '2026-12-01T00:00:00.000Z' }, sem_csp: { estado: 'em_correcao', nota: 'x', por: 'u-admin', nome: 'Ana', em: '2026-12-01T00:00:00.000Z' } },
  s2: { tls_antigo: { estado: 'risco_aceito', nota: '', por: 'u-admin', nome: 'Ana', em: '2026-12-01T00:00:00.000Z' } },
};
const preferencias = { empresa: 'Empresa & Filhos <Ltda>', fuso: 'America/Sao_Paulo', prazos: { 'crítica': 7, 'alta': 20, 'média': 90, 'baixa': 180 } };

async function gravarDados(pasta) {
  await rm(pasta, { recursive: true, force: true });
  await mkdir(join(pasta, 'varreduras'), { recursive: true });
  const g = (n, v) => writeFile(join(pasta, n), JSON.stringify(v, null, 1));
  await g('usuarios.json', usuarios); await g('sistemas.json', sistemas); await g('tratamentos.json', tratamentos); await g('preferencias.json', preferencias);
  for (const v of varreduras) await g(join('varreduras', v.id + '.json'), v);
}
const tmp = await mkdtemp(join(tmpdir(), 'sonda-telas-'));
const dir = join(tmp, 'dados');
await gravarDados(dir);
await gravarDados(new URL('dados', raiz).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
process.argv.push('--dados', dir);

// Versão e nota de atualização (antes de carregar o paginas.js, que guarda o rodapé ao carregar).
const A = await import('../app/atualizacao.js');
Object.assign(A.versaoAtual, { commit: COMMIT, numero: '1.45.0', data: '2026-12-01T01:30:00Z' });
await writeFile(join(dir, 'versao-ativa.json'), JSON.stringify({ commit: COMMIT, anterior: '0000000' }));
const NOTAS = [{ titulo: 'Planilha <de> falhas', itens: ['item 1', 'item & 2'] }, { titulo: 'Sem itens', itens: [] }];
await writeFile(join(dir, `notas-${COMMIT}.json`), JSON.stringify(NOTAS));
await A.carregarNotas();
const db = await import('../app/banco.js');
const P = await import('../app/paginas.js');
// A varredura "rodando" vira "interrompida" ao carregar: volta a rodar (o teste em Go faz o mesmo).
Object.assign(db.varreduras.get('v1h'), { situacao: 'rodando', fase: 'Testando parâmetros (14 de 52)' });
const lista = [...db.varreduras.values()];
const V = id => db.varreduras.get(id);
const S = id => db.sistemas.find(s => s.id === id);
const U = id => db.usuarios.find(u => u.id === id);

// ---------- Saídas ----------
const r = { agora: new Date(AGORA).toISOString(), commit: COMMIT, notas: NOTAS };
r.esc = ['', 'simples', `<a href="x">'&'</a>`, 'ção 🔒'].map(s => [s, P.esc(s)]);
const ISOS = ['2026-12-09T14:59:30.000Z', '2026-12-09T14:59:59.600Z', '2026-12-09T14:10:00.000Z', '2026-12-09T03:00:00.000Z', '2026-12-01T02:59:00.000Z',
  '2018-01-15T12:34:56.789Z', '2026-02-28T23:59:59.999Z', '2026-12-09T14:00:30Z', '2026-12-08T15:00:00.000Z', '2026-11-24T03:00:00Z', '2027-01-01T00:00:00.000Z'];
r.datas = ISOS.map(iso => ({ iso, dataCompleta: P.dataCompleta(iso), diaMes: P.diaMes(iso), hora: P.hora(iso), diaHora: P.diaHora(iso), relativa: P.relativa(iso),
  quando: P.quando(iso), quandoExtra: P.quando(iso, ' data--x'), paraCampoData: P.paraCampoData(iso), dataCurta: new Date(iso).toLocaleDateString('pt-BR') }));
r.vazias = { dataCompleta: P.dataCompleta(''), quando: P.quando(''), paraCampoData: P.paraCampoData('') };
r.duracao = [['2026-12-09T10:00:00Z', '2026-12-09T10:00:29Z'], ['2026-12-09T10:00:00Z', '2026-12-09T10:00:30Z'], ['2026-12-09T10:00:00Z', '2026-12-09T10:59:31Z'], ['2026-12-09T10:00:00Z', '2026-12-09T12:05:00Z'], ['2026-12-09T10:00:00Z', '2026-12-09T09:00:00Z']]
  .map(([a, b]) => [a, b, P.duracao(a, b)]);

const c = { csrf: 'tok123', aviso: 'Salvo <ok>', erro: 'Deu "erro"' };
const SEVS = ['crítica', 'alta', 'média', 'baixa', 'info'];
r.pecas = {
  campoCsrf: P.campoCsrf(c), formBotao: P.formBotao(c, '/x', 'Ir'), formBotaoClasse: P.formBotao(c, '/x', 'Ir', 'botao'),
  confirmar: P.confirmar(c, '/apagar', 'Apagar', 'Tem certeza?', 'Sim'), confirmarTudo: P.confirmar(c, '/apagar', 'Apagar', 'Tem certeza?', 'Sim', 'cl', 'Apagar "x"'),
  nivel: SEVS.map(P.nivel), gravidade: SEVS.map(P.gravidade),
  alerta: ['erro', 'sucesso', 'aviso', 'info'].map(t => P.alerta(t, '<b>oi</b>')), alertaExtra: P.alerta('info', 'x', '<a>y</a>'),
  avisos: P.avisos(c), avisosVazio: P.avisos({}),
  campo: P.campo('c1', 'Nome', '<input class="entrada" name="n">'), campoDica: P.campo('c2', 'Nome', '<input class="entrada" name="n"><input name="m">', { dica: 'Dica <b>', opc: true }),
  campoTexto: P.campo('c3', 'Obs', '<textarea name="o"></textarea>', { opc: true }),
  cabecalho: P.cabecalho('Título'), cabecalhoTudo: P.cabecalho('Título', { sub: 'Sub', sobre: 'Sobre', acoes: '<a>x</a>' }),
  migalha: P.migalha('/s', 'Sistemas', 'Loja'),
  iniciais: ['Ana Maria de Souza', '  bruno  ', '', 'élio', 'X'].map(n => [n, P.iniciais(n)]),
  cabecaHtml: P.cabecaHtml('Tela <1>', 0), cabecaHtmlRefresh: P.cabecaHtml('Tela', '0;url=/a&b'),
  icones: ['alerta', 'ok', 'baixar', 'escudo'].map(n => [n, P.ic(n), P.ic(n, 'icone--14')]),
  w5: [-3, 0, 2.4, 2.5, 47, 99, 120].map(p => [p, P.w5(p)]),
  semProtocolo: ['https://a.b/c', 'http://x', 'ftp://y', ''].map(u => [u, P.semProtocolo(u)]),
  ancora: ['sqli', 'nuclei:CVE-2020 x', 'componente:jquery/3'].map(i => [i, P.ancora(i)]),
  lerFase: ['Testando parâmetros (14 de 52)', 'Rodando Nuclei (se instalado)', 'Abrindo páginas', 'Lendo (algo)', ''].map(f => [f, P.lerFase(f)]),
  lerLocal: ['GET https://x/busca  ·  parâmetro "q"', 'https://x/a'].map(u => [u, P.lerLocal(u)]),
  selo: [P.selo('rodando'), P.selo('concluída'), P.selo('cancelada', 'Parou'), P.selo('falhou', 'Falhou', ' situacao--x'), P.selo('interrompida')],
  textoPrazo: [-3, -1, 0, 1, 9].map(d => [d, P.textoPrazo({ dias: d })]),
  resumoContagem: [{ 'crítica': 1, 'alta': 2, 'média': 0, 'baixa': 3, info: 1 }, { 'crítica': 0, 'alta': 0, 'média': 0, 'baixa': 0 }].map(n => [n, P.resumoContagem(n), P.celulasContagem(n), P.celulasContagem(n, true)]),
  thContagem: P.thContagem, seloLogado: P.seloLogado, marcaAcesso: P.marcaAcesso,
  seloEstado: ['em_correcao', 'risco_aceito', 'falso_positivo'].map(e => P.seloEstado({ estado: e })),
  seloNota: [P.seloNota({ letra: 'E', motivo: 'Pior <x>' }), P.seloNota({ letra: 'A', motivo: 'ok' }, true), P.seloNota(null)],
  plural: [P.plural(1, 'dia', 'dias'), P.plural(0, 'dia', 'dias'), P.plural(2, 'dia', 'dias')], curto: [P.curto(COMMIT), P.curto(null)],
  acesso: P.acesso('Entrar', '<p>corpo</p>'), acessoRefresh: P.acesso('Entrar', '<p>corpo</p>', { refresh: 4 }),
};
r.situacoes = lista.map(v => ({ id: v.id, detalhe: P.detalheSituacao(v), comSituacao: P.comSituacao(v), loginOk: !!P.loginOk(v) }));

// ---------- Falhas ----------
const projGrupo = g => ({ id: g.id, sev: g.info.sev, titulo: g.info.titulo, itens: g.itens.map(i => i.url) });
r.falhas = lista.map(v => ({
  id: v.id, agrupar: P.agrupar(v.achados).map(projGrupo), contagem: P.contagem(P.abertos(v)), nota: P.notaDe(v), foraDoPrazo: P.foraDoPrazo(v),
  novas: P.novasDaVarredura(v).map(n => ({ sev: n.sev, titulo: n.titulo, paginas: n.paginas, id: n.id })),
  novasAlta: P.novasDaVarredura(v, 'alta').map(n => n.id), sumiram: P.sumiramNaVarredura(v),
  prazos: P.agrupar(P.abertos(v)).map(g => { const p = P.prazoDe(g.info.sev, P.abertaDesde(P.historicoAte(v), v, g.id)); return [g.id, p, p && P.textoPrazo(p)]; }),
}));
r.notaNula = P.notaDe(null);

// ---------- Agenda ----------
const agendas = [
  { freq: 'diaria', hora: '03:00' }, { freq: 'diaria', hora: '23:59' }, { freq: 'semanal', hora: '03:30', dia: 1 }, { freq: 'semanal', hora: '12:00', dia: 3 },
  { freq: 'semanal', hora: '13:00', dia: 0 }, { freq: 'semanal', hora: '13:00', dia: 6 }, { freq: 'mensal', hora: '08:00', dia: 9 }, { freq: 'mensal', hora: '08:00', dia: 31 }, { freq: 'mensal', hora: '12:00', dia: 1 },
];
const DEPOIS = ['2026-12-09T15:00:00.000Z', '2026-12-09T11:00:00.000Z', '2026-01-31T12:00:00.000Z', '2026-12-31T23:00:00.000Z', '2018-11-03T12:00:00.000Z'];
r.agenda = agendas.map(a => ({ agenda: a, descricao: P.descricaoAgenda(a), proximas: DEPOIS.map(d => [d, P.proximaExecucao(a, new Date(d)).toISOString()]) }));
const MOMENTOS = ['2026-12-09T15:00:00.000Z', '2026-12-10T00:30:00.000Z', '2026-12-09T09:00:00.000Z', '2026-12-09T21:00:00.000Z', '2026-12-20T12:00:00.000Z'];
r.sistemas = db.sistemas.map(s => ({
  id: s.id, proxima: P.proximaDoSistema(s)?.toISOString() ?? null, textoBloqueio: s.bloqueio ? P.textoBloqueio(s.bloqueio) : null, fimManutencao: s.manutencao ? P.fimManutencao(s.manutencao) : null,
  momentos: MOMENTOS.map(m => { const d = new Date(m); return { m, bloqueado: P.bloqueadoEm(s, d), manutencao: P.emManutencao(s, d), futura: P.manutencaoFutura(s, d), impedimento: P.impedimento(s, d) }; }),
}));
r.atrasadas = P.atrasadasPorSistema(db.sistemas);

// ---------- Evolução e executivo ----------
const projPonto = p => ({ v: p.v.id, n: p.n, corrigidas: p.corrigidas, novas: p.novas, atrasadas: p.atrasadas });
r.evolucao = db.sistemas.map(s => ({ id: s.id, pontos: P.evolucaoDoSistema(s.id, lista).map(projPonto) }));
const projItem = x => x.semDados ? { s: x.s.id, semDados: true } : { s: x.s.id, ult: x.ult.id, n: x.n, nBase: x.nBase, varreduras: x.varreduras, novas: x.novas, corrigidas: x.corrigidas, t: x.t, atrasadas: x.atrasadas, diasSemTeste: x.diasSemTeste };
const projResumo = x => ({ dias: x.dias, inicio: x.inicio, itens: x.itens.map(projItem), com: x.com.map(i => i.s.id), n: x.n, nBase: x.nBase, varreduras: x.varreduras, novas: x.novas,
  corrigidas: x.corrigidas, tempoMedio: x.tempoMedio, t: x.t, responsaveis: x.responsaveis.map(g => ({ nome: g.nome, sistemas: g.sistemas, corrigidas: g.corrigidas, atrasadas: g.atrasadas, t: g.t })),
  atrasadas: x.atrasadas, pontos: x.pontos });
r.executivo = [30, 90, 7].map(dias => { const x = P.resumoExecutivo(db.sistemas, lista, dias); return { dias, resumo: projResumo(x), texto: P.textoExecutivo(x) }; });
r.executivoSistema = ['s1', 's3'].map(id => { const x = P.resumoExecutivo([S(id)], lista, 30); return { id, resumo: projResumo(x), texto: P.textoExecutivo(x, S(id).nome) }; });

// ---------- Moldura ----------
A.estado.ultimo = { sha: 'novo1234', numero: '1.46.0', mensagem: 'Versão <nova> & melhor' };
const CASOS = [
  { u: 'u-admin', ativo: 'visao' }, { u: 'u-admin', ativo: 'atualizacoes' }, { u: 'u-admin', ativo: 'sistemas', alertaCertificado: '2026-12-20T02:00:00.000Z' },
  { u: 'u-admin', ativo: 'endereco', alertaCertificado: '2026-12-20T02:00:00.000Z' }, { u: 'u-analista', ativo: 'varreduras', caminho: '/varreduras?a=1&b=2' },
  { u: 'u-analista', ativo: '', refresh: 5 }, { u: 'u-admin', ativo: 'avisos', refresh: '0;url=/x' }, { u: 'u-troca', ativo: '' }, { u: '', ativo: '' },
];
r.layout = CASOS.map(k => ({ ...k, html: P.layout('Tela <x>', '<p>Corpo</p>', { u: U(k.u), csrf: 'tok', caminho: k.caminho, alertaCertificado: k.alertaCertificado }, { ativo: k.ativo, refresh: k.refresh || 0 }) }));
A.estado.ultimo = { sha: 'novo1234', mensagem: 'Sem número' };
r.layoutSemNumero = P.layout('T', 'c', { u: U('u-admin'), csrf: 'tok' }, { ativo: 'visao' });
A.estado.ultimo = { sha: COMMIT, mensagem: 'A mesma' };
r.layoutSemNovidade = P.layout('T', 'c', { u: U('u-admin'), csrf: 'tok' }, { ativo: 'visao' });

await writeFile(new URL('referencia.json', raiz), JSON.stringify(r, null, 1) + '\n');
await rm(tmp, { recursive: true, force: true });
console.log('ok: referência gravada em internal/telas/testdata/');
process.exit(0);
