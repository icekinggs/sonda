// Gera a referência das telas de entrada, visão geral, evolução, relatório executivo, varreduras e andamento
// (app/paginas.js, de "01 Entrar" até antes de "07 Relatório") para os testes da versão em Go (internal/telas/a_test.go).
// Os dados são os de internal/telas/testdata/dados (do gerar-referencia-telas.mjs) com alguns a mais;
// ficam em internal/telas/testdata/dados-a e as saídas em internal/telas/testdata/referencia-a.json.
// Uso: node ferramentas/gerar-referencia-telas-a.mjs
import { registerHooks } from 'node:module';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Funções internas do paginas.js que os testes conferem: exportadas só aqui, ao carregar o módulo.
const INTERNAS = ['telaAndamento'];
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

// ---------- Dados: os da base, mais um sistema com muitas varreduras e um usuário com duas etapas ----------
const base = fileURLToPath(new URL('dados', raiz));
const ler = async n => JSON.parse(await readFile(join(base, n), 'utf8'));
const sistemas = await ler('sistemas.json');
const usuarios = await ler('usuarios.json');
const tratamentos = await ler('tratamentos.json');
const preferencias = await ler('preferencias.json');
const varreduras = [];
for (const n of (await readdir(join(base, 'varreduras'))).sort()) varreduras.push(JSON.parse(await readFile(join(base, 'varreduras', n), 'utf8')));

const ach = (id, url, info) => ({ id, url, evidencia: 'ev', ...(info && { info }) });
sistemas.push({ id: 's6', nome: 'Muitas "varreduras"', url: 'https://m.exemplo/app', obs: '', responsavel: { nome: 'Davi', emails: ['davi@x'] }, inseguro: false,
  login: { usuario: 'teste', senha: 'x' }, login2: null, agenda: null, bloqueio: null, manutencao: null, openapi: null, navegador: false });
const CICLO = ['sem_csp', 'xss_refletido', 'sqli', 'tls_antigo', 'sem_nosniff', 'cors_aberto', 'path_traversal', 'sem_referrer', 'versao_exposta', 'ssti', 'cookie_sem_secure', 'open_redirect', 'erro_detalhado'];
for (let i = 0; i < 14; i++) {
  const ini = new Date(Date.parse('2026-08-25T13:00:00.000Z') + i * 7 * 864e5).toISOString();
  const ids = CICLO.filter((_, j) => (i + j) % 3 !== 0 || j === 0);
  const achados = ids.map(id => ach(id, '/p' + i));
  if (i === 13) achados.push(ach('sqli', 'GET https://m.exemplo/busca  ·  parâmetro "q"'), ach('xss_refletido', 'https://m.exemplo/a%20b?x=1'), ach('cors_aberto', 'https://m.exemplo'));
  varreduras.push({ id: 'v6-' + String(i + 1).padStart(2, '0'), sistema: 'Muitas "varreduras"', sistemaId: 's6', alvo: 'https://m.exemplo/app', usuarioId: 'u-analista', inicio: ini,
    fim: new Date(Date.parse(ini) + 15 * 60000).toISOString(), situacao: 'concluída', achados, logado: i % 2 === 0, ...(i % 2 === 0 && { sessao: { ok: true } }) });
}
usuarios.push({ id: 'u-duas', nome: 'Duda Duas Etapas', login: 'duda', papel: 'analista', ativo: true, trocarSenha: false, notasVistas: COMMIT, sal: '', hash: '',
  duasEtapas: { ativo: true, segredo: 'x', desde: '2026-11-02T13:45:00.000Z', recuperacao: ['a', 'b', 'c'] } });

async function gravarDados(pasta) {
  await rm(pasta, { recursive: true, force: true });
  await mkdir(join(pasta, 'varreduras'), { recursive: true });
  const g = (n, v) => writeFile(join(pasta, n), JSON.stringify(v, null, 1));
  await g('usuarios.json', usuarios); await g('sistemas.json', sistemas); await g('tratamentos.json', tratamentos); await g('preferencias.json', preferencias);
  for (const v of varreduras) await g(join('varreduras', v.id + '.json'), v);
}
const tmp = await mkdtemp(join(tmpdir(), 'sonda-telas-a-'));
const dir = join(tmp, 'dados');
await gravarDados(dir);
await gravarDados(fileURLToPath(new URL('dados-a', raiz)));
process.argv.push('--dados', dir);

const A = await import('../app/atualizacao.js');
Object.assign(A.versaoAtual, { commit: COMMIT, numero: '1.45.0', data: '2026-12-01T01:30:00Z' });
await writeFile(join(dir, 'versao-ativa.json'), JSON.stringify({ commit: COMMIT, anterior: '0000000' }));
const NOTAS = [{ titulo: 'Planilha <de> falhas', itens: ['item 1', 'item & 2'] }, { titulo: 'Sem itens', itens: [] }];
await writeFile(join(dir, `notas-${COMMIT}.json`), JSON.stringify(NOTAS));
await A.carregarNotas();
const db = await import('../app/banco.js');
const P = await import('../app/paginas.js');
Object.assign(db.varreduras.get('v1h'), { situacao: 'rodando', fase: 'Testando parâmetros (14 de 52)' });
const todas = [...db.varreduras.values()].sort((a, b) => b.inicio.localeCompare(a.inicio));
const V = id => db.varreduras.get(id);
const S = id => db.sistemas.find(s => s.id === id);
const U = id => db.usuarios.find(u => u.id === id);
const NOMES = Object.fromEntries(db.usuarios.map(u => [u.id, u.nome]));

// ctx: o "c" da tela, com o usuário pelo id (e, se pedido, com as duas etapas trocadas)
const ctx = k => { const u = k.u ? { ...U(k.u), ...(k.duas !== undefined && { duasEtapas: k.duas === null ? undefined : { ativo: k.duas } }) } : undefined; return { csrf: 'tok', ...k, u }; };

const r = { agora: new Date(AGORA).toISOString(), nomes: NOMES };
r.dataHoraLonga = ['2026-12-09T22:56:12.000Z', '2026-01-01T02:59:59.999Z', '2026-07-04T12:00:00Z'].map(iso => [iso, new Date(iso).toLocaleString('pt-BR')]);

// ---------- Entrar ----------
const SSO = {
  desligado: { ativo: false, provedor: 'microsoft', clientId: 'c', segredo: 's' },
  microsoft: { ativo: true, provedor: 'microsoft', emissor: 'https://login.microsoftonline.com/abc-123/v2.0', clientId: 'cid', segredo: 'enc', dominios: ['a.com', 'b.com'], criar: true },
  google: { ativo: true, provedor: 'google', emissor: 'https://accounts.google.com', clientId: 'g', segredo: 'enc', dominios: [], criar: false },
  oidc: { ativo: true, provedor: 'oidc', emissor: 'https://sso.x/realms/<e>', clientId: 'o"i', segredo: 'enc' },
  outro: { ativo: true, provedor: 'outro', clientId: 'x', segredo: 'y' },
  semSegredo: { ativo: true, provedor: 'google', clientId: 'x' },
};
const comSso = (nome, f) => { if (nome) db.preferencias.sso = SSO[nome]; else delete db.preferencias.sso; try { return f(); } finally { delete db.preferencias.sso; } };
r.sso = SSO;
r.login = [[{}, ''], [{ erro: 'Usuário ou senha incorretos.', login: 'ana"<x>' }, ''], [{ aviso: 'Você saiu.' }, 'microsoft'], [{}, 'google'], [{}, 'oidc'], [{}, 'outro'], [{}, 'desligado'], [{}, 'semSegredo']]
  .map(([k, sso]) => ({ ctx: k, sso, html: comSso(sso, () => P.telaLogin(ctx(k))) }));
r.entrando = P.telaEntrando();
const RETORNO = 'https://sonda.x/login/empresa/retorno?a=1&b=2';
r.contaEmpresa = [
  [{ u: 'u-admin' }, ''], [{ u: 'u-admin', aviso: 'Salvo.' }, 'microsoft'], [{ u: 'u-admin' }, 'google'], [{ u: 'u-admin' }, 'oidc'], [{ u: 'u-admin' }, 'desligado'], [{ u: 'u-admin' }, 'outro'],
  [{ u: 'u-admin', erro: 'Falta "x"', form: { ativo: '1', provedor: 'oidc', emissor: 'https://e"x', clientId: '', criar: '1', dominios: 'a.com' } }, 'microsoft'],
  [{ u: 'u-admin', form: { tenant: 't<1>' } }, ''],
].map(([k, sso]) => ({ ctx: k, sso, html: P.telaContaEmpresa(ctx(k), { x: SSO[sso] || {}, retorno: RETORNO }) }));
r.codigo = [{}, { erro: 'Código incorreto. Confira no app.' }].map(k => ({ ctx: k, html: P.telaCodigo(ctx(k)) }));
const QR = '<svg class="qr"><path d="M0 0h1"/></svg>';
r.duasEtapas = [
  [{ u: 'u-admin' }, { ativo: false, exigida: false, segredo: 'JBSWY3DPEHPK3PXPABCDEFG', qr: QR }],
  [{ u: 'u-analista', erro: 'Código errado.' }, { ativo: false, exigida: true, segredo: 'JBSWY3DP', qr: QR }],
  [{ u: 'u-admin', duas: true }, { ativo: false, exigida: true, segredo: 'AB<CD', qr: QR }],
  [{ u: 'u-duas', aviso: 'Ligada.', codigos: ['AAAA-BBBB', 'CC<D-EEEE'] }, { ativo: true, desde: '2026-11-02T13:45:00.000Z', restantes: 0, exigida: false }],
  [{ u: 'u-duas', codigos: [] }, { ativo: true, desde: '2026-11-02T13:45:00.000Z', restantes: 5, exigida: true }],
  [{ u: 'u-duas' }, { ativo: true, desde: '', restantes: 8, exigida: false }],
].map(([k, o]) => ({ ctx: k, op: o, html: P.telaDuasEtapas(ctx(k), o) }));
r.instalar = [
  [{}, 'C:\\sonda\\dados\\codigo-instalacao.txt'],
  [{ erro: 'As senhas não são iguais.', nome: 'Ana <b>', login: 'ana"', empresa: 'Emp & Cia' }, '/var/lib/sonda/codigo'],
  [{ erroRestaurar: 'Senha do backup errada.' }, '/x'],
].map(([k, arq]) => ({ ctx: k, arquivo: arq, html: P.telaInstalar(ctx(k), arq) }));
r.conta = [{ u: 'u-troca' }, { u: 'u-troca', erro: 'Senha curta.' }, { u: 'u-admin' }, { u: 'u-duas', aviso: 'Senha trocada.', erro: 'x' }, { u: 'u-analista' }]
  .map(k => ({ ctx: k, html: P.telaConta(ctx(k)) }));

// ---------- Visão geral, evolução, executivo ----------
const ids = l => l.map(x => x.id);
const sem = (...fora) => todas.filter(v => !fora.includes(v.id));
const CASOS_VISAO = [
  { ctx: { u: 'u-admin', aviso: 'Pronto.' }, sistemas: ids(db.sistemas), lista: ids(todas) },
  { ctx: { u: 'u-analista' }, sistemas: ids(db.sistemas), lista: ids(todas) },
  { ctx: { u: 'u-admin' }, sistemas: [], lista: [] },
  { ctx: { u: 'u-analista' }, sistemas: [], lista: [] },
  { ctx: { u: 'u-admin' }, sistemas: ids(db.sistemas), lista: ['v1h', 'v1e'] },
  { ctx: { u: 'u-analista', erro: 'Erro.' }, sistemas: ['s3'], lista: [] },
  { ctx: { u: 'u-admin' }, sistemas: ['s1', 's2', 's5'], lista: ids(sem('v5b', 'v1h')) },
  { ctx: { u: 'u-admin' }, sistemas: ['s2', 's4'], lista: ['v2b', 'v2a', 'v4a'] },
  { ctx: { u: 'u-admin' }, sistemas: ['s6'], lista: ids(todas.filter(v => v.sistemaId === 's6')) },
  { ctx: { u: 'u-admin' }, sistemas: ['s1'], lista: ['v1h', 'v1d'] },
];
const lst = l => l.map(V);
r.visao = CASOS_VISAO.map(k => ({ ...k, html: P.telaVisaoGeral(ctx(k.ctx), { sistemas: k.sistemas.map(S), lista: lst(k.lista), nomes: NOMES }) }));
r.evolucao = [...db.sistemas.map(s => ({ ctx: { u: 'u-admin' }, s: s.id, lista: ids(todas) })), { ctx: { u: 'u-analista' }, s: 's6', lista: ids(todas.filter(v => v.inicio > '2026-11-01')) }]
  .map(k => ({ ...k, html: P.telaEvolucao(ctx(k.ctx), S(k.s), lst(k.lista)) }));
r.executivo = [
  { dias: 30, sistemas: ids(db.sistemas) }, { dias: 90, sistemas: ids(db.sistemas) }, { dias: 365, sistemas: ids(db.sistemas) }, { dias: 7, sistemas: ids(db.sistemas), empresa: '' },
  { dias: 30, sistemas: ['s3'] }, { dias: 30, sistemas: ['s2'] }, { dias: 30, sistemas: ['s5', 's4'] }, { dias: 90, sistemas: [] }, { dias: 90, sistemas: ['s5', 's1'], fora: ['v5b'] },
].map(k => {
  const antes = db.preferencias.empresa;
  if (k.empresa !== undefined) db.preferencias.empresa = k.empresa;
  try { return { ...k, html: P.telaExecutivo(ctx({ u: 'u-admin' }), P.resumoExecutivo(k.sistemas.map(S), sem(...(k.fora || [])), k.dias)) }; } finally { db.preferencias.empresa = antes; }
});

// ---------- Varreduras e andamento ----------
const T = { sistema: '', situacao: '' };
r.varreduras = [
  { ctx: { u: 'u-admin' }, sistemas: ids(db.sistemas), lista: ids(todas), filtro: T },
  { ctx: { u: 'u-admin' }, sistemas: ids(db.sistemas), lista: ids(todas), filtro: { sistema: 's1', situacao: '' } },
  { ctx: { u: 'u-admin' }, sistemas: ids(db.sistemas), lista: ids(todas), filtro: { sistema: 's1', situacao: 'falhou' } },
  { ctx: { u: 'u-analista' }, sistemas: ids(db.sistemas), lista: ids(todas), filtro: { sistema: '', situacao: 'concluída' } },
  { ctx: { u: 'u-admin' }, sistemas: ids(db.sistemas), lista: ids(todas), filtro: { sistema: 's3', situacao: '' } },
  { ctx: { u: 'u-admin' }, sistemas: ids(db.sistemas), lista: ids(todas), filtro: { sistema: 's2', situacao: 'rodando' } },
  { ctx: { u: 'u-analista', erro: 'Escolha um sistema.' }, sistemas: ids(db.sistemas), lista: ids(todas), form: { sistema: 's2', caminho: '/a"b<c>', perfil: 'rapida' } },
  { ctx: { u: 'u-admin' }, sistemas: [], lista: ids(todas), filtro: T },
  { ctx: { u: 'u-analista' }, sistemas: [], lista: [], filtro: T },
  { ctx: { u: 'u-admin', aviso: 'Varredura iniciada.' }, sistemas: ids(db.sistemas), lista: [], filtro: T },
  { ctx: { u: 'u-admin' }, sistemas: ['s6', 's1'], lista: ids(todas), filtro: { sistema: 's6', situacao: '' }, form: { sistema: '', caminho: '', perfil: '' } },
].map(k => ({ ...k, html: P.telaVarreduras(ctx(k.ctx), { lista: lst(k.lista), sistemas: k.sistemas.map(S), nomes: NOMES, ...(k.filtro && { filtro: k.filtro }), ...(k.form && { form: k.form }) }) }));
const NUC = { sev: 'alta', titulo: 'Nuclei <x>', risco: 'r', correcao: 'c', tags: ['cve'] };
const ACHADOS = [ach('sem_csp', '/'), ach('sqli', 'GET https://x/b  ·  parâmetro "q"'), ach('sem_csp', '/a'), ach('nuclei:abc', '/n', NUC), ach('sem_csp', '/b'), ach('versao_exposta', '/<v>')];
r.andamento = [
  { ctx: { u: 'u-admin' }, muda: {}, quem: 'Ana' },
  { ctx: { u: 'u-analista' }, muda: { fase: 'Rastreando páginas (12)', logado: true, achados: ACHADOS }, quem: 'Ana <a>' },
  { ctx: { u: 'u-analista' }, muda: { fase: 'Rodando templates do Nuclei (se instalado)', usuarioId: 'u-analista', achados: ACHADOS.slice(0, 2) }, quem: 'bruno' },
  { ctx: { u: 'u-admin' }, muda: { fase: 'Abrindo o navegador' }, quem: '—' },
  { ctx: { u: 'u-admin', aviso: 'Ok' }, muda: { fase: 'Fazendo login', logado: true, sistema: '' }, quem: 'x' },
  { ctx: { u: 'u-admin' }, muda: { fase: 'Testando parâmetros (0 de 0)', logado: true }, quem: 'x' },
  { ctx: { u: 'u-admin' }, muda: { fase: 'Rastreando páginas', alvo: 'https://outro/x' }, quem: 'x' },
  { ctx: { u: 'u-admin' }, muda: { fase: 'Finalizando', logado: true }, quem: 'x' },
].map(k => ({ ...k, html: P.telaAndamento(ctx(k.ctx), { ...V('v1h'), ...k.muda }, k.quem) }));

await writeFile(new URL('referencia-a.json', raiz), JSON.stringify(r, null, 1) + '\n');
await rm(tmp, { recursive: true, force: true });
console.log('ok: referência gravada em internal/telas/testdata/referencia-a.json');
process.exit(0);
