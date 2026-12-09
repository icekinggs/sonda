// Gera a referência das telas de administração (app/paginas.js, de "09 Sistemas" até antes de "Avisos") para os testes
// da versão em Go (internal/telas/c_test.go). Grava os dados de exemplo em internal/telas/testdata/dados-c e as saídas em
// internal/telas/testdata/referencia-c.json.
// Uso: node ferramentas/gerar-referencia-telas-c.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Fuso do servidor fixo (o teste em Go usa o mesmo): fora da lista de fusos, para aparecer a opção "O do servidor".
process.env.TZ = 'Europe/Lisbon';
const AGORA = Date.parse('2026-12-09T15:00:00.000Z');
// O relógio fica parado em AGORA (também o new Date() sem argumentos, que não passa pelo Date.now).
const DataReal = Date;
globalThis.Date = class extends DataReal { constructor(...a) { if (a.length) super(...a); else super(AGORA); } static now() { return AGORA; } };
const raiz = new URL('../internal/telas/testdata/', import.meta.url);
const COMMIT = 'abcdef1234567890abcdef1234567890abcdef12';
const iso = ms => new Date(ms).toISOString();
const DIA = 86400000;
const atras = (dias, horas = 0) => iso(AGORA - dias * DIA - horas * 3600000);

// ---------- Dados de exemplo ----------
const ach = (id, url, info) => ({ id, url, evidencia: 'ev', ...(info && { info }) });
const varr = (id, sistemaId, nome, inicio, fim, achados, extra = {}) => ({ id, sistema: nome, sistemaId, alvo: 'https://alvo/' + sistemaId, usuarioId: 'u-admin', inicio, fim, situacao: 'concluída', achados, logado: false, ...extra });
const nuclei = { sev: 'alta', titulo: 'Nuclei "x" <y>', risco: 'r', correcao: 'c', tags: ['cve', 'xss'], cwes: [79] };
const compo = { sev: 'média', titulo: 'jQuery 1.0', risco: 'r', correcao: 'c', cwes: [] };
const varreduras = [
  varr('va1', 's1', 'Loja', '2026-11-01T10:00:00.000Z', '2026-11-01T10:20:00.000Z', [ach('sqli', '/a'), ach('sem_csp', '/'), ach('cors_aberto', '/api')]),
  varr('va2', 's1', 'Loja', '2026-12-01T10:00:00.000Z', '2026-12-01T11:00:00.000Z', [ach('sem_csp', '/'), ach('cors_aberto', '/api'), ach('sqli', 'GET https://loja/busca  ·  parâmetro "q"'),
    ach('sqli', '/b'), ach('nuclei:abc', '/n', nuclei), ach('componente:jquery', '/js/jquery.js', compo), ach('tls_expirando', '/'), ach('desconhecida', '/z')]),
  varr('va3', 's1', 'Loja', '2026-12-09T10:00:00.000Z', '2026-12-09T10:01:00.000Z', [], { situacao: 'falhou', erro: 'Erro' }),
  varr('vb1', 's2', 'Portal & cia', '2026-12-05T10:00:00.000Z', '2026-12-05T10:10:00.000Z', [ach('sem_hsts', '/'), ach('cookie_sem_secure', '=x')]),
  varr('vc1', 's4', 'API', '2026-12-08T10:00:00.000Z', '2026-12-08T10:10:00.000Z', [], { situacao: 'cancelada' }),
  varr('vd1', 's5', 'Álvaro', '2026-12-02T10:00:00.000Z', '2026-12-02T10:10:00.000Z', [ach('desconhecida', '/z')]),
  varr('ve1', 's6', 'Vazio', '2026-12-03T10:00:00.000Z', '2026-12-03T10:10:00.000Z', []),
];
const base = { obs: '', responsavel: null, inseguro: false, login: null, login2: null, agenda: null, bloqueio: null, manutencao: null, openapi: null, navegador: false };
const sistemas = [
  { ...base, id: 's1', nome: 'Loja', url: 'https://loja.exemplo/portal', obs: 'Evitar <18h>', inseguro: true, perfil: 'rapida', openapi: 'https://loja/api.json', navegador: true,
    responsavel: { nome: 'Carla', emails: ['carla@x', 'c2@x'], ultimo: { em: atras(0, 3), ok: false, detalhe: 'SMTP <recusou>' } },
    login: { url: 'https://loja/login', usuario: 'teste"1', senha: 'cifrada', totp: 'cifrado', navegador: true }, login2: { usuario: 'comum', senha: 'cifrada' },
    agenda: { freq: 'semanal', hora: '03:30', dia: 1, max: 50, post: true, desde: '2026-11-01T10:00:00.000Z', ultima: '2026-12-07T06:30:00.000Z' },
    bloqueio: { de: '22:00', ate: '06:00' }, manutencao: { de: '2026-12-09T14:00:00.000Z', ate: '2026-12-09T18:00:00.000Z', motivo: 'troca de "servidor"' }, criadoPor: 'u-admin', criadoEm: '2026-01-15T12:00:00.000Z' },
  { ...base, id: 's2', nome: 'Portal & cia', url: 'http://portal', responsavel: { nome: '', emails: ['dev@x', 'b@y'], ultimo: { em: atras(2), ok: true } },
    agenda: { freq: 'mensal', hora: '23:15', dia: 31, max: 0, post: false, desde: '2026-11-01T10:00:00.000Z' }, manutencao: { de: '2026-12-20T10:00:00.000Z', ate: '2026-12-21T10:00:00.000Z' }, criadoPor: 'u-sumiu' },
  { ...base, id: 's3', nome: 'Intranet', url: 'https://intra', manutencao: { de: '2026-12-01T10:00:00.000Z', ate: '2026-12-02T10:00:00.000Z', motivo: 'velha' }, agenda: { freq: 'diaria', hora: '00:00', max: 50, post: false, desde: '2026-12-09T02:59:00.000Z' } },
  { ...base, id: 's4', nome: 'API', url: 'https://api', responsavel: { nome: '', emails: [] } },
  { ...base, id: 's5', nome: 'Álvaro', url: 'https://alv', agenda: { freq: 'mensal', hora: '12:00', dia: 5, max: 10, post: false, desde: '2026-12-05T15:00:00.000Z' } },
  { ...base, id: 's6', nome: 'Vazio', url: 'https://vazio' },
];
const du = { ativo: true, segredo: 'x' };
const usuario = (id, nome, login, papel, extra = {}) => ({ id, nome, login, papel, ativo: true, trocarSenha: false, sal: '', hash: '', ...extra });
const usuarios = [
  usuario('u-admin', 'Ana Maria de Souza', 'ana', 'admin', { notasVistas: COMMIT, duasEtapas: du, email: 'ana@x', ultimoAcesso: atras(0, 1), criadoEm: atras(400) }),
  usuario('u-b', '  bruno <script> ', 'bruno', 'analista', { ultimoAcesso: atras(90), criadoEm: atras(300) }),
  usuario('u-c', 'Caio', 'caio', 'admin', { trocarSenha: true, senhaProvisoriaEm: atras(10), criadoEm: atras(30) }),
  usuario('u-d', 'Débora', 'debora', 'analista', { trocarSenha: true, criadoEm: atras(2) }),
  usuario('u-e', 'Élio', 'elio', 'analista', { ativo: false, ultimoAcesso: atras(100), email: 'elio@x' }),
  usuario('u-f', 'Fábio', 'fabio', 'admin', { duasEtapas: du, criadoEm: atras(1) }),
  usuario('u-g', 'zeca', 'zeca', 'analista'),
  usuario('u-h', 'Álvaro', 'alvaro', 'analista', { ultimoAcesso: atras(200), email: 'al@x', duasEtapas: { ativo: false, segredo: '' } }),
  usuario('u-i', 'Ivo', 'ivo', 'analista', { ultimoAcesso: atras(61) }),
  usuario('u-j', 'Jo', 'jo', 'admin', { ultimoAcesso: atras(70), trocarSenha: false }),
  usuario('u-k', 'Kátia', 'katia', 'analista', { ativo: false, trocarSenha: true, criadoEm: atras(50) }),
];
const tratamentos = {
  s1: { cors_aberto: { estado: 'falso_positivo', nota: 'ok', por: 'u-admin', nome: 'Ana', em: '2026-12-01T00:00:00.000Z' },
    sem_csp: { estado: 'em_correcao', nota: '=cmd|"x"', por: 'u-admin', nome: 'Ana', em: '2026-12-01T00:00:00.000Z', chamado: { tipo: 'jira', chave: 'SEG-1', url: 'https://jira/SEG-1' } },
    tls_expirando: { estado: 'risco_aceito', nota: '', por: 'u-admin', nome: 'Ana', em: '2026-12-01T00:00:00.000Z', chamado: { tipo: 'glpi', chave: '42' } } },
};
const preferencias = { empresa: 'Empresa & Filhos <Ltda>', fuso: 'America/Sao_Paulo', prazos: { 'crítica': 7, 'alta': 20, 'média': 90, 'baixa': 180 } };

async function gravarDados(pasta) {
  await rm(pasta, { recursive: true, force: true });
  await mkdir(join(pasta, 'varreduras'), { recursive: true });
  const g = (n, v) => writeFile(join(pasta, n), JSON.stringify(v, null, 1));
  await g('usuarios.json', usuarios); await g('sistemas.json', sistemas); await g('tratamentos.json', tratamentos); await g('preferencias.json', preferencias);
  for (const v of varreduras) await g(join('varreduras', v.id + '.json'), v);
}
const tmp = await mkdtemp(join(tmpdir(), 'sonda-telas-c-'));
const dir = join(tmp, 'dados');
await gravarDados(dir);
await gravarDados(new URL('dados-c', raiz).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
process.argv.push('--dados', dir);

const A = await import('../app/atualizacao.js');
Object.assign(A.versaoAtual, { commit: COMMIT, numero: '1.45.0', data: '2026-12-01T01:30:00Z' });
await writeFile(join(dir, 'versao-ativa.json'), JSON.stringify({ commit: COMMIT, anterior: '0000000' }));
const NOTAS = [{ titulo: 'Nota <c>', itens: ['a & b'] }];
await writeFile(join(dir, `notas-${COMMIT}.json`), JSON.stringify(NOTAS));
await A.carregarNotas();
const db = await import('../app/banco.js');
const P = await import('../app/paginas.js');
const lista = [...db.varreduras.values()].sort((a, b) => a.id < b.id ? -1 : 1);
const U = id => db.usuarios.find(u => u.id === id);
const S = id => db.sistemas.find(s => s.id === id);
const prefs0 = JSON.parse(JSON.stringify(db.preferencias));
// Troca as preferências e devolve a cópia que vai para o teste em Go.
const usarPrefs = (extra = {}) => { for (const k of Object.keys(db.preferencias)) delete db.preferencias[k]; Object.assign(db.preferencias, JSON.parse(JSON.stringify(prefs0)), extra); return JSON.parse(JSON.stringify(db.preferencias)); };
// Contexto: { u: id, ... } no JSON; o objeto de verdade para o JavaScript.
const ctx = k => ({ csrf: 'tok', ...k, u: U(k.u || 'u-admin') });

const r = { agora: iso(AGORA), commit: COMMIT, notas: NOTAS, servidorTZ: process.env.TZ, fusoServidor: db.FUSO_SERVIDOR };

// ---------- Sistemas ----------
const nomes = Object.fromEntries(db.usuarios.map(u => [u.id, u.nome]));
r.sistemas = [
  { prefs: usarPrefs(), c: { aviso: 'Salvo <ok>', erro: 'Deu "erro"' }, ids: db.sistemas.map(s => s.id) },
  { prefs: usarPrefs(), c: {}, ids: [] },
].map(k => ({ ...k, nomes, html: P.telaSistemas(ctx(k.c), k.ids.map(S), nomes, lista) }));

const rascunho = { nome: 'Novo <x>', url: 'https://novo', obs: 'o', responsavel: { nome: 'R', emails: ['r@x'] }, login: { url: 'https://novo/l', usuario: 'u' }, agenda: { freq: '', hora: '05:00', max: 10, post: true }, perfil: 'completa', bloqueio: { de: '08:00', ate: '' } };
const casosForm = [
  { prefs: usarPrefs(), c: { navegadorServidor: 'C:\\Edge <msedge.exe>' }, id: null },
  { prefs: usarPrefs({ avisos: { email: { ativo: true } } }), c: { aviso: 'ok' }, id: 's1' },
  { prefs: usarPrefs({ avisos: { email: { ativo: true } } }), c: {}, id: 's2' },
  { prefs: usarPrefs({ avisos: { email: { ativo: false } } }), c: {}, id: 's3' },
  { prefs: usarPrefs({ avisos: { email: { ativo: true } } }), c: {}, id: 's4' },
  { prefs: usarPrefs(), c: {}, id: 's5' },
  { prefs: usarPrefs(), c: { erro: 'Endereço <inválido>' }, rascunho },
];
r.sistemaForm = casosForm.map(k => { usarPrefs(k.prefs); return { ...k, html: P.telaSistemaForm(ctx(k.c), k.rascunho || (k.id ? S(k.id) : undefined)) }; });

// ---------- Usuários ----------
const casosUsu = [
  { prefs: usarPrefs(), c: {}, ids: db.usuarios.map(u => u.id), senhaNova: null },
  { prefs: usarPrefs({ exigirDuasEtapas: true, sso: { ativo: true } }), c: { erro: 'Usuário <já> existe', nome: 'N "x"', login: 'n.x', papel: 'admin', email: 'n@x' }, ids: ['u-admin'], senhaNova: { login: 'novo', senha: 'Ab<1>&"' } },
  { prefs: usarPrefs({ sso: { ativo: false } }), c: { aviso: 'Pronto' }, ids: ['u-admin', 'u-b', 'u-c', 'u-f'], senhaNova: null },
];
r.usuarios = casosUsu.map(k => { usarPrefs(k.prefs); return { ...k, html: P.telaUsuarios(ctx(k.c), k.ids.map(U), k.senhaNova || undefined) }; });

// ---------- Auditoria ----------
const ACOES = ['login', 'login_falhou', 'sair', 'varredura_iniciada', 'sistema_add', 'config_alterada', 'aviso_falhou', 'acao_desconhecida', 'link_aberto', 'duas_etapas_desligada'];
const QUEM = ['ana', 'bruno', '', 'fantasma', 'caio'];
const DETALHES = ['', 'Loja', '=SOMA(1;2)', 'texto "aspas" <b>', '+55 11', 'Login recusado de novo'];
const registros = [];
for (let i = 0; i < 260; i++) {
  registros.push({ em: iso(AGORA - i * 41 * 60000 - (i % 7) * 1000), usuario: QUEM[i % 5], acao: ACOES[(i * 3) % ACOES.length], detalhe: DETALHES[i % 6], ip: i % 11 === 0 ? '' : `10.0.0.${i % 4}` });
}
// Entradas de IP novo (a mais nova primeiro) e uma antiga de cada um.
registros.splice(1, 0, { em: atras(0, 0.5), usuario: 'ana', acao: 'login', detalhe: '', ip: '200.1.2.3' }, { em: atras(0, 0.6), usuario: 'bruno', acao: 'login', detalhe: '', ip: '200.9.9.9' }, { em: atras(0, 0.7), usuario: 'caio', acao: 'login', detalhe: '', ip: '200.7.7.7' });
registros.splice(60, 0, { em: atras(1, 18), usuario: 'ana', acao: 'sistema_add', detalhe: "Sistema a b&c~*'é x", ip: '10.0.0.1' });
registros.push({ em: atras(30), usuario: 'ana', acao: 'login', detalhe: '', ip: '10.9.9.9' }, { em: atras(30), usuario: 'caio', acao: 'login', detalhe: '', ip: '10.9.9.8' });
const f = (x = {}) => ({ busca: '', pessoa: '', acao: '', periodo: '', pagina: '', ...x });
const IGS = [null, { ok: false, problema: 'O registro nº 5 foi <alterado>.', em: '2026-12-01T10:00:00.000Z', total: 4, antigos: 0, desde: '2026-11-01T10:00:00.000Z', ultimo: { n: 4, h: 'aa' } },
  { ok: false, problema: 'A linha 3 foi estragada.', em: null, total: 0, antigos: 2, desde: null, ultimo: null },
  { ok: true, problema: null, em: null, total: 12345, antigos: 1500, desde: '2026-11-01T10:00:00.000Z', ultimo: { n: 12345, h: 'abcdef0123456789abcdef' } },
  { ok: true, problema: null, em: null, total: 7, antigos: 0, desde: '2026-12-01T10:00:00.000Z', ultimo: { n: 7, h: 'x<y' } },
  { ok: true, problema: null, em: null, total: 0, antigos: 3, desde: null, ultimo: null }];
const FILTROS = [f(), f({ pagina: '2' }), f({ pagina: '3' }), f({ pagina: '99' }), f({ pagina: '0' }), f({ busca: 'login recusado', periodo: '24h' }), f({ pessoa: 'fantasma', acao: 'risco' }),
  f({ acao: 'acessos', periodo: '7d', busca: '10.0.0.2' }), f({ busca: 'nada-disso' }), f({ busca: ' a b&c~*\'é ', periodo: '30d', pagina: '2' }), f({ pessoa: 'ana', periodo: '90d' }),
  f({ acao: 'constructor' }), f({ busca: 'Entrou', acao: 'configuracoes' }), f({ pessoa: 'bruno', acao: 'varreduras', pagina: '1' })];
const usuariosAud = db.usuarios;
r.registros = registros;
r.auditoria = FILTROS.map((filtro, i) => ({ filtro, ig: IGS[i % IGS.length], c: i === 1 ? { aviso: 'Oi' } : {},
  html: P.telaAuditoria(ctx(i === 1 ? { aviso: 'Oi' } : {}), registros, { filtro, usuarios: usuariosAud, integridade: IGS[i % IGS.length] }),
  filtrados: P.filtrarAuditoria(registros, filtro, usuariosAud).length, resumo: P.resumoFiltroAuditoria(filtro, usuariosAud),
  csv: P.auditoriaCsv(P.filtrarAuditoria(registros, filtro, usuariosAud), usuariosAud) }));
r.auditoriaVazia = P.telaAuditoria(ctx({}), [], { filtro: f(), usuarios: usuariosAud, integridade: null });
r.auditoriaVaziaFiltro = P.telaAuditoria(ctx({}), [], { filtro: f({ periodo: '7d' }), usuarios: usuariosAud, integridade: null });

// ---------- Planilha das falhas ----------
usarPrefs();
const FF = [
  { filtro: { sistema: '', gravidade: 'baixa', situacao: '' }, base: '' },
  { filtro: { sistema: '', gravidade: 'baixa', situacao: 'todas' }, base: 'https://sonda.x' },
  { filtro: { sistema: '', gravidade: 'alta', situacao: '' }, base: '' },
  { filtro: { sistema: 's2', gravidade: '', situacao: 'todas' }, base: '' },
  { filtro: { sistema: 'nenhum', gravidade: 'baixa', situacao: '' }, base: '' },
  { filtro: { sistema: '', gravidade: 'baixa', situacao: '' }, base: 'https://s', varredura: 'va1' },
  { filtro: { sistema: '', gravidade: 'crítica', situacao: 'todas' }, base: '', varredura: 'va3' },
];
r.falhasCsv = FF.map(k => ({ ...k, csv: P.falhasCsv({ sistemas: db.sistemas, lista, base: k.base, varredura: k.varredura ? db.varreduras.get(k.varredura) : null, filtro: k.filtro }) }));

// ---------- Configurações ----------
const integ = [{ id: 'i1', nome: 'a', hash: 'h', criadoEm: atras(3), por: 'ana' }, { id: 'i2', nome: 'b', hash: 'h', criadoEm: atras(3), por: 'ana' }];
const casosConf = [
  { prefs: usarPrefs({ integracoes: integ, backup: { ativo: true, hora: '03:00', manter: 7, senha: 'c', ultimo: { em: atras(1), ok: true, nome: 'n', tamanho: 10 } }, retencao: { meses: 12, ultima: atras(0, 2) } }),
    c: {}, resumo: { usuarios: 3, https: true, porta: 8443, avisos: ['e-mail', 'Teams'], chamados: 'jira' } },
  { prefs: usarPrefs({ prazos: { ...db.PRAZOS_PADRAO }, exigirDuasEtapas: true, integracoes: [integ[0]], backup: { ativo: true, hora: '04:00', ultimo: { em: atras(1), ok: false, detalhe: 'x' } }, retencao: { meses: 6 } }),
    c: { u: 'u-b', erro: 'Escolha <um> fuso', form: { empresa: 'Nova & cia', fuso: '', exigirDuasEtapas: '1', retencao: '', 'prazo-critica': '3', 'prazo-alta': 'x<', 'prazo-media': '', 'prazo-baixa': '9' } },
    resumo: { https: false, avisos: [], chamados: 'outro' } },
  { prefs: usarPrefs({ backup: { ativo: false, hora: '03:00' } }), c: { aviso: 'Configurações salvas.', form: { fuso: 'Europe/Lisbon', retencao: '36' } }, resumo: { usuarios: 1, https: true, porta: 0, avisos: ['Telegram'], chamados: 'glpi' } },
  { prefs: usarPrefs(), c: { form: { fuso: 'UTC' } }, resumo: { usuarios: 0, https: true, avisos: [] } },
];
r.configuracoes = casosConf.map(k => { usarPrefs(k.prefs); return { ...k, html: P.telaConfiguracoes(ctx(k.c), k.resumo) }; });

// ---------- Backup ----------
usarPrefs();
const guardados = [0, 1, 511, 512, 1535, 1048575, 1048576, 1310720, 1153434, 1101005, 500000000].map((t, i) => ({ nome: `sonda-2026-12-0${i % 9 + 1}-0300.sonda-backup`, tamanho: t, em: atras(i, 1) }));
const casosBk = [
  { c: {}, o: { b: {}, guardados: [], pasta: 'C:\\dados\\backups', antes: 'C:\\dados\\antes', inicializador: false, rodando: 0, minimo: 12 } },
  { c: { alvo: 'baixar', erro: 'Senha <errada>', aviso: 'Feito' }, o: { b: { ativo: true, hora: '03:00', manter: 5, senha: 'c', desde: '2026-12-01T10:00:00.000Z', ultimaTentativa: '2026-12-09T06:00:00.000Z', ultimo: { em: atras(0, 9), ok: true, nome: 'n', tamanho: 1572864 } }, guardados, pasta: '/d/b', antes: '/d/a', inicializador: true, rodando: 2, minimo: 12 } },
  { c: { alvo: 'automatico', erro: 'Hora <ruim>', form: { ativo: '', hora: '25:00', manter: '9"' } }, o: { b: { ativo: true, hora: '03:00', senha: 'c', desde: '2026-12-01T10:00:00.000Z', ultimo: { em: atras(1), ok: false, detalhe: 'Disco <cheio>' } }, guardados: guardados.slice(0, 2), pasta: 'p', antes: 'a', inicializador: true, rodando: 1, minimo: 16 } },
  { c: { erro: 'Geral' }, o: { b: { ativo: true, hora: '22:45', desde: '2026-12-09T10:00:00.000Z' }, guardados: [], pasta: 'p', antes: 'a', inicializador: true, rodando: 0, minimo: 12 } },
  { c: { alvo: 'restaurar', erro: 'Arquivo inválido' }, o: { b: { ativo: false, hora: '03:00', manter: 3, senha: 'c' }, guardados: [], pasta: 'p', antes: 'a', inicializador: true, rodando: 0, minimo: 12 } },
  { c: { alvo: 'automatico', form: { ativo: '1', hora: '01:00', manter: '' } }, o: { b: { ativo: true, hora: '05:00', ultimaTentativa: '2026-12-09T08:05:00.000Z', ultimo: { em: atras(0, 7), ok: true, tamanho: 2048 } }, guardados: [], pasta: 'p', antes: 'a', inicializador: true, rodando: 0, minimo: 12 } },
];
r.backup = casosBk.map(k => ({ ...k, html: P.telaBackup(ctx(k.c), k.o) }));
r.restaurando = [{ criadoEm: '2026-12-01T10:00:00.000Z', empresa: 'A & B', usuarios: 1, varreduras: 3 }, { criadoEm: '2026-12-08T23:30:00.000Z', empresa: '', usuarios: 4, varreduras: 1 }].map(x => ({ r: x, html: P.telaRestaurando(x) }));

await writeFile(new URL('referencia-c.json', raiz), JSON.stringify(r, null, 1) + '\n');
await rm(tmp, { recursive: true, force: true });
console.log('ok: referência gravada em internal/telas/testdata/ (dados-c e referencia-c.json)');
process.exit(0);
