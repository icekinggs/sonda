// Gera a referência do relatório, da impressão e do mapa de conformidade (app/paginas.js, "07 Relatório · 08 Impressão")
// para os testes da versão em Go (internal/telas/b_test.go). Os dados de exemplo vão junto, em internal/telas/testdata/referencia-b.json.
// Uso: node ferramentas/gerar-referencia-telas-b.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const AGORA = Date.parse('2026-12-09T15:00:00.000Z');
Date.now = () => AGORA;
const raiz = new URL('../internal/telas/testdata/', import.meta.url);
const COMMIT = 'abcdef1234567890abcdef1234567890abcdef12';

// ---------- Dados de exemplo ----------
const ach = (id, url, extra = {}) => ({ id, url, evidencia: 'ev de ' + id, ...extra });
const varr = (id, sistemaId, inicio, fim, achados, extra = {}) => ({ id, sistema: sistemaId ? { s1: 'Loja', s2: 'Portal & cia' }[sistemaId] : '', sistemaId, alvo: 'https://' + (sistemaId || 'avulso') + '.exemplo/app', usuarioId: 'u-admin', inicio, ...(fim && { fim }), situacao: 'concluída', achados, logado: false, ...extra });
const jquery = { sev: 'média', titulo: 'jQuery 1.12.4 <desatualizado>', risco: 'Falhas conhecidas & públicas.', correcao: 'Atualizar.',
  cves: [{ id: 'cve-2020-11022', sev: 'média', resumo: 'XSS em htmlPrefilter', cvss: 6.1 }, { id: 'CVE-2019-11358', sev: 'média', cvss: '6.1' }, { id: 'CVE-2015-9251', sev: 'alta', resumo: 'XSS <ajax>', cvss: 6.1 }, { id: 'CVE-2012-6708', cvss: 0 }] };
const bootstrap = { sev: 'baixa', titulo: 'Bootstrap 3.3.7', risco: 'r', correcao: 'c' };
const log4 = { sev: 'crítica', titulo: 'Log4Shell', risco: 'Execução remota.', correcao: 'Atualizar o Log4j.', tags: ['cve', 'rce'], cves: [{ id: 'CVE-2021-44228', sev: 'crítica', cvss: 10, resumo: 'RCE "JNDI"' }], cwes: [502, 917] };
const painel = { sev: 'baixa', titulo: 'Painel exposto', risco: 'r', correcao: 'c', tags: 'panel,exposure' };
const estranho = { sev: 'média', titulo: 'Coisa estranha', risco: 'r', correcao: 'c', tags: ['zzz'] };
const principais = [
  ach('sqli', 'GET https://loja.exemplo/busca  ·  parâmetro "q"', { evidencia: "erro SQL: syntax near '<x>'" }), ach('sqli', 'POST https://loja.exemplo/login  ·  parâmetro "user"'), ach('sqli', 'https://loja.exemplo/c', { evidencia: '' }),
  ach('sqli', 'https://loja.exemplo/d'), ach('sqli', 'https://loja.exemplo/e'),
  ach('segredo_exposto', 'https://loja.exemplo/.env'), ach('xss_refletido', 'https://loja.exemplo/busca'), ach('cors_aberto', 'https://loja.exemplo/api'),
  ach('sem_csp', 'https://loja.exemplo/'), ach('tls_antigo', 'https://loja.exemplo/'),
  ach('componente:jquery@1.12.4', 'https://loja.exemplo/js/jquery.js', { info: jquery, evidencia: 'Versão 1.12.4\nCVE-2020-23064 (alta): outro resumo\nveja CVE-2021-0001 e cve-2020-11022' }),
  ach('componente:bootstrap@3', 'https://loja.exemplo/js/bs.js', { info: bootstrap, evidencia: 'CVE-2019-8331 (média): XSS no tooltip' }),
  ach('nuclei:CVE-2021-44228', 'https://loja.exemplo/api', { info: log4 }), ach('nuclei:painel-x', 'https://loja.exemplo/admin', { info: painel }),
  ach('nuclei:estranho', 'https://loja.exemplo/z', { info: estranho }), ach('ssrf', 'GET https://loja.exemplo/proxy  ·  parâmetro "url"'),
  ach('sem_hsts', 'https://loja.exemplo/'), ach('cookie_sem_secure', '', { evidencia: '', apagado: true }), ach('desconhecida', 'https://loja.exemplo/q'), ach('api_doc_exposta', 'https://loja.exemplo/docs'),
];
const varreduras = [
  varr('a1', 's1', '2026-09-01T10:00:00.000Z', '2026-09-01T10:20:00.000Z', [ach('sqli', '/a'), ach('sem_csp', '/'), ach('xss_refletido', '/b'), ach('sem_referrer', '/'), ach('versao_exposta', '/'), ach('cors_aberto', '/api')], { paginas: 12, parametros: 3 }),
  varr('a2', 's1', '2026-11-15T10:00:00.000Z', '2026-11-15T11:42:00.000Z', principais, {
    logado: true, sessao: { ok: true, detalhe: 'Entrou como teste' }, sessao2: { ok: true, detalhe: 'Entrou como comum!' }, usouNuclei: true, paginas: 42, parametros: 17, perfil: 'completa',
    api: { ok: true, detalhe: '3 rotas lidas de https://x/openapi.json' }, navegador: { ok: false, detalhe: 'Chromium <não achado>' },
    retestes: { sqli: { em: '2026-12-01T13:00:00.000Z', por: 'ana', nome: 'Ana <A>', continua: true, locais: 2 }, xss_refletido: { em: '2026-12-02T13:00:00.000Z', por: 'ana', nome: 'Ana', continua: false, locais: 0 },
      ssrf: { em: '2026-12-03T13:00:00.000Z', por: 'ana', nome: 'Ana', erro: 'passou de 2,5 minutos' }, cors_aberto: { em: '2026-12-03T13:00:00.000Z', por: 'ana', nome: 'Ana', continua: false, locais: 0 } },
  }),
  varr('a3', 's1', '2026-12-09T09:00:00.000Z', '2026-12-09T09:05:00.000Z', [ach('sqli', '/x'), ach('sem_csp', '/')], { situacao: 'cancelada', motivo: 'horario', logado: true, sessao: { ok: false, detalhe: 'Senha errada' }, sessao2: { ok: false, detalhe: 'sem <conta>' }, paginas: 3, parametros: 0, usouNuclei: false }),
  varr('a4', 's1', '2026-12-09T10:00:00.000Z', undefined, [ach('sem_csp', '/'), ach('ssti', '/t')], { situacao: 'interrompida', paginas: 5, parametros: 1 }),
  varr('a5', 's1', '2026-12-09T11:00:00.000Z', '2026-12-09T11:01:00.000Z', [], { situacao: 'falhou', erro: 'conexão <recusada> & "fim"' }),
  varr('a6', 's1', '2026-12-09T11:30:00.000Z', '2026-12-09T11:31:00.000Z', [], { situacao: 'falhou', paginas: 0 }),
  varr('a7', 's1', '2026-08-01T10:00:00.000Z', '2026-08-01T10:10:00.000Z', [ach('sqli', '', { evidencia: '', apagado: true }), ach('sem_csp', '', { evidencia: '', apagado: true })], { enxugada: '2026-11-01T03:00:00.000Z', paginas: 9, parametros: 2 }),
  varr('a8', 's1', '2026-07-01T10:00:00.000Z', '2026-07-01T10:00:30.000Z', [], { paginas: 0, parametros: 0 }),
  varr('b1', 's2', '2026-11-25T10:00:00.000Z', '2026-11-25T10:10:00.000Z', [ach('tls_antigo', '/')], { paginas: 4, parametros: 0 }),
  varr('b2', 's2', '2026-12-05T10:00:00.000Z', '2026-12-05T10:10:00.000Z', [], { paginas: 10, parametros: 1 }),
  varr('b3', 's2', '2026-12-07T10:00:00.000Z', '2026-12-07T10:03:00.000Z', [ach('sem_hsts', '/')], { situacao: 'cancelada', motivo: 'manutencao', paginas: 1 }),
  varr('b4', 's2', '2026-12-06T10:00:00.000Z', '2026-12-06T10:10:00.000Z', [], { perfil: 'rapida', logado: true, sessao: { ok: false, detalhe: 'Login não respondeu.' } }),
  varr('b5', 's2', '2026-12-04T10:00:00.000Z', undefined, [ach('sem_hsts', '/')], { situacao: 'cancelada' }),
  varr('c1', undefined, '2026-12-08T10:00:00.000Z', '2026-12-08T10:30:00.000Z', [ach('sqli', '/q'), ach('nuclei:estranho', '/z', { info: estranho }), ach('desconhecida', '/d'), ach('sem_csp', '/')], { logado: true, usouNuclei: false, perfil: 'inexistente', paginas: 7, parametros: 0 }),
];
const sistemas = [
  { id: 's1', nome: 'Loja', url: 'https://loja.exemplo', obs: '', responsavel: null, inseguro: false, login: { url: 'https://loja.exemplo/login', usuario: 'teste<1>', senha: '' }, login2: null, agenda: null, bloqueio: null, manutencao: null, openapi: null, navegador: false },
  { id: 's2', nome: 'Portal & cia', url: 'https://portal.exemplo', obs: '', responsavel: null, inseguro: false, login: null, login2: null, agenda: null, bloqueio: null, manutencao: null, openapi: null, navegador: false },
];
const usuarios = [
  { id: 'u-admin', nome: 'Ana Maria', login: 'ana', papel: 'admin', ativo: true, trocarSenha: false, notasVistas: COMMIT, sal: '', hash: '' },
  { id: 'u-analista', nome: 'Bruno', login: 'bruno', papel: 'analista', ativo: true, trocarSenha: false, notasVistas: COMMIT, sal: '', hash: '' },
];
const em = '2026-12-01T00:00:00.000Z';
const tratamentos = {
  s1: {
    cors_aberto: { estado: 'falso_positivo', nota: 'é proposital <sim>', por: 'u-admin', nome: 'Ana', em },
    sem_csp: { estado: 'em_correcao', nota: 'x', por: 'u-admin', nome: 'Ana', em, chamado: { tipo: 'jira', chave: 'SEG-12', url: 'https://jira.exemplo/browse/SEG-12?a=1&b=2' } },
    tls_antigo: { estado: 'risco_aceito', nota: '', por: 'ana', nome: '', em },
    'componente:jquery@1.12.4': { estado: 'em_correcao', nota: '', por: 'ana', nome: 'Ana', em, chamado: { tipo: 'outro', chave: 'CH-9' } },
    sem_hsts: { estado: 'aberta', nota: 'voltou', por: 'ana', nome: 'Ana', em },
  },
  s2: { tls_antigo: { estado: 'risco_aceito', nota: 'legado', por: 'u-admin', nome: 'Ana', em } },
};
const preferencias = { empresa: 'Empresa & Filhos <Ltda>', fuso: 'America/Sao_Paulo', prazos: { 'crítica': 7, 'alta': 20, 'média': 90, 'baixa': 180 }, chamados: { tipo: 'glpi', url: 'https://glpi', projeto: '', tipoItem: '', usuario: '', token: '', inseguro: false } };

const tmp = await mkdtemp(join(tmpdir(), 'sonda-telas-b-'));
const dir = join(tmp, 'dados');
await mkdir(join(dir, 'varreduras'), { recursive: true });
const g = (n, v) => writeFile(join(dir, n), JSON.stringify(v, null, 1));
await g('usuarios.json', usuarios); await g('sistemas.json', sistemas); await g('tratamentos.json', tratamentos); await g('preferencias.json', preferencias);
for (const v of varreduras) await g(join('varreduras', v.id + '.json'), v);
process.argv.push('--dados', dir);

const A = await import('../app/atualizacao.js');
Object.assign(A.versaoAtual, { commit: COMMIT, numero: '1.45.0', data: '2026-12-01T01:30:00Z' });
const db = await import('../app/banco.js');
const P = await import('../app/paginas.js');
const V = id => db.varreduras.get(id);
const S = id => db.sistemas.find(s => s.id === id) || null;
const U = id => db.usuarios.find(u => u.id === id);

// ---------- Saídas ----------
const r = { dados: { usuarios, sistemas, tratamentos, preferencias, varreduras }, nomesChamado: P.NOMES_CHAMADO };
const links = [
  { id: 'l1', hash: 'h', varreduraId: 'a2', expira: '2027-06-01T12:00:00.000Z', semEvidencia: false, por: 'ana', criadoEm: em, acessos: 3, ultimoAcesso: '2026-12-08T10:00:00.000Z' },
  { id: 'l2', hash: 'h', varreduraId: 'a2', expira: '2027-07-01T18:30:00.000Z', semEvidencia: true, por: 'ana', criadoEm: em, acessos: 1, ultimoAcesso: '2026-12-09T14:00:00.000Z' },
  { id: 'l3', hash: 'h', varreduraId: 'a2', expira: '2027-08-01T12:00:00.000Z', semEvidencia: true, por: 'ana', criadoEm: em },
  { id: 'l4', hash: 'h', varreduraId: 'a2', expira: '2026-01-01T12:00:00.000Z', semEvidencia: false, por: 'ana', criadoEm: em, acessos: 9 },
];
// Cada caso: varredura, usuário, anterior, sistema, links e o que muda no contexto ou nas preferências.
const CASOS = [
  { v: 'a2', u: 'u-admin', anterior: 'a1', sistema: 's1', links, linkNovo: 'https://sonda/r/tok<1>', aviso: 'Salvo <ok>' },
  { v: 'a2', u: 'u-analista', anterior: 'a1', sistema: 's1', erro: 'Escreva o "motivo"' },
  { v: 'a2', u: 'u-admin', anterior: 'a1', sistema: 's1', semChamados: true },
  { v: 'a2', u: 'u-admin', semEmpresa: true },
  { v: 'a1', u: 'u-admin', sistema: 's1' },
  { v: 'a3', u: 'u-admin', anterior: 'a2', sistema: 's1' },
  { v: 'a3', u: 'u-analista', anterior: 'a2', sistema: 's1' },
  { v: 'a4', u: 'u-analista', anterior: 'a2', sistema: 's1' },
  { v: 'a5', u: 'u-admin', anterior: 'a2', sistema: 's1' },
  { v: 'a6', u: 'u-admin', sistema: 's1' },
  { v: 'a7', u: 'u-admin', sistema: 's1' },
  { v: 'a8', u: 'u-admin', sistema: 's1' },
  { v: 'b1', u: 'u-admin', sistema: 's2' },
  { v: 'b2', u: 'u-admin', anterior: 'b1', sistema: 's2', links },
  { v: 'b3', u: 'u-admin', anterior: 'b2', sistema: 's2' },
  { v: 'b4', u: 'u-admin', anterior: 'b2', sistema: 's2' },
  { v: 'b5', u: 'u-analista', sistema: 's2' },
  { v: 'c1', u: 'u-admin' },
];
const opcoes = k => ({ anterior: k.anterior ? V(k.anterior) : null, sistema: k.sistema ? S(k.sistema) : null, links: k.links || [] });
const comPreferencias = (k, f) => {
  const antes = { chamados: db.preferencias.chamados, empresa: db.preferencias.empresa };
  if (k.semChamados) delete db.preferencias.chamados;
  if (k.semEmpresa) db.preferencias.empresa = '';
  try { return f(); } finally { db.preferencias.chamados = antes.chamados; db.preferencias.empresa = antes.empresa; }
};
const ctx = k => ({ u: U(k.u), csrf: 'tok', aviso: k.aviso, erro: k.erro, linkNovo: k.linkNovo });
const quem = 'Ana <adm>';
r.casos = CASOS.map(k => comPreferencias(k, () => ({ ...k, links: undefined, temLinks: !!k.links,
  relatorio: P.telaRelatorio(ctx(k), V(k.v), quem, opcoes(k)),
  impressao: P.telaImpressao(ctx(k), V(k.v), quem, opcoes(k)),
  conformidade: P.telaConformidade(ctx(k), V(k.v), quem, opcoes(k)),
})));
r.links = links;
r.compartilhados = [links[0], links[1]].map(x => ({ link: x.id, v: 'a2', html: P.telaImpressao({}, V('a2'), '', { sistema: null, anterior: null, compartilhado: x }) }));
r.compartilhados.push(comPreferencias({ semEmpresa: true }, () => ({ link: 'l2', v: 'a1', semEmpresa: true, html: P.telaImpressao({}, V('a1'), '', { sistema: null, anterior: null, compartilhado: links[1] }) })));
const ids = l => l.map(g => g.id);
r.mapas = varreduras.map(v => { const m = P.mapaConformidade(V(v.id)); return { v: v.id, owasp: m.owasp.map(o => ({ k: o.k, situacao: o.situacao, fal: ids(o.fal) })), pci: m.pci.map(x => ({ k: x.k, fal: ids(x.fal) })), dados: ids(m.dados), semClasse: ids(m.semClasse) }; });

await writeFile(new URL('referencia-b.json', raiz), JSON.stringify(r, null, 1) + '\n');
await rm(tmp, { recursive: true, force: true });
console.log('ok: referência gravada em internal/telas/testdata/referencia-b.json');
process.exit(0);
