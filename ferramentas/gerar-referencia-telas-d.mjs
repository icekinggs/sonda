// Gera a referência das telas de avisos, chamados, descoberta, integrações (API e SARIF), atualizações, erros e endereço
// (app/paginas.js, da seção "Avisos" até o fim) para os testes da versão em Go (internal/telas/d_test.go).
// Usa os mesmos dados de exemplo do gerador da base (internal/telas/testdata/dados) e grava internal/telas/testdata/referencia-d.json.
// Uso: node ferramentas/gerar-referencia-telas-d.mjs (depois de node ferramentas/gerar-referencia-telas.mjs, que grava os dados).
import { registerHooks } from 'node:module';
import { mkdtemp, cp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// As notas da versão atual são um "export let": o teste precisa trocá-las.
registerHooks({
  load(url, ctx, next) {
    const r = next(url, ctx);
    return url.endsWith('/app/atualizacao.js') ? { ...r, source: String(r.source) + '\nexport const _mudarNotas = n => { notas = n; };\n' } : r;
  },
});

const AGORA = Date.parse('2026-12-09T15:00:00.000Z');
Date.now = () => AGORA;
const COMMIT = 'abcdef1234567890abcdef1234567890abcdef12';
const raiz = new URL('../internal/telas/testdata/', import.meta.url);

const tmp = await mkdtemp(join(tmpdir(), 'sonda-telas-d-'));
const dir = join(tmp, 'dados');
await cp(fileURLToPath(new URL('dados', raiz)), dir, { recursive: true });
process.argv.push('--dados', dir);

const A = await import('../app/atualizacao.js');
Object.assign(A.versaoAtual, { commit: COMMIT, numero: '1.45.0', data: '2026-12-01T01:30:00Z' });
const db = await import('../app/banco.js');
const P = await import('../app/paginas.js');
Object.assign(db.varreduras.get('v1h'), { situacao: 'rodando', fase: 'Testando parâmetros (14 de 52)' });
const U = id => db.usuarios.find(u => u.id === id);
const ctx = k => ({ u: k.u === undefined ? U('u-admin') : k.u ? U(k.u) : undefined, csrf: 'tok', form: k.form, aviso: k.aviso, erro: k.erro });
const r = {};
const H = (iso = '2026-12-09T14:00:00.000Z') => iso;

// ---------- Avisos ----------
const avCheio = {
  minimo: 'média', manuais: true, atrasadas: false, certificados: false, executivo: true, endereco: 'https://sonda.x',
  email: { ativo: true, servidor: 'smtp.x', porta: 465, seguranca: 'tls', usuario: 'u', senha: 'cif', de: 'a@x', para: 'b@x, c@x', inseguro: true },
  teams: { ativo: true, url: 'cif' }, telegram: { ativo: false, token: 'cif', chat: '-100<1>' }, slack: { ativo: true, url: 'cif' },
  webhook: { ativo: true, url: 'cif', segredo: 'cif' },
  estado: { email: { em: H(), ok: true }, teams: { em: '2026-12-08T10:00:00.000Z', ok: false, detalhe: 'HTTP 400 <x> & "y"' }, telegram: { em: H(), ok: true } },
};
const CASOS_AVISOS = [
  { av: {}, sugestao: '', responsaveis: 0 },
  { av: {}, sugestao: 'https://sug.x', responsaveis: 1 },
  { av: avCheio, sugestao: 'https://sug', responsaveis: 3 },
  { av: { webhook: { ativo: false, url: 'cif' }, atrasadas: true, minimo: 'baixa' }, sugestao: '', responsaveis: 0, aviso: 'Salvo <ok>' },
  { av: avCheio, responsaveis: 1, erro: 'Deu "erro"', form: { minimo: 'baixa', manuais: '1', atrasadas: '', emailAtivo: '1', smtpServidor: 's<x', smtpPorta: '25', smtpSeguranca: 'nenhuma', endereco: 'x"y', teamsAtivo: '', slackAtivo: '1', telegramChat: '@c' } },
  { av: avCheio, responsaveis: 0, form: {} },
];
r.avisos = CASOS_AVISOS.map(k => ({ ...k, html: P.telaAvisos(ctx(k), { av: k.av, sugestao: k.sugestao, responsaveis: k.responsaveis }) }));

// ---------- Chamados ----------
const CASOS_CHAMADOS = [
  { ch: {} },
  { ch: { tipo: 'jira', url: 'https://e.atlassian.net', projeto: 'SEG', tipoItem: 'Bug', usuario: 'a@x', token: 'cif', inseguro: false, auto: { ativo: true, minimo: 'média', comentar: true } } },
  { ch: { tipo: 'glpi', url: 'https://g/apirest.php', projeto: '', tipoItem: '', usuario: '', token: 'cif', appToken: 'cif', inseguro: true } },
  { ch: { tipo: 'azure', url: 'https://dev.azure.com/o', projeto: 'P <1>', token: 'cif', auto: { ativo: false, minimo: 'baixa', comentar: false } }, aviso: 'ok' },
  { ch: { tipo: 'jira', token: 'cif' }, erro: 'Token inválido.', form: { tipo: 'azure', url: 'u<', projeto: 'P', tipoItem: '', usuario: '', inseguro: '1', autoAtivo: '', autoMinimo: 'crítica', autoComentar: '1' } },
  { ch: { tipo: 'jira', token: 'cif' }, form: { url: 'x' } },
];
r.chamados = CASOS_CHAMADOS.map(k => ({ ...k, html: P.telaChamados(ctx(k), { ch: k.ch }) }));

// ---------- Descoberta ----------
const nomes = [
  { nome: 'www.empresa.com.br', ip: '10.0.0.1', primeiro: '2020-01-05' },
  { nome: 'homologacao.empresa.com.br', ip: '10.0.0.2', primeiro: '2024-03-01', atencao: true },
  { nome: 'admin.empresa.com.br', ip: '10.0.0.3', atencao: true, novo: true },
  { nome: 'loja.exemplo', ip: '10.0.0.4', primeiro: '2021-07-07' },
  { nome: 'app-2.empresa.com.br', ip: '10.0.0.5', novo: true },
  { nome: 'app.empresa.com.br', ip: '10.0.0.6' },
  { nome: 'Ábaco.empresa.com.br', ip: '10.0.0.7' },
  { nome: 'velho.empresa.com.br', primeiro: '2018-02-02', tomada: { alvo: 'x.azurewebsites.net', provedor: 'Azure', sev: 'alta', motivo: 'velho aponta para <x>' } },
  { nome: 'antigo.empresa.com.br', primeiro: '2018-02-03' },
  ...['t1', 't2', 't3', 't4', 't5'].map((n, i) => ({ nome: `${n}.empresa.com.br`, ip: `10.0.1.${i}`, tomada: { alvo: 'a', provedor: 'GitHub', sev: 'alta', motivo: `${n} sem dono` } })),
];
const CASOS_DESCOBERTA = [
  { d: {}, sugerido: 'empresa.com.br', cadastrados: [] },
  { d: { dominio: 'e.com', avisar: true }, rodando: { dominio: 'x<y', desde: H() }, cadastrados: [] },
  { d: { dominio: 'e.com', erro: 'crt.sh <falhou>', erroEm: '2026-12-09T12:00:00.000Z' }, cadastrados: [] },
  { d: { dominio: 'e.com', em: H(), nomes: [] }, cadastrados: [] },
  { d: { dominio: 'empresa.com.br', em: '2026-12-02T15:00:00.000Z', nomes }, cadastrados: ['loja.exemplo', 'admin.empresa.com.br'] },
  { d: { dominio: 'empresa.com.br', em: H(), nomes: nomes.filter(x => !x.tomada).concat([{ nome: 'so.empresa.com.br', ip: '1.1.1.1', atencao: true }]) }, cadastrados: ['homologacao.empresa.com.br', 'admin.empresa.com.br'] },
  { d: { dominio: 'e.com', em: H(), nomes: [{ nome: 'fora.e.com' }] }, cadastrados: [], form: { dominio: 'f.com', avisar: '1' }, erro: 'x' },
];
r.descoberta = CASOS_DESCOBERTA.map(k => ({ ...k, html: P.telaDescoberta(ctx(k), { d: k.d, rodando: k.rodando || null, sugerido: k.sugerido || '', cadastrado: n => k.cadastrados.includes(n) }) }));

// ---------- Integrações: API e SARIF ----------
const extras = [
  { id: 'vx1', sistema: 'Loja', sistemaId: 's1', alvo: 'https://loja.exemplo', usuarioId: 'u-admin', inicio: '2026-12-01T10:00:00.000Z', fim: '2026-12-01T10:30:00.000Z', situacao: 'concluída', logado: false,
    achados: [
      { id: 'xss_refletido', url: 'GET https://loja.exemplo/busca  ·  parâmetro "q"', evidencia: 'ev' },
      { id: 'xss_refletido', url: 'POST https://loja.exemplo/form  ·  parâmetro "nome<1>"', evidencia: 'ev' },
      { id: 'componente:jquery', url: 'https://loja.exemplo/js/jquery.js', evidencia: 'CVE-2020-11022 (média): resumo\nveja cve-2019-11358 e CVE-2020-11022', info: { sev: 'média', titulo: 'jQuery 1.2 com falhas conhecidas', risco: '', correcao: '', cves: [{ id: 'cve-2015-9251', sev: 'média' }], cwes: [79, 1395] } },
      { id: 'nuclei:CVE-2021-1234', url: 'https://loja.exemplo/x', evidencia: 'ev', info: { sev: 'crítica', titulo: 'Nuclei & cia', risco: 'r', correcao: 'c', tags: 'cve,rce' } },
      { id: 'nuclei:painel', url: 'https://loja.exemplo/p', evidencia: 'ev', info: { sev: 'info', titulo: 'Painel', risco: '', correcao: '', tags: ['panel', 'xss'] } },
      { id: 'cors_aberto', url: '/api', evidencia: 'ev' }, { id: 'sem_csp', url: '/', evidencia: 'ev' },
    ] },
  { id: 'vx2', sistema: 'Sem', sistemaId: '', alvo: 'https://x', usuarioId: 'u-admin', inicio: '2026-12-01T10:00:00.000Z', situacao: 'cancelada', logado: false, achados: [] },
];
const todas = [...db.varreduras.values(), ...extras];
r.extras = extras;
const BASES = ['https://sonda.x', ''];
r.api = todas.flatMap(v => ['', 'alta', 'info', 'crítica', 'média', 'xyz'].map((f, i) => ({ id: v.id, falharEm: f, base: BASES[i % 2], json: JSON.stringify(P.resultadoApi(v, f, BASES[i % 2])) })));
r.sarif = todas.map(v => ({ id: v.id, json: JSON.stringify(P.sarifDe(v, 'https://sonda.x')) }));
A.versaoAtual.numero = '';
r.sarifSemNumero = JSON.stringify(P.sarifDe(extras[1], ''));
A.versaoAtual.numero = '1.45.0';

const tokens = [
  { id: 't1', nome: 'CI <loja>', sistemaId: 's1', hash: 'h', criadoEm: '2026-12-01T10:00:00.000Z', por: 'ana', ultimoUso: '2026-12-09T14:58:00.000Z' },
  { id: 't2', nome: 'Todos', hash: 'h', criadoEm: '2026-11-01T10:00:00.000Z', por: 'bruno & cia' },
  { id: 't"3', nome: 'Antigo', sistemaId: 'sumiu', hash: 'h', criadoEm: '2026-12-09T14:00:00.000Z', por: 'ana' },
];
const CASOS_INT = [
  { tokens: [], base: '' },
  { tokens, base: 'https://sonda.x', novo: { nome: 'Nova <1>', chave: 'sonda_abc&def' } },
  { tokens, base: '', form: { nome: 'n"1', sistema: 's2' }, erro: 'Já existe.' },
  { tokens: tokens.slice(1), base: '', form: { nome: 'x' } },
];
r.integracoes = CASOS_INT.map(k => ({ ...k, html: P.telaIntegracoes(ctx(k), { tokens: k.tokens, sistemas: db.sistemas, novo: k.novo || null, base: k.base }) }));

// ---------- Erros ----------
r.erros = [
  { u: '', codigo: 404, titulo: 'Página não encontrada.', texto: 'O endereço <x> pode ter sido digitado errado.' },
  { u: 'u-admin', codigo: 403, titulo: 'Só "administradores".', texto: 'Sua conta é de analista.' },
  { u: 'u-analista', codigo: 404, titulo: 'Varredura não encontrada.', texto: 'x' },
  { u: 'u-troca', codigo: 403, titulo: 'Requisição inválida.', texto: 'y & z' },
].map(k => ({ ...k, html: P.telaErro(k.u ? { u: U(k.u), csrf: 'tok' } : {}, k.codigo, k.titulo, k.texto) }));

// ---------- Endereço e HTTPS ----------
const PORTAS = [443, 2053, 2083, 2087, 2096, 8443];
const tarefa = x => ({ rodando: false, fase: '', erro: '', ok: '', registros: null, pedido: null, ...x });
const ips = [{ ip: '192.168.0.5', rede: 'Ethernet' }, { ip: '10.0.0.9', rede: 'Wi-Fi <2>' }];
const confCheia = {
  nome: 'sonda.empresa.com.br', ip: '10.0.0.9', ipAuto: false, apontado: { ip: '10.0.0.9', proxy: true, em: '2026-12-09T13:00:00.000Z' },
  dns: { tipo: 'empresa', servidor: '10.0.0.1', zona: 'empresa.com.br', porta: 5353, tsigNome: 'k<1>', tsigAlg: 'hmac-sha512', tsigSegredo: 'cif' },
  cert: { tipo: 'gratuito', validacao: 'manual', email: 'ti@x', teste: true },
  certificado: { ativo: true, tipo: 'gratuito', emissor: "Let's <Encrypt>", validoAte: '2027-01-20T00:00:00.000Z', nomes: ['sonda.empresa.com.br', 'b<c>'] }, cfToken: 'cif',
};
const CASOS_END = [
  { semD: true, porta: 3000, https: false, ips: [] },
  { conf: {}, tarefa: tarefa(), porta: 3000, https: false, ips: [ips[0]] },
  { conf: confCheia, tarefa: tarefa({ rodando: true, fase: 'Gerando <cert>' }), porta: 443, https: true, ips, linux: true, soCloudflare: true,
    conferencia: { empresa: ['10.0.0.9'], publico: [], esperado: '10.0.0.9' }, portaFalhou: { porta: 80, erro: 'EACCES' } },
  { conf: { nome: 'a.b', ipAuto: true, dns: { tipo: 'cloudflare' }, cert: { tipo: 'cloudflare' }, certificado: { ativo: true, tipo: 'cloudflare', emissor: 'Sonda', validoAte: '2026-12-20T00:00:00.000Z', nomes: [] } },
    tarefa: tarefa({ aguardando: true, registros: [{ nome: '_acme-challenge.a.b', valor: 'v<1>' }, { nome: '_acme-challenge.a.b', valor: 'v2' }] }), porta: 8443, https: true, ips, viaCloudflare: true,
    conferencia: { publico: ['1.1.1.1', '2.2.2.2'], esperado: '' }, portaFalhou: { porta: 444, erro: 'EADDRINUSE' } },
  { conf: { nome: 'c.d', ip: '9.9.9.9', dns: { tipo: 'manual', servidor: '' }, certificado: { ativo: true, tipo: 'estranho', emissor: 'X', validoAte: '2026-11-01T00:00:00.000Z', nomes: ['c.d'] } },
    tarefa: tarefa({ erro: 'Falhou <tudo>' }), porta: 8080, https: false, ips, conferencia: { empresa: [], publico: ['9.9.9.9'], esperado: '9.9.9.9' },
    portaFalhou: { porta: 81, erro: 'EOUTRO<' }, erro: 'x',
    form: { nome: 'f<', ip: 'outro', dnsTipo: 'cloudflare', certTipo: 'cloudflare', validacao: 'empresa', teste: '', tsigAlg: 'hmac-sha1', dnsPorta: '99', ipOutro: '1.2.3.4' } },
  { conf: { nome: 'e.f', ip: '10.0.0.9', certificado: { ativo: false, tipo: 'proprio' }, cert: { tipo: 'proprio' } }, tarefa: tarefa({ ok: 'Certificado <instalado>.' }), porta: 80, https: true, ips, form: { teste: '1' } },
  { conf: { nome: 'g.h', ipAuto: false }, tarefa: tarefa(), porta: 80, https: false, ips: [], linux: true },
];
r.endereco = CASOS_END.map(k => ({ ...k, html: P.telaEndereco(ctx(k), {
  D: k.semD ? null : { conf: k.conf, tarefa: k.tarefa, PORTAS_PROXY_CLOUDFLARE: PORTAS }, porta: k.porta, https: k.https, ips: k.ips, conferencia: k.conferencia,
  linux: !!k.linux, portaFalhou: k.portaFalhou || null, soCloudflare: !!k.soCloudflare, viaCloudflare: !!k.viaCloudflare,
}) }));
r.portas = PORTAS;
r.mudandoPorta = [{ nova: 8443, antiga: 443, destino: 'https://x:8443/endereco?a=1&b=2' }, { nova: 80, antiga: 3000, destino: 'http://<y>' }]
  .map(k => ({ ...k, html: P.telaMudandoPorta({}, k) }));

// ---------- Atualizações (por último: mexe no estado global da atualização) ----------
const NOTAS = [{ titulo: 'correção: planilha <de> falhas', itens: ['item 1', 'item & 2'] }, { titulo: 'Sem itens', itens: [] }];
const novidades = [
  { sha: 'aaa1111bbb2222', mensagem: 'Correção: botão <x>', data: '2026-12-08T10:00:00Z', itens: ['a', 'b&'] },
  { sha: 'ccc3333', mensagem: 'nova tela de "coisas"', itens: [] },
  { sha: 'ddd4444', mensagem: 'correcao de y', data: '2026-12-07T10:00:00Z' },
  { sha: 'eee5555', mensagem: 'ÉPICO recurso', numero: '1.46.0' },
];
const baseOk = { geradaEm: '2026-12-09T06:00:00.000Z', total: 12345, componentes: 1, falhou: [], erro: null, rodando: false, tentouEm: '2026-12-09T06:00:00.000Z' };
const cfg = { repo: 'icekinggs/sonda', ramo: 'main', temToken: false };
const historico = [{ em: '2026-12-01T01:30:00.000Z', usuario: 'ana', acao: 'atualizacao_aplicada', detalhe: 'abc → def <x>', ip: '' }, { em: '2026-11-01T01:30:00.000Z', usuario: 'fantasma', acao: 'atualizacao_aplicada', detalhe: 'x', ip: '' }];
const CASOS_ATU = [
  { estado: { verificadoEm: null, ultimo: null, novidades: [], erro: null, falhou: null }, notas: null, cfg },
  { estado: { verificadoEm: '2026-12-09T14:30:00.000Z', ultimo: { sha: 'novo1234', numero: '1.46.0', data: '2026-12-08T10:00:00Z', mensagem: 'x' }, novidades, erro: null, falhou: null },
    notas: NOTAS, cfg, rodando: 0, inicializador: true, base: baseOk, baseAutomatica: true, historico },
  { estado: { verificadoEm: '2026-12-09T14:30:00.000Z', ultimo: { sha: 'novo1234567', mensagem: 'x' }, novidades: novidades.slice(1, 2), erro: null, falhou: null },
    notas: null, cfg: { repo: 'outro/<repo>', ramo: 'dev', temToken: true }, rodando: 2, inicializador: false, base: { ...baseOk, rodando: true }, baseAutomatica: true, erro: 'Token <inválido>' },
  { estado: { verificadoEm: '2026-12-09T14:30:00.000Z', ultimo: { sha: COMMIT, mensagem: 'a mesma' }, novidades: [], erro: null, falhou: null },
    notas: NOTAS, cfg, rodando: 1, base: { geradaEm: null, total: 0, componentes: 0, falhou: [], erro: 'NVD <fora>', rodando: false, tentouEm: H() }, baseAutomatica: true },
  { estado: { verificadoEm: null, ultimo: null, novidades: [], erro: 'HTTP 403 <x>', falhou: { commit: 'fff0000aaa', em: '2026-12-05T10:00:00.000Z' } },
    notas: [], cfg, base: { ...baseOk, total: 1 }, baseAutomatica: false, historico: historico.slice(1) },
  { estado: { verificadoEm: null, ultimo: { sha: COMMIT, mensagem: 'a mesma' }, novidades: [], erro: null, falhou: null }, notas: null, cfg,
    base: { ...baseOk, falhou: ['nvd', 'osv<'], componentes: 7 }, baseAutomatica: true },
  { estado: { verificadoEm: null, ultimo: null, novidades: [], erro: null, falhou: null }, notas: null, cfg, base: { ...baseOk, geradaEm: null }, baseAutomatica: false, semVersao: true },
];
r.atualizacoes = CASOS_ATU.map(k => {
  Object.assign(A.estado, k.estado);
  A._mudarNotas(k.notas);
  if (k.semVersao) Object.assign(A.versaoAtual, { numero: undefined, data: null });
  const html = P.telaAtualizacoes(ctx(k), { estado: A.estado, config: k.cfg, rodando: k.rodando || 0, inicializador: !!k.inicializador, historico: k.historico || [], usuarios: db.usuarios,
    base: k.base, baseAutomatica: k.baseAutomatica });
  Object.assign(A.versaoAtual, { numero: '1.45.0', data: '2026-12-01T01:30:00Z' });
  return { ...k, html };
});
Object.assign(A.estado, { verificadoEm: null, ultimo: null, novidades: [], erro: null, falhou: null });
A._mudarNotas(null);
r.atualizando = [P.telaAtualizando({}, 'fedcba9876543210'), P.telaAtualizando({}, null)];

await writeFile(new URL('referencia-d.json', raiz), JSON.stringify(r, null, 1) + '\n');
await rm(tmp, { recursive: true, force: true });
console.log('ok: referência gravada em internal/telas/testdata/referencia-d.json');
process.exit(0);
