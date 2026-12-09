// Contas da evolução e do relatório executivo, com varreduras de mentira (sem servidor).
import assert from 'node:assert/strict';
import { varreduras, preferencias } from '../app/banco.js';
import * as P from '../app/paginas.js';

const DIA = 864e5;
const dia = n => new Date(Date.now() - n * DIA).toISOString();
const sis = { id: '11111111-1111-4111-8111-111111111111', nome: 'Portal', responsavel: { nome: 'Equipe do Portal', emails: ['portal@exemplo.com.br'] } };
const falha = id => ({ id, url: 'https://exemplo.com/a', evidencia: '' });
Object.assign(preferencias, { prazos: { 'crítica': 3, 'alta': 30, 'média': 90, 'baixa': 180 } });
const vs = [
  { id: 'a', inicio: dia(60), achados: [falha('sqli'), falha('xss_refletido')] },
  { id: 'b', inicio: dia(20), achados: [falha('sqli'), falha('xss_refletido')] },
  { id: 'c', inicio: dia(10), achados: [falha('sqli'), falha('sem_csrf')] },
];
for (const v of vs) varreduras.set(v.id, { ...v, fim: v.inicio, sistemaId: sis.id, sistema: sis.nome, situacao: 'concluída', alvo: 'https://exemplo.com' });

const pontos = P.evolucaoDoSistema(sis.id, [...varreduras.values()]);
assert.equal(pontos.length, 3);
assert.equal(pontos[2].corrigidas.length, 1, 'XSS sumiu na última: corrigida');
assert.equal(pontos[2].corrigidas[0].dias, 50, 'aberta há 60 dias, sumiu há 10: 50 dias para corrigir');
assert.equal(pontos[2].novas, 1, 'CSRF é nova');
assert.equal(pontos[1].atrasadas, 2, 'na segunda: SQLi (prazo 3 dias) e XSS (prazo 30, aberto há 40) atrasadas');
assert.equal(pontos[0].atrasadas, 0, 'na primeira ainda estava no prazo');

const r = P.resumoExecutivo([sis, { id: '22222222-2222-4222-8222-222222222222', nome: 'Sem teste' }], [...varreduras.values()], 30);
assert.equal(r.com.length, 1); assert.equal(r.itens.length, 2);
assert.equal(r.varreduras, 2, 'duas varreduras nos últimos 30 dias');
assert.equal(r.corrigidas, 1); assert.equal(r.tempoMedio, 50); assert.equal(r.novas, 1);
assert.equal(P.textoExecutivo(r).titulo, 'Resumo dos últimos 30 dias: 2 falhas abertas em 1 sistema');
const html = P.telaExecutivo({ u: { papel: 'analista' } }, r);
assert.ok(html.includes('Portal') && html.includes('Tempo médio de correção') && html.includes('+1 sem varredura'));
// Tempo de correção por gravidade e por responsável: XSS (alta, prazo 30) levou 50 dias, fora do prazo.
assert.equal(r.t.porSev.alta, 50); assert.equal(r.t.noPrazo, 0);
assert.equal(r.responsaveis.length, 1); assert.equal(r.responsaveis[0].nome, 'Equipe do Portal');
assert.deepEqual([r.responsaveis[0].t.media, r.responsaveis[0].t.maior, r.responsaveis[0].atrasadas], [50, 50, 1]);
assert.ok(html.includes('Por responsável') && html.includes('Equipe do Portal') && html.includes('<strong>0%</strong>') && html.includes('(0% no prazo)'), 'executivo mostra tempo de correção por responsável');
assert.deepEqual(P.sumiramNaVarredura(varreduras.get('c')), ['xss_refletido'], 'XSS sumiu na última varredura');
varreduras.get('c').perfil = 'configuracao';
assert.deepEqual(P.sumiramNaVarredura(varreduras.get('c')), [], 'perfil diferente: não compara');
delete varreduras.get('c').perfil;
// Nota de A a F
assert.equal(P.notaDe(varreduras.get('c')).letra, 'F', 'SQLi crítica aberta: F');
const umaVarredura = (id, dias, achados) => { varreduras.set(id, { id, inicio: dia(dias), fim: dia(dias), achados: achados.map(falha), sistemaId: 'sis-' + id, sistema: id, situacao: 'concluída', alvo: 'https://exemplo.com' }); return varreduras.get(id); };
assert.deepEqual(['nada', 'media', 'alta-nova', 'alta-velha'].map((id, i) => P.notaDe(umaVarredura(id, [1, 1, 1, 40][i], [[], ['sem_csrf'], ['xss_refletido'], ['xss_refletido']][i])).letra), ['A', 'C', 'D', 'E'], 'A sem falha, C média, D alta, E alta fora do prazo');
assert.match(P.notaDe(varreduras.get('alta-velha')).motivo, /Pior falha aberta: alta; 1 falha fora do prazo/);
assert.equal(P.resultadoApi(varreduras.get('media')).nota, 'C', 'a API devolve a nota');
for (const id of ['nada', 'media', 'alta-nova', 'alta-velha']) varreduras.delete(id);
assert.ok(html.includes('nota--f') && html.includes('<dt>Notas</dt>'), 'executivo mostra a nota de cada sistema e o resumo das notas');
// Planilha das falhas
{
  const csv = P.falhasCsv({ sistemas: [sis], lista: [...varreduras.values()], base: 'https://sonda.exemplo.com.br' });
  assert.ok(csv.startsWith('\ufeff"Sistema";"Endereço"'), 'planilha com BOM e ; para o Excel');
  const linhasCsv = csv.trim().split('\r\n');
  assert.equal(linhasCsv.length, 3, 'cabeçalho + SQLi + CSRF da última varredura');
  const sqli = linhasCsv.find(l => l.includes('"sqli"'));
  assert.ok(sqli.includes('"Portal";"https://exemplo.com";"Equipe do Portal";"F";"Crítica"') && sqli.includes('"CWE-89"') && sqli.includes('"A03"') && sqli.includes('https://sonda.exemplo.com.br/varreduras/c'), 'linha da SQLi com nota, CWE, OWASP e link');
  assert.match(sqli, /"Aberta";"";"";"\d{2}\/\d{2}\/\d{4}";"\d{2}\/\d{2}\/\d{4}";"\d+"/, 'situação, desde, prazo e dias de atraso');
  assert.equal(P.falhasCsv({ sistemas: [sis], lista: [...varreduras.values()], filtro: { gravidade: 'crítica' } }).trim().split('\r\n').length, 2, 'filtro de gravidade');
  const venenosa = { ...varreduras.get('c'), id: 'v-veneno', achados: [{ id: 'xss_refletido', url: '=HYPERLINK("http://mal")', evidencia: '' }] };
  assert.ok(P.falhasCsv({ sistemas: [sis], lista: [], varredura: venenosa }).includes('"\'=HYPERLINK(""http://mal"")"'), 'fórmula vira texto (CSV injection)');
}
const semDono = P.correcaoPorResponsavel([{ s: { nome: 'A' }, corrigidas: [{ sev: 'baixa', dias: 5 }], atrasadas: 0 }, ...r.com]);
assert.deepEqual(semDono.map(g => g.nome), ['Equipe do Portal', ''], 'sem responsável fica por último');
assert.equal(semDono[1].t.noPrazo, 1, 'baixa em 5 dias está no prazo');
// Mapa de conformidade da última varredura (SQLi e CSRF abertas, sem Nuclei, sem login)
const m = P.mapaConformidade(varreduras.get("c"));
const cat = k => m.owasp.find(o => o.k === k);
assert.equal(cat("A03").situacao, "falha"); assert.equal(cat("A03").fal[0].id, "sqli");
assert.equal(cat("A01").situacao, "falha", "CSRF entra em quebra de controle de acesso");
assert.equal(cat("A09").situacao, "fora", "registro e monitoramento não se vê de fora");
assert.equal(cat("A10").situacao, "nao_testado", "SSRF: sem parâmetros testados e sem Nuclei, não testado");
assert.equal(cat("A07").situacao, "parcial", "sem login, autenticação fica parcial");
assert.equal(cat("A06").situacao, "ok");
assert.deepEqual(m.pci.find(r => r.k === "6.2.4").fal.map(g => g.id).sort(), ["sem_csrf", "sqli"]);
assert.deepEqual(m.dados.map(g => g.id), ["sqli"], "só a SQLi expõe dados pessoais (LGPD)");
const htmlMapa = P.telaConformidade({ u: { papel: "analista" } }, varreduras.get("c"), "Ana");
assert.ok(htmlMapa.includes("OWASP Top 10 (2021)") && htmlMapa.includes("PCI DSS 4.0") && htmlMapa.includes("Art. 46") && !htmlMapa.includes("<script"));
assert.ok(html.includes("OWASP Top 10 em todos os sistemas"), "executivo tem o quadro OWASP");
console.log("ok: mapa de conformidade (OWASP, PCI DSS e LGPD)");
console.log('ok: evolução (corrigidas, novas, atrasadas), tempo de correção por responsável e relatório executivo');
