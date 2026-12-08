// Contas da evolução e do relatório executivo, com varreduras de mentira (sem servidor).
import assert from 'node:assert/strict';
import { varreduras, preferencias } from '../banco.js';
import * as P from '../paginas.js';

const DIA = 864e5;
const dia = n => new Date(Date.now() - n * DIA).toISOString();
const sis = { id: '11111111-1111-4111-8111-111111111111', nome: 'Portal' };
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
console.log('ok: evolução (corrigidas, novas, atrasadas) e relatório executivo');
