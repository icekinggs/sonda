// Gera a referência dos componentes (scanner.js) e da base de falhas baixada (atualizacao.js) para os testes da
// versão em Go (internal/motor/m1_*_test.go). Grava internal/motor/testdata/m1_referencia.json.
// Uso: node ferramentas/gerar-referencia-motor-m1.mjs
import { registerHooks } from 'node:module';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

registerHooks({
  load(url, ctx, next) {
    const r = next(url, ctx);
    return url.endsWith('/app/scanner.js') ? { ...r, source: String(r.source) + '\nexport { infoComponente, evidenciaComponente };\n' } : r;
  },
});

// ---------- Fontes de mentira (OSV, NVD, endoflife.date) ----------
const longo = 'Prototype pollution in   the\tmerge function allows attackers to change Object.prototype — ação “estranha”. Second sentence here.';
const vulnNvd = (id, criteria, extra = {}, cve = {}) => ({ cve: { id, vulnStatus: 'Analyzed', descriptions: [{ lang: 'es', value: 'x' }, { lang: 'en', value: `Bug ${id} found in thing. More.` }],
  metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'HIGH' } }] }, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria, ...extra }] }] }], ...cve } });
const fontes = {
  osv: {
    jquery: {
      '': { vulns: [
        { id: 'GHSA-1', aliases: ['CVE-2099-0001'], summary: 'XSS in thing. More text.', database_specific: { severity: 'HIGH' },
          affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.8.0' }, { introduced: '4.0.0' }, { last_affected: '4.0.1' }] }] },
            { package: { name: 'jquery', ecosystem: 'NuGet' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }] },
        { id: 'GHSA-2', aliases: [], summary: 'sem CVE', affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] },
      ], next_page_token: 'p2' },
      p2: { vulns: [
        { id: 'GHSA-3', aliases: ['CVE-2099-0003'], withdrawn: '2024-01-01', affected: [] },
        { id: 'CVE-2020-11022', summary: 'texto em inglês', database_specific: { severity: 'MODERATE' }, affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.2' }, { fixed: '3.5.0' }] }, { type: 'GIT', events: [{ introduced: '0' }] }] }] },
        { id: 'GHSA-4', aliases: ['CVE-2099-0001'], affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '5.0.0' }, { fixed: '5.0.1' }] }] }] },
        { id: 'GHSA-5', aliases: ['CVE-2099-0005'], summary: 'versão estranha', affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.0.0-rc1' }] }] }] },
      ] },
    },
    lodash: { '': { vulns: [{ id: 'GHSA-9', aliases: ['CVE-2099-0100'], details: longo, affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '4.0.0' }] }] }] }] } },
    dompurify: { '': { vulns: [{ id: 'CVE-2099-0200', summary: 'x'.repeat(250), database_specific: { severity: 'low' }, affected: [{ package: { name: 'dompurify', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.2.5' }] }] }] }] } },
  },
  osvErro: ['moment'],
  nvd: {
    'cpe:2.3:a:f5:nginx': {
      0: { totalResults: 2, vulnerabilities: [vulnNvd('CVE-2099-1000', 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*', { versionStartIncluding: '1.20.0', versionEndIncluding: '1.29.9' }, { cisaExploitAdd: '2099-01-01', metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'CRITICAL' } }] } })] },
      1: { totalResults: 2, vulnerabilities: [vulnNvd('CVE-2099-1001', 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*'), { cve: { id: 'CVE-2099-1002', vulnStatus: 'Rejected', configurations: [] } }] },
    },
    'cpe:2.3:a:nginx:nginx': {
      0: { totalResults: 1, vulnerabilities: [vulnNvd('CVE-2099-1000', 'cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*', { versionEndExcluding: '1.0' }), vulnNvd('CVE-2099-1003', 'cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*', { versionStartExcluding: '1.2.0', versionEndExcluding: '1.2.9' }, { metrics: { cvssMetricV2: [{ baseSeverity: 'LOW' }] } })] },
    },
    'cpe:2.3:a:openssl:openssl': { 0: { totalResults: 1, vulnerabilities: [vulnNvd('CVE-2099-2000', 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', { versionStartIncluding: '3.0.0', versionEndExcluding: '3.0.99' }, { metrics: {} })] } },
  },
  nvdErro: ['cpe:2.3:a:apache:http_server'],
  eol: {
    nginx: { result: { releases: [{ name: '1.31', eolFrom: null, isEol: false }, { name: '1.24', eolFrom: '2024-04-23', isEol: true }, { name: '1.2', eolFrom: null, isEol: true }, { name: 'x' }] } },
    jquery: { result: { releases: [{ name: '4', isEol: false }, { name: '3', isEol: false }, { name: '2', eolFrom: '2016-06-09' }, { name: '1', eolFrom: '2016-06-09' }] } },
    bootstrap: { result: { releases: [] } },
    openssl: { result: { releases: [{ name: '3.5', eolFrom: '2030-04-08' }, { name: '3.0', eolFrom: '2026-09-07' }, { name: '1.1.1', eolFrom: '2023-09-11' }] } },
  },
};
const anterior = { geradaEm: '2026-12-01T00:00:00.000Z', falhou: [], componentes: {
  apache: { falhas: [['CVE-2098-0001', 'alta', [['2.4.0', '2.4.10']], 'antiga', true]], ciclos: { '2.2': '2017-12-31' } },
  moment: { falhas: [['CVE-2098-0002', 'baixa', [[null, '2.0.0']], 'm']] },
} };
const pedidos = [];
const servidor = createServer((q, r) => {
  let corpo = '';
  q.on('data', d => corpo += d);
  q.on('end', () => {
    const u = new URL(q.url, 'http://x');
    const responder = (st, obj) => { r.writeHead(st, { 'content-type': 'application/json' }); r.end(obj === undefined ? '' : JSON.stringify(obj)); };
    if (u.pathname === '/osv') {
      const b = JSON.parse(corpo); pedidos.push(['POST', '/osv', b.package.name, b.package.ecosystem, b.page_token || '', q.headers['user-agent'], q.headers['content-type']]);
      if (fontes.osvErro.includes(b.package.name)) return responder(500, {});
      return responder(200, fontes.osv[b.package.name]?.[b.page_token || ''] || {});
    }
    if (u.pathname === '/nvd') {
      const cpe = u.searchParams.get('virtualMatchString'); const ini = u.searchParams.get('startIndex');
      pedidos.push(['GET', u.pathname + u.search, q.headers['user-agent']]);
      if (fontes.nvdErro.includes(cpe)) return responder(503, {});
      return responder(200, fontes.nvd[cpe]?.[ini] || { totalResults: 0, vulnerabilities: [] });
    }
    if (u.pathname.startsWith('/eol/')) {
      const p = decodeURIComponent(u.pathname.slice(5)); pedidos.push(['GET', u.pathname, q.headers['user-agent']]);
      return fontes.eol[p] ? responder(200, fontes.eol[p]) : responder(404, {});
    }
    responder(404, {});
  });
});
await new Promise(ok => servidor.listen(0, '127.0.0.1', ok));
const url = `http://127.0.0.1:${servidor.address().port}`;
const dados = await mkdtemp(join(tmpdir(), 'sonda-ref-m1-'));
await writeFile(join(dados, 'base-falhas.json'), JSON.stringify(anterior));
Object.assign(process.env, { SONDA_DADOS: dados, SONDA_OSV_URL: url + '/osv', SONDA_NVD_URL: url + '/nvd', SONDA_EOL_URL: url + '/eol/', SONDA_NVD_PAUSA: '0' });

const S = await import('../app/scanner.js');
const A = await import('../app/atualizacao.js');

// ---------- Componentes ----------
const norm = c => ({ chave: c.chave, versao: c.versao, falhas: c.falhas.map(f => ({ id: f[0], sev: f[1], faixas: f[2].map(fx => [fx[0] ?? null, fx[1] ?? null, fx[2] || '']), resumo: f[3], explorada: !!f[4] })),
  semSuporte: c.semSuporte ? { ramo: c.semSuporte.ramo, ate: c.semSuporte.ate } : null, sev: c.sev, ramoBom: c.ramoBom || '', corrigida: c.corrigida || '', semCorrecao: c.semCorrecao, distro: !!c.distro,
  info: S.infoComponente(c), evidencia: S.evidenciaComponente(c, 'script carregado de x') });
const lodashJs = '/**\n * @license\n * Lodash <https://lodash.com/>\n */\n;(function(){ ' + 'var a=1;'.repeat(2000) + " var VERSION = '4.17.15'; })";
const textos = [
  ['/*! jQuery v3.7.1 | (c) */', 'js'], ['/*! jQuery v1.8.3 | (c) */', 'js'], ['* Requires jQuery v1.7.2 or later', 'js'], ['/** @license Angular v16.2.0', 'js'],
  ['@license AngularJS v1.8.2', 'js'], ['@license AngularJS v1.5.0', 'js'], [lodashJs, 'js'], ['moment.js\n//! version : 2.29.1', 'js'], ['/*! handlebars v4.0.11 */', 'js'],
  ['/*! @license DOMPurify 2.2.0 */', 'js'], ['/*! Bootstrap v3.3.7 (http://getbootstrap.com) */', 'js'], ['/*! jQuery UI - v1.12.1 - 2016 */', 'js'], ['/*! Vue.js v2.6.14 */', 'js'],
  ['/npm/@angular/core@16.0.0/x.js', 'url'], ['/jquery-migrate-3.0.0.min.js', 'url'], ['/npm/vue@3.4.0', 'url'], ['/npm/vue@2.6.14/dist/vue.js', 'url'],
  ['/npm/bootstrap@5.3.3/x.js', 'url'], ['/npm/bootstrap@3.3.7/x.js', 'url'], ['/npm/bootstrap@4.1.0/x.js', 'url'], ['/ajax/libs/jquery/3.4.1/jquery.min.js', 'url'],
  ['/js/jquery-3.4.1.min.js', 'url'], ['/js/jquery-4.0.1.min.js', 'url'], ['/js/jquery-4.0.2.min.js', 'url'], ['/js/jquery-1.0.2.min.js', 'url'],
  ['/ui/1.12.1/jquery-ui.min.js', 'url'], ['/npm/lodash@4.17.4/lodash.min.js', 'url'], ['/npm/handlebars@4.0.0/x.js', 'url'], ['/npm/dompurify@2.0.1/x.js', 'url'],
  ['/npm/dompurify@3.1.0/x.js', 'url'], ['/npm/dompurify@3.2.4/x.js', 'url'], ['/npm/moment@2.20.0/moment.js', 'url'], ['/npm/angular@1.7.0/angular.js', 'url'],
  ['server: nginx/1.28.0', 'cabecalho'], ['server: nginx/1.18.0', 'cabecalho'], ['server: nginx/1.24.0', 'cabecalho'], ['server: nginx/1.2.9', 'cabecalho'], ['server: nginx/1.26.3', 'cabecalho'],
  ['x-powered-by: PHP/8.3.14', 'cabecalho'], ['x-powered-by: PHP/7.4.3', 'cabecalho'], ['x-powered-by: PHP/5.3.3', 'cabecalho'], ['x-powered-by: PHP/8.1.2-1ubuntu2.14', 'cabecalho'],
  ['server: Microsoft-IIS/10.0', 'cabecalho'], ['server: Microsoft-IIS/8.5', 'cabecalho'], ['server: Microsoft-IIS/6.0', 'cabecalho'],
  ['server: Apache/2.4.49 (Unix) OpenSSL/1.0.1f', 'cabecalho'], ['server: Apache/2.4.49 (Ubuntu)', 'cabecalho'], ['server: Apache/2.2.15 (CentOS)', 'cabecalho'],
  ['server: Apache/2.4.62', 'cabecalho'], ['server: Apache/2.4.58 OpenSSL/3.0.2', 'cabecalho'], ['server: Apache/2.0.1 OpenSSL/0.9.8', 'cabecalho'], ['server: Apache/2.4.10\nx-powered-by: PHP/7.0.1', 'cabecalho'],
  ['server: Apache/2.4.29 OpenSSL/1.1.1g', 'cabecalho'], ['server: nginx/1.17.1 OpenSSL/3.5.1', 'cabecalho'],
];
const casos = (rotulo, hojes = ['2026-12-08', '2019-01-01']) => {
  const out = [];
  for (const hoje of hojes) for (const [i, [, onde]] of textos.entries()) out.push({ rotulo, texto: i, onde, hoje, achados: S.componentesEm(textos[i][0], onde, hoje).map(norm) });
  return out;
};
const referencia = { textos: textos.map(t => t[0]), componentes: [], bases: [] };
referencia.componentes.push(...casos('embutida'));

const usar = (rotulo, base) => { const ok = S.usarBaseExterna(base); referencia.bases.push({ rotulo, base: JSON.stringify(base), ok }); return ok; };
const nvdT = A.falhasDaNvd([vulnNvd('CVE-2099-1000', 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*', { versionStartIncluding: '1.20.0', versionEndIncluding: '1.29.9' }, { cisaExploitAdd: 'x' })], ['f5:nginx']);
const osvT = A.falhasDoOsv(fontes.osv.jquery[''].vulns, 'jquery');
const muitas = Array.from({ length: 20 }, (_, i) => [`CVE-2097-${String(1000 + i)}`, i % 2 ? 'alta' : 'média', [[null, '9.0.0']], `falha ${i}`, i === 7]);
usar('motor.js', { geradaEm: 'x', componentes: { nginx: { falhas: nvdT, ciclos: { '1.31': '9999-12-31', '1.30': '9999-12-31', '1.24': '2024-04-23', '1.2': true } },
  jquery: { falhas: [...osvT, ['CVE-2020-11022', 'média', [[null, '3.5.0']], 'texto em inglês', true], ['ruim', 'xyz', 'nada']] } } });
referencia.componentes.push(...casos('motor.js'));
usar('várias', { componentes: {
  php: { falhas: [...muitas, ['CVE-2024-4577', 'crítica', [[null, '8.1.29']], 'outra', 1], ['', 'alta', [[null, '1']]], ['CVE-1', 'alta', []], ['CVE-2', 'alta', [['1.2.3.4.5', null]]],
    ['CVE-3', 'alta', [[null, '2.0', 'q']]], ['CVE-' + 'x'.repeat(40), 'alta', [[null, '2']]], ['CVE-4', 'baixa', [[null, null]], 'z'.repeat(400), 'sim'], ['CVE-5', 'info', [[1, '2']], 5], 'texto', null],
    ciclos: { '8.4': '2028-12-31', '10': '2030-01-01', '2': true, '8': '2020-01-01', '8.x': '2020', '7.4': 'nunca', '9': false } },
  apache: { falhas: [['CVE-2021-41773', 'crítica', [['2.4.49', '2.4.50']], 'reexplorada', true]], ciclos: {} },
  iis: [1, 2], bootstrap: 'x', openssl: { falhas: 'não', ciclos: [] }, desconhecido: { falhas: [['CVE-9', 'alta', [[null, '9']]]] } } });
referencia.componentes.push(...casos('várias', ['2026-12-08']));
for (const [rotulo, b] of [['lixo', { lixo: 1 }], ['nulo', null], ['lista', []], ['componentes lista', { componentes: [] }], ['componentes nulo', { componentes: null }], ['componentes texto', { componentes: 'x' }]]) {
  usar(rotulo, b);
  referencia.componentes.push(...casos(rotulo, ['2026-12-08']).filter(c => c.onde === 'cabecalho'));
}

// ---------- Fontes: conversões soltas ----------
referencia.osv = { entrada: fontes.osv.jquery[''].vulns.concat(fontes.osv.jquery.p2.vulns), pacote: 'jquery', saida: A.falhasDoOsv(fontes.osv.jquery[''].vulns.concat(fontes.osv.jquery.p2.vulns), 'jquery') };
referencia.osv2 = { entrada: fontes.osv.lodash[''].vulns.concat(fontes.osv.dompurify[''].vulns), pacote: 'lodash', saida: A.falhasDoOsv(fontes.osv.lodash[''].vulns, 'lodash') };
const nvdEntrada = [...fontes.nvd['cpe:2.3:a:f5:nginx'][0].vulnerabilities, ...fontes.nvd['cpe:2.3:a:f5:nginx'][1].vulnerabilities, ...fontes.nvd['cpe:2.3:a:nginx:nginx'][0].vulnerabilities];
referencia.nvd = { entrada: nvdEntrada, cpes: ['f5:nginx', 'nginx:nginx'], saida: A.falhasDaNvd(nvdEntrada, ['f5:nginx', 'nginx:nginx']) };
referencia.eol = Object.entries(fontes.eol).map(([k, v]) => ({ produto: k, saida: A.ciclosDoEol(v) }));

// ---------- Atualização completa ----------
referencia.fontes = fontes;
referencia.anterior = anterior;
referencia.estadoAntes = { ...A.estadoBase, tentouEm: null };
const estado = await A.atualizarBase();
const gravada = JSON.parse(await readFile(join(dados, 'base-falhas.json'), 'utf8'));
referencia.estado = { ...estado, geradaEm: estado.geradaEm ? 'data' : null, tentouEm: estado.tentouEm ? 'data' : null };
referencia.gravada = { ...gravada, geradaEm: 'data' };
referencia.gravadaTexto = JSON.stringify({ ...gravada, geradaEm: 'data' });
referencia.pedidos = pedidos.map(p => p.map(x => typeof x === 'string' ? x.replace(url, '') : x));
referencia.depois = casos('depois da atualização', ['2026-12-08']).filter(c => c.achados.length);
// Todas as fontes falham (servidor fora do ar): erro, a base anterior continua.
servidor.close(); servidor.closeAllConnections?.();
const estado2 = await A.atualizarBase();
referencia.estadoFalhou = { ...estado2, geradaEm: estado2.geradaEm ? 'data' : null, tentouEm: estado2.tentouEm ? 'data' : null };

await mkdir(new URL('../internal/motor/testdata/', import.meta.url), { recursive: true });
await writeFile(new URL('../internal/motor/testdata/m1_referencia.json', import.meta.url), JSON.stringify(referencia, null, 1) + '\n');
await rm(dados, { recursive: true, force: true });
console.log('ok:', referencia.componentes.length, 'casos de componentes,', referencia.bases.length, 'bases,', referencia.pedidos.length, 'pedidos às fontes');
