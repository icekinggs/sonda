// Tira do scanner.js (versão em JavaScript) o conhecimento do MOTOR de varredura e grava as regras da versão em Go:
//   internal/regras/padrao/motor.json             expressões, assinaturas, arquivos, payloads, limites e mensagens
//   internal/regras/padrao/motor-componentes.json componentes com CVE/fim de suporte e os textos do relatório deles
// Uso: node ferramentas/exportar-regras-motor.mjs
//
// As constantes internas do scanner.js são exportadas só aqui, ao carregar o módulo (sem mexer no arquivo).
// Os textos que ficam dentro da função varrer não são acessíveis em tempo de execução: estão escritos abaixo com
// {nome} no lugar das variáveis, e o script confere que cada pedaço fixo aparece no scanner.js (não erra na cópia).
//
// Expressões: o JavaScript vira a sintaxe do Go (RE2). Flags viram (?i)/(?m)/(?s); [^] vira [\s\S].
// O RE2 não tem lookahead/lookbehind/referência para trás nem repetição acima de 1000: a regra é reescrita
// e a mudança fica anotada no campo "nota".
import { registerHooks } from 'node:module';
import { writeFile, readFile } from 'node:fs/promises';

const INTERNAS = ['UA', 'ESTATICO', 'PERIGOSO', 'SESSAO', 'SAIR', 'NEGADO', 'SQL_ERRO', 'ERRO', 'SEGREDOS', 'ARQUIVOS', 'NOMES_REDIR', 'NOMES_SSRF',
  'NOMES_ARQ', 'ATRASO', 'SQLI_TEMPO', 'CMD_TEMPO', 'JWT_SEGREDOS', 'DISTRO', 'DISTRO_NO_CABECALHO', 'COMPONENTES', 'SEGREDOS_JS', 'RE_JWT',
  'CVE_RE', 'NIVEL_SEV', 'MAX_CVES', 'CAMINHOS_API', 'CIFRAS_FRACAS'];
registerHooks({
  load(url, ctx, next) {
    const r = next(url, ctx);
    return url.endsWith('/app/scanner.js') ? { ...r, source: String(r.source) + `\nexport { ${INTERNAS.join(', ')} };\n` } : r;
  },
});
const S = await import('../app/scanner.js');
const fonte = await readFile(new URL('../app/scanner.js', import.meta.url), 'utf8');
const pasta = new URL('../internal/regras/padrao/', import.meta.url);
const gravar = (nome, valor) => writeFile(new URL(nome, pasta), JSON.stringify(valor, null, 1) + '\n');

// ---------- Expressões: JavaScript -> Go ----------
const flags = re => { let f = ''; for (const x of 'ims') if (re.flags.includes(x)) f += x; return f ? `(?${f})` : ''; };
function goRe(re, nome) {
  const src = re.source;
  if (/\(\?[=!<]/.test(src) || /\\[1-9]/.test(src)) throw new Error(`${nome}: tem lookaround ou referência para trás; reescreva à mão`);
  if (/\{\d*,?(\d{4,})\}/.test(src.replaceAll('[^]', '')) && +/\{\d*,?(\d{4,})\}/.exec(src)[1] > 1000) throw new Error(`${nome}: repetição acima de 1000`);
  return flags(re) + src.replaceAll('[^]', '[\\s\\S]');
}
// Assinatura com "[^]{0,N}?" e N > 1000 (o RE2 não repete mais de 1000 vezes, e seria lento): vira duas expressões.
// O motor procura "expressao", e depois "depois" começando até "janela" caracteres adiante.
function goAssinatura(re, nome) {
  if (!re) return undefined;
  const m = /\[\^\]\{0,(\d+)\}\?/.exec(re.source);
  if (!m || +m[1] <= 1000) return goRe(re, nome);
  const f = flags(re);
  return { expressao: f + re.source.slice(0, m.index).replaceAll('[^]', '[\\s\\S]'), depois: f + re.source.slice(m.index + m[0].length).replaceAll('[^]', '[\\s\\S]'), janela: +m[1],
    nota: `No JavaScript: /${re.source}/${re.flags}. O RE2 não aceita repetição acima de 1000: a parte "[^]{0,${m[1]}}?" virou a janela.` };
}

// ---------- Conferência dos textos copiados da função varrer ----------
const variantes = t => [t, t.replace(/'/g, "\\'"), t.replace(/"/g, '\\"'), t.replace(/\r/g, '\\r').replace(/\n/g, '\\n'), t.replace(/\\/g, '\\\\')];
function confere(nome, modelo) {
  for (const pedaco of String(modelo).split(/\{[a-zA-Z0-9]+\}/)) {
    if (pedaco.trim().length < 2) continue;
    if (!variantes(pedaco).some(v => fonte.includes(v))) throw new Error(`${nome}: "${pedaco}" não aparece no scanner.js`);
  }
  return modelo;
}
const conferidos = obj => Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, Array.isArray(v) ? v.map((x, i) => Array.isArray(x) ? x.map(y => confere(k, y)) : confere(`${k}[${i}]`, x)) : confere(k, v)]));
const reVarrer = (nome, re) => { if (!fonte.includes('/' + re.source + '/' + re.flags)) throw new Error(nome + ': a expressão não aparece igual no scanner.js'); return goRe(re, nome); };

// ---------- motor.json ----------
const expressoes = {
  estatico: goRe(S.ESTATICO, 'ESTATICO'),
  perigoso: goRe(S.PERIGOSO, 'PERIGOSO'),
  sessao: goRe(S.SESSAO, 'SESSAO'),
  sair: goRe(S.SAIR, 'SAIR'),
  negado: goRe(S.NEGADO, 'NEGADO'),
  sqlErro: goRe(S.SQL_ERRO, 'SQL_ERRO'),
  erro: goRe(S.ERRO, 'ERRO'),
  nomesRedir: goRe(S.NOMES_REDIR, 'NOMES_REDIR'),
  nomesSsrf: goRe(S.NOMES_SSRF, 'NOMES_SSRF'),
  nomesArq: goRe(S.NOMES_ARQ, 'NOMES_ARQ'),
  cve: goRe(S.CVE_RE, 'CVE_RE'),
  jwt: goRe(S.RE_JWT, 'RE_JWT'),
  distroNoCabecalho: goRe(S.DISTRO_NO_CABECALHO, 'DISTRO_NO_CABECALHO'),
  // dentro de varrer
  pedeCodigo: reVarrer('pedeCodigo', /autenticador|authenticator|duas etapas|dois fatores|2 fatores|two-factor|2fa|c[óo]digo de verifica|verification code|one-time/i),
  cookieApagado: reVarrer('cookieApagado', /max-age=0|expires=[^;]*1970/i),
  cookieCsrf: reVarrer('cookieCsrf', /csrf|xsrf/i),
  bloqueioLogin: reVarrer('bloqueioLogin', /bloque|muitas tentativas|aguarde|captcha|too many|locked|limite de tentativas/i),
  tituloPagina: reVarrer('tituloPagina', /<title>([^<]{3,120})<\/title>/i),
  semMarcacao: reVarrer('semMarcacao', /<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<[^>]+>/g),
  tokenCsrf: reVarrer('tokenCsrf', /name\s*=\s*["']?[^"'>\s]*(csrf|xsrf|authenticity|verif|nonce|_token|requestverification)/i),
  robotsCaminho: reVarrer('robotsCaminho', /(?:Disallow|Allow)\s*:\s*(\/\S*)/gi),
  sitemapLoc: reVarrer('sitemapLoc', /<loc>\s*([^<\s]+)\s*<\/loc>/gi),
  sitemapIndice: reVarrer('sitemapIndice', /Sitemap\s*:\s*(\S+)/gi),
  formulario: reVarrer('formulario', /<form\b([^>]*)>([\s\S]*?)<\/form>/gi),
  scriptSrc: reVarrer('scriptSrc', /<script\b([^>]*?)\bsrc\s*=\s*["']([^"']+)["']([^>]*)>/gi),
  integridade: reVarrer('integridade', /\bintegrity\s*=/i),
  arquivoJs: reVarrer('arquivoJs', /\.js(\?|$)/i),
  linkTag: reVarrer('linkTag', /<link\b([^>]*?)>/gi),
  folhaEstilo: reVarrer('folhaEstilo', /rel\s*=\s*["']?stylesheet/i),
  frameAncestors: reVarrer('frameAncestors', /frame-ancestors/i),
  nosniff: reVarrer('nosniff', /nosniff/i),
  temNumero: reVarrer('temNumero', /\d/),
  cacheLogado: reVarrer('cacheLogado', /no-store|private|no-cache/i),
  cookieSecure: reVarrer('cookieSecure', /;\s*secure/),
  cookieHttpOnly: reVarrer('cookieHttpOnly', /;\s*httponly/),
  cookieSameSite: reVarrer('cookieSameSite', /;\s*samesite/),
  listagem: reVarrer('listagem', /<title>\s*(Index of \/|Directory listing for)/i),
  conteudoMisto: reVarrer('conteudoMisto', /<(?:script|iframe)[^>]+src\s*=\s*["'](http:\/\/[^"']+)/i),
  tipoJson: reVarrer('tipoJson', /json/i),
  tipoFormulario: reVarrer('tipoFormulario', /form-urlencoded/i),
  metodosPerigosos: reVarrer('metodosPerigosos', /PUT|DELETE|TRACE|CONNECT/i),
  traceEco: reVarrer('traceEco', /^TRACE /m),
  graphqlEsquema: reVarrer('graphqlEsquema', /"__schema"|"types"\s*:\s*\[/),
  sourcemapFontes: reVarrer('sourcemapFontes', /"sources"\s*:/),
  sourceMappingUrl: reVarrer('sourceMappingUrl', /[#@]\s*sourceMappingURL\s*=\s*(\S+)/),
  arquivoLido: reVarrer('arquivoLido', /root:[^:]*:0:0:|\[fonts\]|; for 16-bit app support/),
  redirExterno: reVarrer('redirExterno', /^(https?:)?\/\/example\.org/i),
  urlAbsoluta: reVarrer('urlAbsoluta', /^https?:\/\//i),
  pontoAntigo: reVarrer('pontoAntigo', /^(GET|POST|PUT|PATCH|DELETE) (\S+)\s+·\s+parâmetro "([^"]+)"/),
  campoConta: reVarrer('campoConta', /mail|user|login|usuario|cpf|conta|account/i),
  paginaRecuperacao: reVarrer('paginaRecuperacao', /esquec|recuper|forgot|reset|redefin|lost|recovery/i),
  // textoComparavel / respostasDiferentes (reescritas: o RE2 não tem lookahead nem lookbehind)
  tokenVolatil: '(?i)\\b[a-z0-9_-]{8,}\\b',
  divisaoFrases: '([.!?:])\\s+|\\s{2,}',
  espacos: '\\s+',
};
if (!fonte.includes(String.raw`/\b(?=[a-z0-9_-]*\d)[a-z0-9_-]{8,}\b/gi`) || !fonte.includes(String.raw`/(?<=[.!?:])\s+|\s{2,}/`)) throw new Error('textoComparavel/respostasDiferentes mudaram: revise tokenVolatil e divisaoFrases');
const notas = {
  tokenVolatil: 'No JavaScript: /\\b(?=[a-z0-9_-]*\\d)[a-z0-9_-]{8,}\\b/gi. Sem lookahead no RE2: o motor só apaga o trecho achado se ele tiver um dígito (mesmo efeito).',
  divisaoFrases: 'No JavaScript: /(?<=[.!?:])\\s+|\\s{2,}/. Sem lookbehind no RE2: a pontuação é capturada no grupo 1 e o motor a devolve para o fim da frase anterior.',
  geral: 'Expressões na sintaxe do Go (RE2). \\s, \\w, \\d e \\b só tratam ASCII (no JavaScript \\s inclui espaços Unicode, como o espaço não separável).',
};

const motor = {
  versao: 1,
  comentario: 'Conhecimento do motor de varredura: o que procurar e o que enviar. O código Go só sabe COMO testar. Gerado por ferramentas/exportar-regras-motor.mjs; regras próprias em dados/regras/proprias/ somam a estas (ver internal/regras/m1_motor.go).',
  notas,
  ua: S.UA,
  expressoes,
  segredos: S.SEGREDOS.map(([re, nome]) => ({ nome, expressao: goRe(re, nome) })),
  segredosJs: S.SEGREDOS_JS.map(([re, nome]) => ({ nome, expressao: goRe(re, nome) })),
  arquivos: S.ARQUIVOS.map(([caminho, re, tipo]) => ({ caminho, assinatura: goRe(re, caminho), tipo })),
  caminhosApi: S.CAMINHOS_API,
  tempo: { atraso: S.ATRASO, marcador: confere('marcador', '__T__'), sqli: S.SQLI_TEMPO, comando: S.CMD_TEMPO },
  jwtSegredos: S.JWT_SEGREDOS,
  tls: { cifrasFracas: S.CIFRAS_FRACAS, ...conferidos({ cifrasSemPfs: 'AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256', cifrasAntigas: 'DEFAULT@SECLEVEL=0', versaoAntigaMin: 'TLSv1', versaoAntigaMax: 'TLSv1.1', versaoCifraFracaMax: 'TLSv1.2' }), chaveRsaMinima: 2048 },
  cabecalhos: conferidos({ versao: ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'], servidor: ['server', 'x-powered-by'], metodos: ['allow', 'access-control-allow-methods'] }),
  payloads: conferidos({
    marcaPrefixo: 'snd',
    xss: '{marca}"\'<sx>',
    xssEco: '{marca}[^<]{0,12}<sx>',
    sqliErro: '\'"',
    ssti: '{marca}{{13*97}}{marca}${13*97}{marca}',
    sstiEco: '{marca}1261{marca}',
    sstiTrecho: '{marca}1261',
    redirecionamento: 'https://example.org/{marca}',
    ssrfId: '{marca}s{n}',
    ssrfResposta: 'sonda-ssrf-{id}',
    ssrfPortaVariavel: 'SONDA_SSRF_PORTA',
    travessia: ['../../../../../../../../etc/passwd', '..\\..\\..\\..\\..\\..\\windows\\win.ini', '....//....//....//....//....//etc/passwd', '/etc/passwd'],
    crlf: '\r\nSnd-Teste: {marca}',
    crlfCabecalho: 'snd-teste',
    sqliBool: [["' AND '1'='1", "' AND '1'='2"], [' AND 1=1', ' AND 1=2']],
    corsOrigens: ['https://site-malicioso.example', 'null'],
    graphqlConsulta: '{__schema{types{name}}}',
    graphqlCaminhos: ['/graphql', '/api/graphql', '/v1/graphql', '/query'],
    graphqlNaPasta: 'graphql',
    hostHeader: '{marca}.example.com',
    hostEco: 'https?://{host}',
    usuarioFalso: 'naoexiste_{marca}',
    emailFalso: 'naoexiste.{marca}@exemplo.com.br',
    senhaErrada: 'ErradaSnd{n}',
    sementes: ['robots.txt', 'sitemap.xml'],
  }),
  marcaBytes: 4,
  limites: {
    requisicoesSimultaneas: 4, redirecionamentos: 6, relogins: 3, tentativasLogin: 6, loginLentoMs: 4000, totpPassoMs: 30000, totpFolgaMs: 300,
    fila: 2000, lote: 4, paginasLogadas: 200, scripts: 40, rotasSemAutenticacao: 30, paginasNavegador: 20, paginasExtrasNavegador: 20,
    paginasControleAcesso: 40, diferencaAcesso: 0.35, pastasListagem: 20, pontos: 60, parametrosPorPonto: 10, pontosReteste: 20,
    testesCegos: 15, corpoMinimoBool: 50, boolIgual: 0.05, boolDiferente: 0.25, tempoBaseFator: 600, tempoAtrasoFator: 900, tempoDiferencaFator: 700,
    ssrfEsperaMs: 2500, ssrfConexaoMs: 5000, ssrfIdMax: 60, evidencia: 600, evidenciaComponente: 1500, chaveEvidencia: 80, pistaLogin: 200,
    trechoAntes: 80, trechoDepois: 160, segredoMostra: 10, segredoJsMostra: 12, fraseCorte: 120,
  },
  pacote: {
    comentario: 'Atualização automática das regras: regras.tar.gz + regras.tar.gz.sig (endereço pacoteRegras em servicos.json). Tamanhos em bytes.',
    esperaInicialMs: 300000, esperaVariavel: 'SONDA_REGRAS_ESPERA', intervaloHoras: 24, tempoLimiteMs: 120000,
    maxPacote: 8388608, maxArquivo: 4194304, maxTotal: 16777216, maxProprio: 1048576,
  },
  mensagens: conferidos({
    faseForcaBruta: 'Testando limite de tentativas de login',
    faseLogin: 'Fazendo login',
    faseHttps: 'Verificando HTTPS',
    fasePortas: 'Conferindo portas de serviços internos',
    faseEmail: 'Conferindo o e-mail do domínio',
    faseRobots: 'Lendo robots.txt e sitemap',
    faseRastreando: 'Rastreando páginas ({n})',
    faseApi: 'Procurando a especificação da API (Swagger/OpenAPI)',
    faseNavegador: 'Abrindo as páginas num navegador ({n} de {total})',
    faseAcesso: 'Testando controle de acesso',
    faseAcessoN: 'Testando controle de acesso ({n})',
    faseArquivos: 'Procurando arquivos expostos',
    faseJs: 'Analisando arquivos JavaScript',
    faseParametros: 'Testando parâmetros ({n} de {total})',
    faseNuclei: 'Rodando templates do Nuclei (se instalado)',
    faseFim: 'Finalizando',
    cancelada: 'cancelada',
    loginSemResposta: 'A página de login não respondeu.',
    loginSemFormulario: 'Não achei formulário com campo de senha em {url}.',
    loginSemUsuario: 'Achei o campo de senha, mas não o campo de usuário.',
    loginEnvioSemResposta: 'O envio do login não teve resposta.',
    loginPedeCodigo: 'O sistema pediu o código de verificação (2 fatores). Cadastre o segredo do app autenticador do usuário de teste no sistema.',
    loginCodigoSemResposta: 'O envio do código de verificação não teve resposta.',
    loginCodigoRecusado: 'O código de verificação foi recusado. Confira o segredo cadastrado e se o relógio do servidor da Sonda está certo.',
    loginRecusado: 'O sistema voltou para a tela de login: usuário ou senha recusados (ou o login exige captcha/2 fatores).',
    loginEntrou: 'Entrou como {usuario} (campos "{campoUsuario}" e "{campoSenha}"{comCodigo}).',
    loginComCodigo: ', com o código de verificação',
    loginPaginaQuebrou: '{detalhe} Atenção: a página aberta depois do login ({caminho}) respondeu HTTP {status}, um erro do próprio sistema.',
    loginSemSessao: 'O login respondeu HTTP {status} e nenhuma sessão foi criada.{pista}',
    loginPista: ' Resposta do sistema: "{pista}"',
    sessaoFixa: 'Cookie "{cookie}" não mudou após o login',
    forcaBruta: '{n} tentativas de senha errada sem bloqueio, atraso nem captcha',
    enumeracaoLogin: 'Usuário que não existe: {a} · usuário que existe, com senha errada: {b}',
    diferencaFrase: '"{frase}"',
    diferencaSemMensagem: '(sem mensagem)',
    diferencaStatus: 'HTTP {status}',
    tlsSemConexao: 'Não foi possível abrir conexão TLS',
    tlsVence: 'Vence em {vence} ({quando}). Emitido por {emissor}.',
    tlsHoje: 'hoje',
    tlsAmanha: 'amanhã',
    tlsDaquiA: 'daqui a {dias} dias',
    tlsTitulo: 'Certificado HTTPS vence em {prazo}',
    tlsMenosDeUmDia: 'menos de 1 dia',
    tlsUmDia: '1 dia',
    tlsDias: '{dias} dias',
    tlsChaveFraca: 'Chave RSA de {bits} bits',
    tlsAceitou: 'Aceitou {cifra}',
    tlsCifraFraca: 'cifra fraca',
    tlsTrocaRsa: 'troca de chave RSA',
    senhaSemHttps: 'Formulário envia para {acao}',
    semCsrf: 'Formulário POST sem token anti-CSRF; confira também o SameSite do cookie de sessão',
    scriptSemSri: 'Script externo sem integrity: {url}',
    estiloSemSri: 'Estilo externo sem integrity: {url}',
    vistoScript: 'script carregado de {url}',
    vistoEstilo: 'estilo carregado de {url}',
    vistoCabecalho: 'cabeçalho {cabecalhos}',
    vistoJs: 'arquivo JavaScript do site',
    separadorCabecalhos: ' · ',
    cacheLogado: 'Cache-Control: {valor}',
    ausente: '(ausente)',
    cookie: 'Cookie: {nome}',
    segredoMascarado: '{nome}: {inicio}… (mascarado)',
    apiNaoJson: 'A especificação não está em JSON. A Sonda lê só JSON (a maioria das ferramentas também publica nesse formato).',
    apiDocExposta: '{versao}, {n} rotas',
    apiOpenapi: 'OpenAPI {versao}',
    apiSwagger: 'Swagger {versao}',
    apiRotas: '{n} {rotas} de {url}',
    apiRotaLida: 'rota lida',
    apiRotasLidas: 'rotas lidas',
    apiSemAutenticacao: 'Respondeu HTTP 200 sem credencial nenhuma ({bytes} bytes)',
    apiSemAutenticacaoOnde: 'GET {url}',
    apiNaoAchada: 'Não achei a especificação em {url}.',
    navegadorPaginasNovas: ' {n} páginas novas rastreadas.',
    semAutenticacao: 'Abriu sem login nenhum e mostrou a página da área logada (com o link de sair)',
    acessoIndevido: 'O usuário "{usuario2}" abriu esta página digitando o endereço; ela só aparece nos menus de "{usuario}"',
    arquivoExposto: 'HTTP 200 · {bytes} bytes · conteúdo confirmado (não copiado para o relatório)',
    corsNull: 'Access-Control-Allow-Origin: null',
    corsAberto: 'Origin: {origem} → Access-Control-Allow-Origin: {acao}, Allow-Credentials: true',
    metodosAllow: 'Allow: {allow}',
    traceEco: 'TRACE devolve a requisição (Cross-Site Tracing)',
    graphql: 'A introspecção respondeu o esquema completo da API',
    hostHeader: 'O valor enviado no cabeçalho Host voltou num link/redirect da resposta',
    jwtSemAssinatura: 'o sistema emite o token sem assinatura (alg: none)',
    jwtSegredoFraco: 'assinado com o segredo fraco "{segredo}"',
    sourcemap: 'O source map reconstrói o código-fonte original',
    pontoParametro: '{metodo} {url}  ·  parâmetro "{nome}"',
    redirLocation: 'Location: {location}',
    ssrfDireto: 'O servidor buscou {alvo} (um endereço da Sonda) e devolveu o conteúdo na resposta.',
    ssrfCego: 'O servidor buscou sozinho {alvo} (um endereço da Sonda), num pedido vindo de {ip}. Não mostrou o conteúdo, mas faz pedidos para onde mandarem.',
    ssrfIpDesconhecido: 'endereço desconhecido',
    crlf: 'Quebra de linha no parâmetro virou um cabeçalho de resposta novo',
    sqliBool: 'A resposta muda conforme a condição SQL é verdadeira ou falsa (confirmado em dois testes)',
    atrasoControlado: 'Atraso controlado: {comAtraso}s com espera de {atraso}s contra {semAtraso}s com espera de 0s',
    recuperacao: 'Conta que não existe: {a} · conta que existe: {b}',
  }),
};
for (const [k, v] of Object.entries(motor.tempo)) if (Array.isArray(v)) for (const p of v) confere(k, p);

// ---------- motor-componentes.json ----------
// Ciclos: o JavaScript percorre as chaves com número inteiro primeiro (em ordem crescente) e depois as outras na ordem
// do arquivo. O Go aplica a mesma regra ao ler, então a ordem aqui é só a do objeto.
const componentes = Object.entries(S.COMPONENTES).map(([chave, c]) => {
  const out = { chave, nome: c.nome };
  for (const k of ['npm', 'cpe', 'eol', 'servidor', 'semSuporteSev', 'migrar']) if (c[k] !== undefined) out[k] = c[k];
  for (const onde of ['js', 'url', 'cabecalho']) if (c[onde]) out[onde] = goAssinatura(c[onde], `${chave}.${onde}`);
  if (c.ciclos) out.ciclos = c.ciclos;
  out.falhas = c.falhas.map(([id, sev, faixas, resumo]) => [id, sev, faixas, resumo]);
  return out;
});
const textos = conferidos({
  distro: S.DISTRO,
  riscoDistro: 'O cabeçalho indica o {nome} {versao} empacotado por uma distribuição Linux, que costuma corrigir as falhas sem mudar o número da versão. Por isso a gravidade foi limitada a média: confirme se os pacotes do servidor estão atualizados. ',
  riscoFalhas: 'O sistema usa {nome} {versao}, que tem {quantas} (CVE). Quem ataca procura justamente essas versões, porque o caminho para explorar já é conhecido.',
  umaFalha: 'uma falha de segurança publicada',
  variasFalhas: '{n} falhas de segurança publicadas',
  riscoSemSuporte: 'O sistema usa {nome} {versao}, que não recebe mais correções de segurança. Qualquer falha descoberta daqui em diante fica aberta para sempre.',
  exploradas: ' {quantas} em ataques reais (lista do governo americano, CISA).',
  umaExplorada: 'Uma delas já foi usada',
  variasExploradas: '{n} delas já foram usadas',
  corrigirRamo: 'Atualizar o {nome} para uma versão com suporte ({ramo} ou mais nova).',
  corrigirVersao: 'Atualizar o {nome} para a versão {versao} ou mais nova.',
  corrigirMaisNova: 'Atualizar o {nome} para a versão mais nova.',
  corrigirMaisNovaDoRamo: 'Atualizar o {nome} para a versão mais nova do ramo (no mínimo {versao}).',
  tituloFalhas: '{nome} {versao} com falha{s} conhecida{s}',
  plural: 's',
  tituloSemSuporte: '{nome} {versao} sem suporte',
  resumoExplorada: '{resumo} (explorada na prática)',
  visto: 'Visto em: {visto}',
  linhaCve: '{cve} ({sev}): {resumo}',
  maisFalhas: '… e mais {n} falhas publicadas para esta versão.',
  semSuporte: 'Sem suporte{desde} ({nome} {ramo})',
  semSuporteDesde: ' desde {data}',
});
const regrasComponentes = {
  versao: 1,
  comentario: 'Componentes com falha conhecida (CVE) ou sem suporte. Assinaturas: js = comentário de licença no .js; url = endereço do script/estilo; cabecalho = Server/X-Powered-By. falhas: [CVE, gravidade, faixas [desde (inclusive, null = qualquer), até (exclusive), marcas: "i" = até inclusive, "x" = desde exclusive], resumo]. ciclos: ramo -> data do fim das correções. Fontes da base baixada todo dia: npm (OSV), cpe (NVD), eol (endoflife.date).',
  nivelSev: S.NIVEL_SEV,
  maxCves: S.MAX_CVES,
  folgaSuporteDias: 180,
  semSuporteSev: { servidor: 'alta', biblioteca: 'média' },
  limiteSev: 'média',
  tags: confere('tags', 'cve,outdated'),
  cwes: [1395],
  explorada: goRe(/explorada/i, 'explorada'),
  textos,
  componentes,
  base: {
    comentario: 'Base de falhas baixada (OSV, NVD, endoflife.date). Endereços em servicos.json (osv, nvd, endoflife).',
    arquivo: 'base-falhas.json',
    severidade: { CRITICAL: 'crítica', HIGH: 'alta', MODERATE: 'média', MEDIUM: 'média', LOW: 'baixa' },
    severidadePadrao: 'média',
    pausaNvdMs: 7000, pausaNvdVariavel: 'SONDA_NVD_PAUSA', nvdPorPagina: 2000, nvdMaxInicio: 20000, osvMaxPaginas: 20, tempoLimiteMs: 120000,
    validadeHoras: 22, conferirHoras: 3, esperaInicialMs: 120000, esperaInicialVariavel: 'SONDA_BASE_ESPERA',
    osvEcossistema: 'npm', osvTiposFaixa: ['SEMVER', 'ECOSYSTEM'], cpePrefixo: 'cpe:2.3:a:', nvdRejeitada: '(?i)rejected', semFim: '9999-12-31',
    resumoMax: 300, idMax: 40, userAgent: 'sonda',
    nenhumaFonte: 'nenhuma fonte respondeu (o servidor tem acesso à internet?)',
  },
};
if (!fonte.includes("'nenhuma fonte respondeu (o servidor tem acesso à internet?)'") && !(await readFile(new URL('../app/atualizacao.js', import.meta.url), 'utf8')).includes(regrasComponentes.base.nenhumaFonte)) throw new Error('mensagem da base mudou');

await gravar('motor.json', motor);
await gravar('motor-componentes.json', regrasComponentes);
console.log('ok:', Object.keys(expressoes).length, 'expressões,', motor.arquivos.length, 'arquivos,', componentes.length, 'componentes,', Object.keys(motor.mensagens).length, 'mensagens');
