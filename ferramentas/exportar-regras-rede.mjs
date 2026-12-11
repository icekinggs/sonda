// Gera internal/regras/padrao/rede.json (cliente HTTP, TLS, APIs, descoberta de nomes, portas, tomada de
// subdomínio e e-mail do domínio) a partir do scanner.js, para a versão em Go não errar na cópia.
// Uso: node ferramentas/exportar-regras-rede.mjs
// Expressões que o RE2 do Go não aceita (lookahead) são reescritas aqui, conferindo o texto original:
// se o scanner.js mudar, o script para e pede revisão.
import { writeFile, readFile } from 'node:fs/promises';
import { carimbar } from './carimbar-regras.mjs';
const S = await import('../app/scanner.js');
const fonte = await readFile(new URL('../app/scanner.js', import.meta.url), 'utf8');
const destino = new URL('../internal/regras/padrao/rede.json', import.meta.url);

const pegar = (re, nome) => { const m = re.exec(fonte); if (!m) throw new Error('não achei ' + nome + ' no scanner.js'); return m; };
const literal = txt => new Function('return (' + txt + ')')();
// Expressão do JavaScript → sintaxe do Go (flags viram (?i), (?m)). Lookaround não existe no RE2.
const goRe = re => {
  if (/\(\?[=!<]/.test(re.source)) throw new Error('expressão com lookaround precisa ser reescrita: ' + re.source);
  const f = [...re.flags].filter(x => 'ims'.includes(x)).join('');
  return (f ? `(?${f})` : '') + re.source;
};
const exigir = (trecho, nome) => { if (!fonte.includes(trecho)) throw new Error(`${nome} mudou no scanner.js: revise a cópia`); };

// ---------- Cliente HTTP ----------
const ua = literal(pegar(/const UA = ('[^']+');/, 'UA')[1]);
const cab = pegar(/accept: ('[^']+'), 'accept-language': ('[^']+')/, 'cabeçalhos do pedir');

// ---------- Formulários: como reconhecer usuário e código de verificação ----------
const fForm = pegar(/function formularios\(html, base\) \{([^]*?)\n\}/, 'formularios')[1];
const reCod = pegar(/\(\/one-time-code\/i\.test\(attr\(i\[1\], 'autocomplete'\) \|\| ''\) \|\| (\/[^/]+\/i)\.test\(nome\)\) && !(\/[^/]+\/i)\.test\(nome\)/, 'código')
const reUsuario = pegar(/\(!usuario \|\| (\/[^/]+\/i)\.test\(nome\)/, 'usuário')[1];
const padroes = pegar(/\?\? \(\['checkbox', 'radio'\]\.includes\(tipo\) \? ('[^']+') : tipo === 'email' \? ('[^']+') : tipo === 'number' \? ('[^']+') : ('[^']+')\)/, 'valores padrão');
if (!fForm.includes('one-time-code')) throw new Error('formularios mudou');

// ---------- JWT ----------
const jwtSegredos = literal(pegar(/const JWT_SEGREDOS = (\[[^\]]+\]);/, 'JWT_SEGREDOS')[1]);

// ---------- TLS ----------
// Código de cada cifra (IANA) pelo nome do OpenSSL, para montar o ClientHello à mão.
const CODIGOS = {
  'ECDHE-ECDSA-AES256-SHA': 'c00a', 'ECDHE-RSA-AES256-SHA': 'c014', 'DHE-RSA-AES256-SHA': '0039',
  'ECDHE-ECDSA-AES128-SHA': 'c009', 'ECDHE-RSA-AES128-SHA': 'c013', 'DHE-RSA-AES128-SHA': '0033',
  'AES256-SHA': '0035', 'AES128-SHA': '002f', 'CAMELLIA256-SHA': '0084', 'CAMELLIA128-SHA': '0041',
  'DES-CBC3-SHA': '000a', 'ECDHE-RSA-DES-CBC3-SHA': 'c012', 'EDH-RSA-DES-CBC3-SHA': '0016',
  'RC4-SHA': '0005', 'RC4-MD5': '0004', 'ECDHE-RSA-RC4-SHA': 'c011', 'NULL-SHA': '0002', 'NULL-MD5': '0001',
  'NULL-SHA256': '003b', 'EXP-RC4-MD5': '0003', 'EXP-DES-CBC-SHA': '0008', 'DES-CBC-SHA': '0009',
  'AES128-GCM-SHA256': '009c', 'AES256-GCM-SHA384': '009d', 'AES128-SHA256': '003c', 'AES256-SHA256': '003d',
};
const cifras = lista => lista.map(nome => { if (!CODIGOS[nome]) throw new Error('cifra sem código: ' + nome); return { nome, codigo: CODIGOS[nome] }; });
const fracas = literal(pegar(/const CIFRAS_FRACAS = ('[^']+');/, 'CIFRAS_FRACAS')[1]).replace(/@SECLEVEL=\d/, '').split(':');
const semPfs = pegar(/const semPfs = await conectarTls\(host, port, \{ maxVersion: 'TLSv1\.2', ciphers: '([^']+)' \}\)/, 'semPfs')[1].split(':');
exigir("{ minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' }", 'teste de TLS antigo');
// Extensões do ClientHello (hex): grupos de curva, formatos de ponto, algoritmos de assinatura e renegociação segura.
const grupos = { tipo: '000a', dados: '000a001d001700180019001e' };
const pontos = { tipo: '000b', dados: '0100' };
const assinaturas = { tipo: '000d', dados: '001a0401050106010403050306030804080508060201020302020402' };
const renegociacao = { tipo: 'ff01', dados: '00' };
// "DEFAULT@SECLEVEL=0" do OpenSSL com TLS 1.0/1.1: tudo que esses protocolos negociam.
const antigas = ['ECDHE-ECDSA-AES256-SHA', 'ECDHE-RSA-AES256-SHA', 'DHE-RSA-AES256-SHA', 'ECDHE-ECDSA-AES128-SHA', 'ECDHE-RSA-AES128-SHA',
  'DHE-RSA-AES128-SHA', 'AES256-SHA', 'AES128-SHA', 'CAMELLIA256-SHA', 'CAMELLIA128-SHA', 'DES-CBC3-SHA', 'ECDHE-RSA-DES-CBC3-SHA', 'EDH-RSA-DES-CBC3-SHA',
  'RC4-SHA', 'RC4-MD5', 'ECDHE-RSA-RC4-SHA'];
const prazo = pegar(/const sev = dias <= (\d+) \? '([^']+)' : dias <= (\d+) \? '([^']+)' : dias <= (\d+) \? '([^']+)' : null;/, 'prazo do certificado');

// ---------- Nuclei ----------
const fNuclei = pegar(/function nuclei\(alvo, cabecalhos, add, sinal, template = null\) \{([^]*?)\n\}/, 'nuclei')[1];
const sevNuclei = literal(pegar(/const sev = (\{ critical[^}]+\});/, 'gravidades do Nuclei')[1]);
const argsNuclei = literal(pegar(/const args = (\['-u', alvo, [^\]]+\]);/, 'argumentos do Nuclei')[1].replace('alvo', "'{alvo}'"));
if (!fNuclei.includes("args.push('-id', template)") || !fNuclei.includes("args.push('-H', `${k}: ${v}`)") || !fNuclei.includes("process.env.NUCLEI_BIN || 'nuclei'")) throw new Error('nuclei mudou');

// ---------- APIs ----------
const caminhosApi = literal(pegar(/const CAMINHOS_API = (\[[^\]]+\]);/, 'CAMINHOS_API')[1]);
const exemplos = literal(pegar(/return (\{ email: [^}]+\})\[s\.format\] \|\| 'teste';/, 'exemplos por formato')[1]);
const metodosApi = literal(pegar(/for \(const metodo of (\['get'[^\]]+\])\)/, 'métodos da API')[1]);

// ---------- Descoberta de nomes ----------
// DOMINIO_OK começa com (?=.{3,253}$): o tamanho vira min/max conferido no código.
const DOMINIO_LOOKAHEAD = '^(?=.{3,253}$)';
if (!S.DOMINIO_OK.source.startsWith(DOMINIO_LOOKAHEAD)) throw new Error('DOMINIO_OK mudou: revise a reescrita');
const dominioOk = { expressao: '^' + S.DOMINIO_OK.source.slice(DOMINIO_LOOKAHEAD.length), min: 3, max: 253 };
const crt = pegar(/fetch\(`\$\{base\}\?q=\$\{encodeURIComponent\('([^']+)' \+ dominio\)\}&output=json`/, 'consulta ao crt.sh');

// ---------- Portas ----------
const portas = literal(pegar(/const PORTAS = (\[[^]*?\n\]);/, 'PORTAS')[1]).map(([porta, nome, teste]) => {
  const x = { porta, nome };
  if (teste && teste.startsWith('http:')) { const [, caminho, padrao] = teste.split(':'); x.http = { caminho, espera: '(?m)' + padrao }; }
  else if (teste) x.teste = teste;
  return x;
});
const fServ = pegar(/async function servicoSemSenha\(host, porta, teste\) \{([^]*?)\n\}/, 'servicoSemSenha')[1];
const semSenha = {};
for (const m of fServ.matchAll(/if \(teste === '(\w+)'\) \{ const r = await conversar\(host, porta, '([^']+)'\); return (\/[^/]+\/m?)\.test\(r \|\| ''\) && '([^']+)'; \}/g))
  semSenha[m[1]] = { envio: m[2].replace(/\\r/g, '\r').replace(/\\n/g, '\n'), espera: goRe(literal(m[3])), diz: m[4] };
if (Object.keys(semSenha).length !== 2) throw new Error('servicoSemSenha mudou');
const locais = literal(pegar(/if \(!lista && \((\/[^\n]+?\/)\.test\(host\)\)\) return \[\];/, 'endereço local')[1]);

// ---------- Tomada de subdomínio ----------
const provedores = literal(pegar(/const PROVEDORES_TOMADA = (\[[^]*?\n\]);/, 'PROVEDORES_TOMADA')[1])
  .map(([re, provedor, pagina]) => ({ nome: goRe(re), provedor, ...(pagina && { pagina: goRe(pagina) }) }));

// ---------- E-mail do domínio ----------
const segundo = /^\^\((.+)\)\$$/.exec(literal(pegar(/const SEGUNDO_NIVEL = (\/[^\n]+\/);/, 'SEGUNDO_NIVEL')[1]).source)[1].split('|');
const cadastro = JSON.parse(await readFile(new URL('../internal/regras/padrao/cadastro.json', import.meta.url), 'utf8')).segundoNivel.rotulos;
const internos = /\\\.\((.+)\)\$/.exec(pegar(/(\/\\\.\(local\|[^\n]+?\$\/)\.test\(host\)/, 'domínios internos')[1])[1].split('|');
exigir("/^v=spf1(\\s|$)/i", 'SPF'); exigir("/(^|\\s)([+?~-]?)all(\\s|$)/i", 'SPF all'); exigir("/redirect=/i", 'SPF redirect');
exigir("/^v=DMARC1/i", 'DMARC'); exigir("/(?:^|;)\\s*p\\s*=\\s*(\\w+)/i", 'DMARC p');

const regras = {
  versao: 1,
  comentario: 'Rede: cliente HTTP do motor, TLS, Nuclei, APIs (OpenAPI), descoberta de nomes, portas de serviços internos, tomada de subdomínio e e-mail do domínio. Gerado por ferramentas/exportar-regras-rede.mjs.',
  cliente: {
    comentario: 'Cabeçalhos que toda requisição do motor manda (navegador comum + "Sonda" no fim). Limites iguais aos da versão em JavaScript.',
    agente: ua, aceitar: literal(cab[1]), idioma: literal(cab[2]), tipoFormulario: 'application/x-www-form-urlencoded',
    tempoMs: 15000, maxCorpo: 2000000,
  },
  formularios: {
    comentario: 'Como reconhecer o campo do usuário e o do código de verificação (2 fatores), e o valor de exemplo de cada tipo de campo.',
    nomeUsuario: goRe(literal(reUsuario)), nomeCodigo: goRe(literal(reCod[1])), naoCodigo: goRe(literal(reCod[2])), autocompleteCodigo: '(?i)one-time-code',
    valorMarcado: literal(padroes[1]), valorEmail: literal(padroes[2]), valorNumero: literal(padroes[3]), valorTexto: literal(padroes[4]),
  },
  jwt: { comentario: 'Segredos de assinatura de JWT mais comuns: se o token do sistema bater com um destes, ele é forjável.', segredos: jwtSegredos },
  tls: {
    comentario: 'Prazo do certificado (gravidade por dias até vencer) e as sondas de protocolo antigo, cifra fraca e troca de chave sem sigilo (ClientHello montado com estes bytes).',
    prazo: [[+prazo[1], prazo[2]], [+prazo[3], prazo[4]], [+prazo[5], prazo[6]]].map(([dias, sev]) => ({ dias, sev })),
    tempoMs: 8000,
    sondas: {
      antigo: { versaoRegistro: '0301', versaoHello: '0302', versoesAceitas: ['0301', '0302'], cifras: cifras(antigas), extensoes: [grupos, pontos, renegociacao] },
      cifraFraca: { versaoRegistro: '0301', versaoHello: '0303', versoesAceitas: ['0303'], cifras: cifras(fracas), extensoes: [grupos, pontos, assinaturas, renegociacao] },
      semPfs: { versaoRegistro: '0301', versaoHello: '0303', versoesAceitas: ['0303'], cifras: cifras(semPfs), extensoes: [assinaturas, renegociacao] },
    },
  },
  nuclei: {
    comentario: 'Nuclei opcional: executável (variável de ambiente, pasta ao lado da Sonda ou PATH), argumentos ({alvo} = endereço) e gravidades.',
    executavel: 'nuclei', variavel: 'NUCLEI_BIN', pasta: 'bin', argumentos: argsNuclei, argumentoTemplate: '-id', argumentoCabecalho: '-H',
    gravidades: sevNuclei, riscoPadrao: 'Detectado por template do Nuclei.', correcaoPadrao: 'Ver as referências do template {id}.',
  },
  api: {
    comentario: 'Onde as ferramentas mais comuns publicam a especificação Swagger/OpenAPI e os valores de exemplo por formato.',
    caminhos: caminhosApi, metodos: metodosApi, exemplosFormato: exemplos, valorTexto: 'teste', maxRotas: 300, maxPropriedades: 30,
  },
  descoberta: {
    comentario: 'Nomes do domínio nos certificados públicos (crt.sh). {q} = prefixo + domínio. Nome esquecido = homologação, teste, admin etc.',
    dominioOk, nomeEsquecido: goRe(S.NOME_ESQUECIDO), prefixoConsulta: crt[1], consulta: '?q={q}&output=json',
    maxNomes: 1000, maxResposta: 40 * 1024 * 1024, tempoMs: 60000, dnsPorVez: 16, dnsTempoMs: 3000,
  },
  portas: {
    comentario: 'Portas de serviços internos: só conexão TCP e um comando de leitura inofensivo. "teste" aponta para semSenha; "http" faz GET no caminho e procura a expressão no corpo.',
    lista: portas, semSenha, enderecoLocal: goRe(locais), tempoMs: 2500, maxDados: 4096,
  },
  tomada: {
    comentario: 'Provedores de nuvem onde um CNAME pendurado pode ser tomado: expressão do alvo do CNAME e, se houver, o texto da página quando o serviço não existe mais.',
    provedores, maxSaltos: 6, dnsTempoMs: 3000, paginaTempoMs: 8000, agente: 'Sonda', maxPagina: 65536,
  },
  email: {
    comentario: 'SPF e DMARC do domínio. segundoNivel soma-se aos rótulos de cadastro.json (empresa.com.br tem 3 partes). Domínios internos não são consultados.',
    segundoNivel: segundo.filter(x => !cadastro.includes(x)), internos,
    spf: '(?i)^v=spf1(\\s|$)', spfTodos: '(?i)(^|\\s)([+?~-]?)all(\\s|$)', spfRedirect: '(?i)redirect=', dmarc: '(?i)^v=DMARC1', dmarcPolitica: '(?i)(?:^|;)\\s*p\\s*=\\s*(\\w+)',
    dnsTempoMs: 5000,
  },
};
await writeFile(destino, JSON.stringify(regras, null, 1) + '\n');
console.log('ok: rede.json com', portas.length, 'portas,', provedores.length, 'provedores,', caminhosApi.length, 'caminhos de API');
await carimbar(); // regras mudaram: data nova no padrao/pacote.json
