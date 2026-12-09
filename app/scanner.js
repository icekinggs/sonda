// Motor de varredura: rastreia a aplicação e testa as falhas web mais comuns (OWASP Top 10).
// Só envia payloads inofensivos: nada de DoS, nada que apague dados. Formulários POST só se pedido.
import tls from 'node:tls';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { spawn } from 'node:child_process';
import { randomBytes, createHmac } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const SEVERIDADES = ['crítica', 'alta', 'média', 'baixa', 'info'];
const c = (sev, titulo, risco, correcao) => ({ sev, titulo, risco, correcao });

export const CATALOGO = {
  sqli: c('crítica', 'Possível SQL Injection', 'Um caractere especial no parâmetro fez o banco de dados devolver erro. Normalmente dá para manipular a consulta e ler ou apagar dados do banco.', 'Usar consultas parametrizadas (prepared statements / ORM) em vez de montar SQL juntando texto. Nunca mostrar erro do banco para o usuário.'),
  path_traversal: c('crítica', 'Leitura de arquivos do servidor (path traversal)', 'Trocando o nome do arquivo por ../../ foi possível ler arquivos do sistema operacional.', 'Não usar o valor recebido como caminho de arquivo. Usar uma lista fixa de arquivos permitidos ou um ID que aponta para o arquivo.'),
  ssti: c('crítica', 'Injeção em template (SSTI)', 'O servidor calculou uma conta enviada no parâmetro. Em geral isso permite executar comandos no servidor.', 'Nunca montar o template com texto do usuário; passar o valor como variável para o template.'),
  segredo_exposto: c('crítica', 'Segredo exposto no código da página', 'Uma chave ou senha aparece no HTML/JavaScript que qualquer visitante baixa.', 'Revogar a chave agora e gerar outra. Segredo fica só no servidor (variável de ambiente / cofre), nunca no front-end.'),
  arquivo_sensivel: c('crítica', 'Arquivo sensível acessível publicamente', 'Arquivo de configuração, backup ou repositório está sendo servido para qualquer um. Costuma ter senha de banco e chaves.', 'Tirar o arquivo da pasta pública e bloquear o caminho no servidor web. Trocar toda senha que estava nele.'),
  xss_refletido: c('alta', 'XSS refletido', 'O texto enviado no parâmetro volta na página sem tratamento. Um link malicioso roda JavaScript no navegador da vítima e pode roubar a sessão.', 'Escapar toda saída no HTML (o template engine faz isso se não for desligado) e ativar Content-Security-Policy.'),
  cors_aberto: c('alta', 'CORS aceita qualquer site com credenciais', 'Qualquer site pode fazer requisições como o usuário logado e ler as respostas.', 'Responder Access-Control-Allow-Origin só para uma lista fixa de domínios da empresa.'),
  tls_invalido: c('alta', 'Certificado HTTPS inválido', 'O navegador mostra alerta, os usuários se acostumam a ignorar e isso facilita interceptação.', 'Instalar certificado válido (Let\'s Encrypt é grátis) com renovação automática.'),
  senha_sem_https: c('alta', 'Formulário de senha sem HTTPS', 'A senha sai do navegador em texto puro.', 'Servir a página e o destino do formulário somente por HTTPS.'),
  painel_diagnostico: c('alta', 'Página de diagnóstico exposta', 'Páginas como phpinfo, server-status ou actuator mostram configuração interna e às vezes senhas.', 'Desativar em produção ou restringir por IP/login.'),
  sem_https: c('média', 'Site sem HTTPS', 'Tudo trafega em texto puro: senhas e cookies podem ser lidos por quem estiver na mesma rede.', 'Ativar HTTPS e redirecionar todo HTTP para HTTPS.'),
  tls_antigo: c('média', 'Aceita TLS 1.0/1.1', 'Versões antigas do TLS têm falhas conhecidas.', 'Aceitar somente TLS 1.2 e 1.3.'),
  sem_hsts: c('média', 'Falta HSTS', 'Sem Strict-Transport-Security, o primeiro acesso pode ser rebaixado para HTTP por um atacante na rede.', 'Enviar Strict-Transport-Security: max-age=31536000; includeSubDomains'),
  sem_csp: c('média', 'Falta Content-Security-Policy', 'Sem CSP, qualquer falha de XSS vira execução de script livre.', 'Definir Content-Security-Policy começando por default-src \'self\' e ir liberando só o necessário.'),
  sem_clickjacking: c('média', 'Página pode ser embutida em outro site (clickjacking)', 'Um site falso coloca sua página num iframe invisível e engana o usuário para clicar em botões.', 'Enviar Content-Security-Policy: frame-ancestors \'self\' (ou X-Frame-Options: DENY).'),
  cookie_sem_secure: c('média', 'Cookie sem a flag Secure', 'O cookie pode vazar em alguma requisição HTTP.', 'Marcar o cookie com Secure.'),
  cookie_sem_httponly: c('média', 'Cookie de sessão acessível por JavaScript', 'Sem HttpOnly, um XSS rouba a sessão do usuário.', 'Marcar o cookie de sessão com HttpOnly.'),
  enumeracao_login: c('média', 'O login revela quais usuários existem', 'A mensagem de erro muda quando o usuário existe ("senha incorreta") e quando não existe ("usuário não encontrado"). Quem ataca descobre os logins válidos e concentra as tentativas de senha neles.', 'Responder sempre a mesma mensagem, como "Usuário ou senha incorretos", com o mesmo código HTTP e o mesmo tempo de resposta.'),
  recuperacao_revela: c('média', 'O "esqueci a senha" revela quais usuários existem', 'A recuperação de senha responde diferente para quem tem conta e para quem não tem. Quem ataca descobre os e-mails cadastrados e usa a lista em phishing ou em tentativas de senha.', 'Responder sempre "Se o endereço estiver cadastrado, você vai receber um e-mail", tenha conta ou não, no mesmo tempo.'),
  ssrf: c('alta', 'O servidor busca endereços que mandarem (SSRF)', 'Dá para usar o servidor do sistema para alcançar a rede interna da empresa, painéis administrativos que não aparecem na internet e as credenciais da nuvem (endereço de metadados 169.254.169.254).', 'Não buscar endereços vindos do usuário. Se precisar, aceite só uma lista fixa de domínios e bloqueie endereços internos (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 e 169.254.0.0/16), também depois de redirecionamentos.'),
  open_redirect: c('média', 'Redirecionamento aberto', 'Dá para criar um link com o domínio da empresa que leva para um site falso (muito usado em phishing).', 'Só redirecionar para caminhos internos ou uma lista fixa de domínios.'),
  erro_detalhado: c('média', 'Mensagem de erro detalhada', 'Stack trace / erro de banco mostra tecnologia, caminhos e trechos de código para o atacante.', 'Desligar modo debug em produção e mostrar uma página de erro genérica.'),
  listagem_diretorio: c('média', 'Listagem de diretório ativada', 'Qualquer um vê todos os arquivos da pasta, inclusive os que não têm link.', 'Desativar autoindex / Options -Indexes no servidor web.'),
  conteudo_misto: c('média', 'Script carregado por HTTP numa página HTTPS', 'Quem estiver na rede pode trocar o script e controlar a página.', 'Carregar todo recurso por HTTPS.'),
  cors_null: c('média', 'CORS aceita a origem "null"', 'Iframes com sandbox e arquivos locais enviam origem null, então um atacante consegue ler respostas.', 'Nunca liberar a origem null.'),
  servico_sem_senha: c('crítica', 'Serviço aberto na internet sem senha', 'Um banco de dados ou serviço interno responde a comandos sem pedir senha. Qualquer pessoa na internet pode ler, apagar ou alterar os dados e, em alguns casos, assumir o servidor.', 'Fechar a porta no firewall agora, ligar a senha do serviço e trocar as credenciais que estavam guardadas nele.'),
  porta_exposta: c('alta', 'Serviço interno exposto na internet', 'O servidor do sistema aceita conexão numa porta de banco de dados, acesso remoto ou compartilhamento de arquivos. Esses serviços não deveriam ser alcançáveis de fora: viram alvo de tentativa de senha e de falhas conhecidas.', 'Fechar a porta no firewall, liberando só os IPs que precisam, ou deixar o serviço acessível apenas pela VPN.'),
  subdominio_tomavel: c('alta', 'Subdomínio pode ser tomado', 'O nome aponta (CNAME) para um serviço de nuvem que não existe mais. Qualquer pessoa pode criar esse serviço na própria conta e passar a responder pelo nome da empresa: páginas falsas, roubo de cookies e de logins.', 'Apagar o registro CNAME do DNS agora. Se o serviço ainda for necessário, recriá-lo na conta da empresa antes de apontar o nome de novo.'),
  email_sem_spf: c('média', 'Domínio sem proteção contra e-mail falso (SPF)', 'O domínio não diz quais servidores podem mandar e-mail em nome dele. Qualquer pessoa consegue mandar uma mensagem que parece vir da empresa: é a base do golpe de phishing.', 'Publicar no DNS um registro TXT "v=spf1 include:<seu provedor> -all" com os servidores de e-mail da empresa. Domínio que não manda e-mail: "v=spf1 -all".'),
  email_sem_dmarc: c('média', 'Domínio sem política DMARC', 'Sem DMARC (ou com p=none), Gmail, Outlook e outros entregam e-mail falso em nome do domínio em vez de recusar, e a empresa nem fica sabendo.', 'Publicar o TXT _dmarc.<domínio> com "v=DMARC1; p=quarantine; rua=mailto:<e-mail para relatórios>" e, depois de conferir os relatórios, passar para p=reject.'),
  tls_expirando: c('baixa', 'Certificado HTTPS perto de vencer', 'Quando o certificado vence, o navegador bloqueia o site com um alerta de segurança e os usuários ficam sem acesso. Sistemas que conversam com ele (APIs, aplicativos) param de funcionar.', 'Renovar o certificado agora e automatizar a renovação (o Let\'s Encrypt renova sozinho a cada 60 dias).'),
  tls_cifra_fraca: c('média', 'Aceita cifra fraca no HTTPS', 'O servidor ainda aceita cifras quebradas (3DES, RC4, NULL ou EXPORT). Um atacante na rede pode forçar o uso delas e decifrar parte do tráfego.', 'Desativar essas cifras na configuração do servidor e deixar só as modernas (AES-GCM e ChaCha20 com ECDHE). O gerador da Mozilla (ssl-config.mozilla.org) dá a configuração pronta.'),
  tls_sem_pfs: c('baixa', 'HTTPS sem sigilo de encaminhamento', 'O servidor aceita troca de chave RSA, sem ECDHE. Quem gravar o tráfego hoje e conseguir a chave do certificado amanhã consegue decifrar tudo o que foi gravado.', 'Priorizar e, se possível, exigir cifras com ECDHE. O gerador da Mozilla (ssl-config.mozilla.org) dá a configuração pronta.'),
  tls_chave_fraca: c('média', 'Certificado com chave curta', 'A chave RSA do certificado tem menos de 2048 bits, tamanho que já é considerado quebrável.', 'Gerar um certificado novo com chave RSA de 2048 bits ou mais (ou ECDSA P-256).'),
  sem_nosniff: c('baixa', 'Falta X-Content-Type-Options', 'O navegador pode interpretar um arquivo enviado como script.', 'Enviar X-Content-Type-Options: nosniff'),
  sem_referrer: c('baixa', 'Falta Referrer-Policy', 'Endereços internos (com tokens na URL) podem vazar para outros sites.', 'Enviar Referrer-Policy: strict-origin-when-cross-origin'),
  versao_exposta: c('baixa', 'Versão do servidor exposta', 'Facilita achar uma falha conhecida para aquela versão exata.', 'Esconder a versão (server_tokens off, expose_php Off, remover X-Powered-By).'),
  cookie_sem_samesite: c('baixa', 'Cookie sem SameSite', 'Ajuda ataques CSRF (ação feita em nome do usuário a partir de outro site).', 'Definir SameSite=Lax ou Strict no cookie.'),
  metodos_perigosos: c('baixa', 'Métodos HTTP desnecessários liberados', 'PUT/DELETE/TRACE abertos ampliam a superfície de ataque.', 'Liberar só GET, POST (e o que a API realmente usa).'),
  documentacao_api: c('baixa', 'Documentação da API pública', 'Entrega o mapa completo da API para quem quiser atacar.', 'Proteger com login ou desativar em produção, se não for uma API pública.'),

  // --- Falhas achadas por comportamento (sem mensagem de erro na tela) ---
  sqli_cego: c('crítica', 'SQL Injection cego (por tempo)', 'O banco não mostra erro, mas um comando enviado no parâmetro fez a resposta demorar o tempo pedido. Dá para ler o banco inteiro caractere por caractere, mesmo sem ver nenhuma mensagem.', 'Usar consultas parametrizadas (prepared statements). Nunca montar SQL concatenando texto recebido.'),
  cmd_injection: c('crítica', 'Execução de comando no servidor', 'Um comando de sistema enviado no parâmetro fez a resposta demorar o tempo pedido: o servidor executou o comando. Em geral permite assumir o servidor por completo.', 'Nunca passar valor recebido para o shell. Usar APIs que recebem argumentos em lista, com lista fixa do que é permitido.'),
  jwt_fraco: c('crítica', 'Token de sessão (JWT) falsificável', 'O token que identifica o usuário aceita assinatura em branco ou usa um segredo fácil de adivinhar. Dá para forjar um token e entrar como qualquer usuário, inclusive administrador.', 'Usar um segredo longo e aleatório, recusar o algoritmo "none" e fixar o algoritmo esperado na validação.'),
  segredo_js: c('crítica', 'Segredo exposto em arquivo JavaScript', 'Uma chave ou senha aparece num arquivo .js que qualquer visitante baixa.', 'Revogar a chave e gerar outra. Segredo nunca vai para o código que roda no navegador; fica só no servidor.'),

  sqli_cego_bool: c('alta', 'SQL Injection cego (verdadeiro/falso)', 'A página responde de um jeito para uma condição verdadeira e de outro para uma falsa enviadas no parâmetro: dá para extrair o banco deduzindo bit a bit.', 'Usar consultas parametrizadas (prepared statements).'),
  forca_bruta: c('alta', 'Login sem limite de tentativas', 'Foi possível errar a senha várias vezes seguidas sem bloqueio nem atraso: um atacante testa milhões de senhas até acertar.', 'Bloquear a conta ou o IP após poucas tentativas, atrasar as respostas e exigir captcha depois de alguns erros.'),
  sessao_fixa: c('alta', 'Sessão não troca após o login (session fixation)', 'O cookie de sessão continua o mesmo de antes de entrar. Um atacante que fixe um cookie na vítima assume a sessão dela depois que ela faz login.', 'Gerar um novo identificador de sessão no momento do login e descartar o anterior.'),
  host_header: c('alta', 'Host header injection', 'O servidor confia no cabeçalho Host enviado pelo cliente e o reflete em links. Muito usado para envenenar o link de redefinição de senha e levar a vítima a um site do atacante.', 'Validar o Host contra uma lista fixa de domínios e montar os links com um domínio configurado, não com o Host recebido.'),

  graphql_introspection: c('média', 'GraphQL com introspecção aberta', 'A API GraphQL entrega o esquema inteiro (todos os tipos, campos e operações) para qualquer um, revelando funções internas.', 'Desativar a introspecção em produção e exigir autenticação no endpoint.'),
  crlf_injection: c('média', 'Injeção de cabeçalho (CRLF)', 'Foi possível injetar uma quebra de linha no parâmetro e criar um cabeçalho de resposta novo. Permite envenenar cache e forjar cookies.', 'Rejeitar quebras de linha nos valores que vão para cabeçalhos de resposta.'),
  sem_autenticacao: c('crítica', 'Página da área logada abre sem login', 'Uma página que deveria exigir login abre para qualquer pessoa, com o conteúdo da área logada. Basta saber o endereço.', 'Exigir sessão válida em todas as páginas da área logada, de preferência num filtro central (middleware), e não página por página.'),
  acesso_indevido: c('alta', 'Usuário comum abre página restrita', 'Um usuário sem privilégios abriu, digitando o endereço, uma página que só aparece no menu de um usuário com mais permissões. Esconder o link não protege: a página precisa conferir o perfil.', 'Conferir no servidor, em cada página e em cada ação, se o perfil do usuário logado pode acessá-la (controle de acesso no backend, negando por padrão).'),
  api_doc_exposta: c('info', 'Documentação da API publicada', 'A especificação Swagger/OpenAPI está aberta: lista todas as rotas da API e os campos de cada uma. Ajuda quem ataca a encontrar o que testar.', 'Se a API não é pública, exigir login para ver a documentação ou publicá-la só no ambiente de desenvolvimento.'),
  api_sem_autenticacao: c('alta', 'Rota da API responde sem autenticação', 'A especificação da API diz que esta rota exige autenticação, mas ela respondeu normalmente sem credencial nenhuma.', 'Exigir o token ou a sessão em todas as rotas protegidas, num filtro central da API, negando por padrão.'),
  sem_csrf: c('média', 'Formulário sem proteção contra CSRF', 'Um formulário que altera dados não tem token anti-CSRF nem cookie SameSite. Outro site consegue disparar a ação em nome do usuário logado.', 'Incluir um token CSRF em cada formulário que altera dados e marcar o cookie de sessão com SameSite=Lax ou Strict.'),
  cache_logado: c('média', 'Página com dados do usuário pode ser cacheada', 'Uma página da área logada não proíbe o cache: pode ficar guardada no navegador ou num proxy e ser vista por outra pessoa.', 'Enviar Cache-Control: no-store (ou private, no-cache) nas páginas autenticadas.'),
  // Não é mais gerada (desde a 1.15.0 cada componente tem o próprio id "componente:<nome>"); fica para os relatórios antigos.
  lib_desatualizada: c('média', 'Biblioteca JavaScript desatualizada', 'O site carrega uma biblioteca com falha de segurança conhecida (CVE).', 'Atualizar a biblioteca para a versão corrigida mais recente.'),
  sourcemap_exposto: c('média', 'Source map exposto', 'Um arquivo .map está acessível e reconstrói o código-fonte original (antes de minificar), entregando a lógica interna e às vezes comentários e segredos.', 'Não publicar os arquivos .map em produção, ou protegê-los por login.'),

  sem_sri: c('baixa', 'Script de outro site sem verificação de integridade (SRI)', 'Um script vem de outro domínio sem o atributo integrity. Se aquele domínio for invadido, código malicioso roda no seu site.', 'Adicionar integrity (hash SRI) e crossorigin nas tags de script e link externas.'),
};

// ---------- Mapa de conformidade ----------
// OWASP Top 10 (2021). "alcance": o quanto uma varredura de fora consegue ver de cada categoria.
export const OWASP = {
  A01: { nome: 'Quebra de controle de acesso', alcance: 'testado' },
  A02: { nome: 'Falhas de criptografia', alcance: 'testado' },
  A03: { nome: 'Injeção', alcance: 'testado' },
  A04: { nome: 'Design inseguro', alcance: 'parcial', nota: 'Confere se a recuperação de senha revela quem tem conta (com "Testar formulários POST" e login automático). O resto depende das regras do negócio: só uma revisão do projeto e do código cobre de verdade.' },
  A05: { nome: 'Configuração insegura', alcance: 'testado' },
  A06: { nome: 'Componentes vulneráveis e desatualizados', alcance: 'testado', nota: 'Compara a versão de bibliotecas JavaScript (jQuery, Bootstrap, AngularJS, Lodash e outras) e de servidores (Apache, nginx, PHP, IIS, OpenSSL) com uma lista de falhas conhecidas (CVE) e de versões sem suporte. Com o Nuclei, muito mais produtos.' },
  A07: { nome: 'Falhas de identificação e autenticação', alcance: 'testado', nota: 'Precisa do login automático para testar a sessão e o limite de tentativas.' },
  A08: { nome: 'Falhas de integridade de software e dados', alcance: 'parcial', nota: 'Vê scripts de outros sites sem verificação de integridade; o processo de publicação não aparece de fora.' },
  A09: { nome: 'Falhas de registro e monitoramento', alcance: 'fora', nota: 'Não dá para ver de fora se o sistema registra e alerta os ataques. Confira nos registros se a varredura da Sonda apareceu.' },
  A10: { nome: 'Falsificação de requisição do lado do servidor (SSRF)', alcance: 'testado', nota: 'Testa os parâmetros que recebem endereços (url, link, callback, webhook, imagem...) com um endereço da própria Sonda. Se o servidor do sistema não alcança a Sonda pela rede, só o Nuclei acha.' },
};
// PCI DSS 4.0: requisitos que uma falha web pode ferir.
export const PCI = {
  '1.3.1': 'Tráfego de entrada limitado ao que é necessário',
  '2.2.4': 'Só os serviços, protocolos e funções necessários ficam ligados',
  '2.2.6': 'Parâmetros de segurança configurados para evitar uso indevido',
  '4.2.1': 'Criptografia forte e certificados válidos na transmissão pela rede',
  '6.2.4': 'Técnicas de desenvolvimento contra ataques comuns (injeção, XSS, CSRF, quebra de acesso)',
  '6.3.3': 'Componentes protegidos contra vulnerabilidades conhecidas (atualizações)',
  '6.4.3': 'Scripts da página autorizados e com integridade garantida',
  '7.2': 'Acesso só para quem precisa, conforme o perfil',
  '8.3.2': 'Senhas e fatores de autenticação protegidos com criptografia forte',
  '8.3.4': 'Bloqueio depois de no máximo 10 tentativas de login erradas',
  '8.6.2': 'Senhas e chaves de sistemas fora do código e dos arquivos de configuração',
};
// LGPD: falha que pode expor dados pessoais fere o dever de segurança (art. 46); se explorada, é incidente (art. 48).
export const LGPD = { art46: 'Art. 46: medidas de segurança para proteger dados pessoais', art48: 'Art. 48: comunicar à ANPD e aos titulares o incidente que puder causar risco ou dano' };
const n = (owasp, pci, dados = false) => ({ owasp, pci, dados });
export const NORMAS = {
  sqli: n('A03', ['6.2.4'], true), sqli_cego: n('A03', ['6.2.4'], true), sqli_cego_bool: n('A03', ['6.2.4'], true),
  cmd_injection: n('A03', ['6.2.4'], true), ssti: n('A03', ['6.2.4'], true), xss_refletido: n('A03', ['6.2.4'], true),
  crlf_injection: n('A03', ['6.2.4']), host_header: n('A03', ['6.2.4']),
  path_traversal: n('A01', ['6.2.4'], true), cors_aberto: n('A01', ['6.2.4'], true), cors_null: n('A01', ['6.2.4'], true),
  open_redirect: n('A01', ['6.2.4']), sem_csrf: n('A01', ['6.2.4']), ssrf: n('A10', ['6.2.4'], true),
  sem_autenticacao: n('A01', ['7.2', '6.2.4'], true), acesso_indevido: n('A01', ['7.2', '6.2.4'], true), api_sem_autenticacao: n('A01', ['7.2', '6.2.4'], true),
  servico_sem_senha: n('A05', ['1.3.1', '2.2.6'], true), porta_exposta: n('A05', ['1.3.1', '2.2.4']), subdominio_tomavel: n('A05', ['2.2.6']), email_sem_spf: n('A05', []), email_sem_dmarc: n('A05', []),
  tls_invalido: n('A02', ['4.2.1'], true), tls_antigo: n('A02', ['4.2.1'], true), tls_expirando: n('A02', ['4.2.1']),
  tls_cifra_fraca: n('A02', ['4.2.1'], true), tls_sem_pfs: n('A02', ['4.2.1']), tls_chave_fraca: n('A02', ['4.2.1'], true),
  sem_https: n('A02', ['4.2.1', '8.3.2'], true), senha_sem_https: n('A02', ['4.2.1', '8.3.2'], true), conteudo_misto: n('A02', ['4.2.1', '6.4.3'], true),
  jwt_fraco: n('A02', ['6.2.4', '8.3.2'], true),
  segredo_exposto: n('A05', ['8.6.2'], true), segredo_js: n('A05', ['8.6.2'], true), arquivo_sensivel: n('A05', ['2.2.6'], true),
  painel_diagnostico: n('A05', ['2.2.4'], true), listagem_diretorio: n('A05', ['2.2.4'], true), cache_logado: n('A05', ['2.2.6'], true),
  cookie_sem_secure: n('A05', ['2.2.6'], true), cookie_sem_httponly: n('A05', ['6.2.4'], true), cookie_sem_samesite: n('A05', ['6.2.4']),
  sem_hsts: n('A05', ['2.2.6']), sem_csp: n('A05', ['2.2.6']), sem_clickjacking: n('A05', ['6.2.4']), sem_nosniff: n('A05', ['2.2.6']),
  sem_referrer: n('A05', ['2.2.6']), versao_exposta: n('A05', ['2.2.6']), erro_detalhado: n('A05', ['2.2.6']), sourcemap_exposto: n('A05', ['2.2.6']),
  metodos_perigosos: n('A05', ['2.2.4']), documentacao_api: n('A05', ['2.2.4']), api_doc_exposta: n('A05', ['2.2.4']), graphql_introspection: n('A05', ['2.2.4']),
  lib_desatualizada: n('A06', ['6.3.3']),
  forca_bruta: n('A07', ['8.3.4'], true), enumeracao_login: n('A07', ['8.3.4']), recuperacao_revela: n('A04', ['8.3.4']), sessao_fixa: n('A07', ['6.2.4'], true),
  sem_sri: n('A08', ['6.4.3']),
};
// Falhas do Nuclei: pela etiqueta (tag) do template.
const TAGS_NUCLEI = [
  [/\b(sqli|xss|injection|rce|ssti|lfi|rfi|xxe|crlf)\b/, n('A03', ['6.2.4'], true)], [/\bssrf\b/, n('A10', ['6.2.4'], true)],
  [/\b(default-login|auth-bypass|weak-auth|brute)\b/, n('A07', ['8.3.2'], true)], [/\b(idor|unauth|redirect)\b/, n('A01', ['6.2.4', '7.2'], true)],
  [/\b(cve|vulnerable|outdated|eol)\b/, n('A06', ['6.3.3'])], [/\b(ssl|tls)\b/, n('A02', ['4.2.1'])],
  [/\b(exposure|exposed|config|misconfig|panel|debug|disclosure|takeover|backup|logs)\b/, n('A05', ['2.2.6'])],
];
// CWE: o tipo de falha, na lista oficial do MITRE (cwe.mitre.org). É o que o Nessus e o OWASP usam para falhas que não são de
// um software específico (essas têm CVE).
export const CWE = {
  sqli: 89, sqli_cego: 89, sqli_cego_bool: 89, cmd_injection: 78, ssti: 1336, xss_refletido: 79, crlf_injection: 93, host_header: 644,
  path_traversal: 22, cors_aberto: 942, cors_null: 942, open_redirect: 601, sem_csrf: 352, ssrf: 918, enumeracao_login: 204, recuperacao_revela: 640,
  sem_autenticacao: 306, api_sem_autenticacao: 306, acesso_indevido: 285,
  servico_sem_senha: 306, porta_exposta: 284, subdominio_tomavel: 672, email_sem_spf: 290, email_sem_dmarc: 290, tls_invalido: 295, tls_antigo: 327, tls_expirando: 298, tls_cifra_fraca: 327, tls_sem_pfs: 327, tls_chave_fraca: 326, sem_https: 319, senha_sem_https: 319, conteudo_misto: 311, jwt_fraco: 347,
  segredo_exposto: 798, segredo_js: 798, arquivo_sensivel: 538, painel_diagnostico: 215, listagem_diretorio: 548, cache_logado: 525,
  cookie_sem_secure: 614, cookie_sem_httponly: 1004, cookie_sem_samesite: 1275,
  sem_hsts: 523, sem_csp: 693, sem_clickjacking: 1021, sem_nosniff: 693, sem_referrer: 200, versao_exposta: 200, erro_detalhado: 209,
  sourcemap_exposto: 540, metodos_perigosos: 650, documentacao_api: 200, api_doc_exposta: 200, graphql_introspection: 200,
  lib_desatualizada: 1395, forca_bruta: 307, sessao_fixa: 384, sem_sri: 353,
};
export const CWE_NOMES = {
  22: 'Path traversal', 78: 'Injeção de comando do sistema', 79: 'Cross-site scripting (XSS)', 89: 'SQL injection', 93: 'Injeção de CRLF',
  200: 'Exposição de informação', 209: 'Mensagem de erro com informação sensível', 215: 'Informação de depuração exposta',
  285: 'Autorização incorreta', 295: 'Validação incorreta de certificado', 298: 'Certificado vencido ou não conferido', 306: 'Função crítica sem autenticação',
  307: 'Sem limite de tentativas de login', 311: 'Dado sensível sem criptografia', 319: 'Dado sensível em texto puro', 327: 'Criptografia fraca ou quebrada',
  347: 'Assinatura criptográfica não conferida', 352: 'Falsificação de requisição (CSRF)', 353: 'Sem verificação de integridade', 384: 'Fixação de sessão',
  525: 'Navegador guarda informação sensível em cache', 538: 'Arquivo com informação sensível acessível', 540: 'Código-fonte com informação sensível',
  548: 'Listagem de diretório', 601: 'Redirecionamento aberto', 614: 'Cookie de sessão sem Secure', 644: 'Cabeçalho HTTP mal tratado',
  650: 'Métodos HTTP perigosos liberados', 693: 'Falta de mecanismo de proteção', 798: 'Senha ou chave fixa no código', 942: 'CORS permissivo demais',
  326: 'Força de criptografia insuficiente', 1004: 'Cookie sensível sem HttpOnly', 1021: 'Página pode ser embutida (clickjacking)', 1275: 'Cookie sem SameSite', 1336: 'Injeção em template',
  1395: 'Componente de terceiros com falha conhecida', 523: 'Credenciais trafegando sem proteção',
};
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
// CVEs e CWEs de uma falha. Relatório antigo não tem info.cves: lê do texto da evidência ("CVE-2020-11022 (média): resumo").
export function referenciasDe(id, info, evidencias = []) {
  const cves = new Map();
  for (const x of info?.cves || []) if (x?.id) cves.set(x.id.toUpperCase(), { ...x, id: x.id.toUpperCase() });
  if (/^(componente|nuclei):/.test(String(id))) {
    for (const ev of [String(id), ...evidencias]) for (const linha of String(ev || '').split('\n')) {
      const det = /^(CVE-\d{4}-\d{4,7}) \(([^)]+)\): (.+)$/i.exec(linha.trim());
      if (det && !cves.has(det[1].toUpperCase())) { cves.set(det[1].toUpperCase(), { id: det[1].toUpperCase(), sev: det[2], resumo: det[3] }); continue; }
      for (const m of linha.matchAll(CVE_RE)) if (!cves.has(m[0].toUpperCase())) cves.set(m[0].toUpperCase(), { id: m[0].toUpperCase() });
    }
  }
  const cwes = [...new Set([...(info?.cwes || []), CWE[id] || (String(id).startsWith('componente:') ? 1395 : 0)].map(Number).filter(Boolean))];
  return { cves: [...cves.values()], cwes };
}
export function normasDe(id, info) {
  if (NORMAS[id]) return NORMAS[id];
  if (String(id).startsWith('componente:')) return NORMAS.lib_desatualizada;
  if (!String(id).startsWith('nuclei:')) return null;
  const tags = [].concat(info?.tags || []).join(',').toLowerCase();
  return TAGS_NUCLEI.find(([re]) => re.test(tags))?.[1] || null;
}

// Navegador comum + "Sonda" no fim: sistemas que registram o navegador no login quebram com nomes estranhos,
// e o "Sonda" continua aparecendo nos logs do servidor para identificar a varredura.
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Sonda/1.0';
const ESTATICO = /\.(png|jpe?g|gif|svg|ico|webp|avif|css|js|mjs|map|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|zip|gz|rar|7z|exe|msi|dmg|apk|docx?|xlsx?|pptx?)(\?|$)/i;
// Não seguir links que encerram a sessão ou apagam coisas.
const PERIGOSO = /log-?out|sign-?out|sair|deslogar|encerrar|excluir|delete|remove|remover|destroy|apagar/i;
const SESSAO = /sess|sid|token|auth|jwt|login|remember/i;
// Página da área logada: tem link de sair. Página de acesso negado: o sistema recusou de verdade.
const SAIR = /href\s*=\s*["'][^"']*(log-?out|sign-?out|logoff|sair|encerrar|desconectar)/i;
const NEGADO = /acesso negado|n[ãa]o autorizado|sem permiss[ãa]o|n[ãa]o tem permiss|forbidden|unauthori[sz]ed|access denied|permission denied/i;
const SQL_ERRO = /SQL syntax.*MySQL|Warning.*mysqli?_|MySqlException|valid MySQL result|PostgreSQL.*ERROR|pg_query\(\)|PSQLException|unterminated quoted string|ORA-\d{5}|Microsoft OLE DB|ODBC SQL Server Driver|SQLServerException|Unclosed quotation mark|SQLite3?::|sqlite3\.OperationalError|SQLSTATE\[|syntax error at or near|quoted string not properly terminated/i;
const ERRO = /Traceback \(most recent call last\)|\bat [\w$.]+\([\w$]+\.java:\d+\)|Fatal error<\/b>:|<b>Warning<\/b>:.* on line|Whitelabel Error Page|Exception in thread|System\.[\w.]+Exception|\.cs:line \d+|Whoops! There was an error|DEBUG = True/;
const SEGREDOS = [
  [/AKIA[0-9A-Z]{16}/, 'Chave AWS'],
  [/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/, 'Chave privada'],
  [/sk_live_[0-9a-zA-Z]{24,}/, 'Chave secreta Stripe'],
  [/xox[baprs]-[0-9A-Za-z-]{10,}/, 'Token Slack'],
  [/gh[pousr]_[0-9A-Za-z]{36}/, 'Token GitHub'],
  [/(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^\s:"'@\/]+:[^\s"'@\/]+@/, 'Conexão de banco com senha'],
];
// [caminho, assinatura que prova que o arquivo é real (evita falso positivo de página 404 customizada), tipo]
const ARQUIVOS = [
  ['/.git/HEAD', /^ref: refs\//, 'arquivo_sensivel'],
  ['/.git/config', /^\[core\]/m, 'arquivo_sensivel'],
  ...['/.env', '/.env.local', '/.env.production', '/.env.bak', '/.env.old', '/api/.env', '/backend/.env']
    .map(p => [p, /^(?:APP_KEY|DB_PASSWORD|DB_HOST|DATABASE_URL|SECRET_KEY|AWS_SECRET_ACCESS_KEY|MAIL_PASSWORD|API_KEY|JWT_SECRET)\s*=/m, 'arquivo_sensivel']),
  ...['/backup.sql', '/dump.sql', '/database.sql', '/db.sql', '/backup/backup.sql'].map(p => [p, /CREATE TABLE|INSERT INTO/i, 'arquivo_sensivel']),
  ...['/wp-config.php.bak', '/wp-config.php~', '/wp-config.old', '/config.php.bak', '/configuration.php.bak'].map(p => [p, /DB_PASSWORD|\$password\s*=|<\?php/, 'arquivo_sensivel']),
  ['/.htpasswd', /^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\})/m, 'arquivo_sensivel'],
  ['/web.config', /<configuration/i, 'arquivo_sensivel'],
  ['/appsettings.json', /"ConnectionStrings"/, 'arquivo_sensivel'],
  ['/.aws/credentials', /aws_access_key_id/i, 'arquivo_sensivel'],
  ['/id_rsa', /PRIVATE KEY/, 'arquivo_sensivel'],
  ['/.npmrc', /_authToken/, 'arquivo_sensivel'],
  ['/docker-compose.yml', /^services:/m, 'arquivo_sensivel'],
  ['/.DS_Store', /Bud1/, 'arquivo_sensivel'],
  ['/phpinfo.php', /phpinfo\(\)|PHP Version/, 'painel_diagnostico'],
  ['/info.php', /phpinfo\(\)|PHP Version/, 'painel_diagnostico'],
  ['/server-status', /Apache Server Status/, 'painel_diagnostico'],
  ['/actuator/env', /propertySources|activeProfiles/, 'painel_diagnostico'],
  ['/actuator/heapdump', /JAVA PROFILE/, 'painel_diagnostico'],
  ['/elmah.axd', /Error Log for/, 'painel_diagnostico'],
  ['/trace.axd', /Application Trace/, 'painel_diagnostico'],
  ['/debug/pprof/', /goroutine/, 'painel_diagnostico'],
  ['/_profiler/', /Symfony Profiler/, 'painel_diagnostico'],
  ['/telescope/requests', /Laravel Telescope|telescope/i, 'painel_diagnostico'],
  ...['/swagger.json', '/openapi.json', '/v2/api-docs', '/v3/api-docs', '/api/swagger.json', '/api-docs'].map(p => [p, /"(swagger|openapi)"\s*:/, 'documentacao_api']),
  ['/swagger-ui.html', /swagger-ui/i, 'documentacao_api'],
  ['/swagger-ui/', /swagger-ui/i, 'documentacao_api'],
];
const NOMES_REDIR = /^(url|uri|redirect|redirect_?ur[il]|next|return|return_?to|returnurl|goto|dest|destination|continue|redir|r|u|target|callback|to)$/i;
// Texto visível de uma resposta, sem tokens (CSRF, ids) nem os valores enviados: para comparar duas respostas.
function textoComparavel(r, ...enviados) {
  let t = String(r?.corpo || '').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<input[^>]*>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&[a-z#0-9]+;/gi, ' ');
  for (const v of enviados) if (v) t = t.split(v).join(' ');
  return t.replace(/\b(?=[a-z0-9_-]*\d)[a-z0-9_-]{8,}\b/gi, ' ').replace(/\s+/g, ' ').trim();
}
// Frases que só aparecem numa das duas respostas. null se as duas dizem a mesma coisa.
function respostasDiferentes(a, b, ...enviados) {
  const frases = r => textoComparavel(r, ...enviados).split(/(?<=[.!?:])\s+|\s{2,}/).map(x => x.trim()).filter(x => x.length > 2);
  const fa = frases(a); const fb = frases(b);
  const soA = fa.filter(x => !fb.includes(x)); const soB = fb.filter(x => !fa.includes(x));
  if (!soA.length && !soB.length && a?.status === b?.status) return null;
  const corta = x => x ? `"${x.slice(0, 120)}"` : '(sem mensagem)';
  return { a: soA.length ? corta(soA[0]) : `HTTP ${a?.status}`, b: soB.length ? corta(soB[0]) : `HTTP ${b?.status}` };
}
const NOMES_SSRF = /url|uri|link|href|src|callback|webhook|hook|feed|rss|imagem|image|img|avatar|icon|logo|foto|photo|proxy|fetch|remote|remoto|endpoint|servidor|server|host|site|dominio|domain|endereco|address|dest|import/i;
const NOMES_ARQ = /file|arquivo|path|caminho|page|pagina|template|doc|include|dir|download|folder|view|img|image/i;

// Detecção "cega" por atraso: o payload pede ao banco/servidor para esperar ATRASO segundos.
// Inofensivo (não altera dados) e confirmado com uma segunda versão que espera 0s, para não
// acusar uma página que já é lenta por conta própria.
const ATRASO = 5;
const sleepDe = (pl, n) => pl.replace('__T__', String(n));
const SQLI_TEMPO = [ // cobre MySQL, PostgreSQL, SQL Server e Oracle
  "'||pg_sleep(__T__)--", "'; WAITFOR DELAY '0:0:__T__'--", "' AND SLEEP(__T__)-- -",
  "\" AND SLEEP(__T__)-- -", "' OR SLEEP(__T__)-- -", "1) AND SLEEP(__T__)-- -",
  "' AND 1=(SELECT 1 FROM PG_SLEEP(__T__))-- -",
];
const CMD_TEMPO = [ // separadores de shell + o comando sleep (Unix) ou ping (Windows)
  '; sleep __T__', '| sleep __T__', '& ping -n __T__ 127.0.0.1', '`sleep __T__`',
  '$(sleep __T__)', '; ping -n __T__ 127.0.0.1', '%0asleep __T__',
];
// Segredos de assinatura de JWT mais comuns: se o token do sistema bater com um destes, ele é forjável.
const JWT_SEGREDOS = ['secret', 'password', '123456', 'changeme', 'key', 'jwt', 'admin', 'test', 'your-256-bit-secret', 'supersecret'];
// Componentes com falha conhecida (CVE) ou sem suporte. A versão é lida em três lugares:
//   js        = comentário de licença dentro do arquivo .js do próprio site
//   url       = endereço do script/estilo (CDN: .../jquery/3.4.1/..., jquery@3.4.1, jquery-3.4.1.min.js)
//   cabecalho = cabeçalhos Server e X-Powered-By
// falhas: [CVE, gravidade, faixas afetadas [desde (inclusive, null = qualquer), até (exclusive = versão corrigida)], resumo]
// ciclos: ramo -> data em que parou de receber correções. Versão mais velha que todos os ramos listados também está sem suporte.
const DISTRO = 'Atenção: distribuições Linux (Red Hat, Ubuntu, Debian) corrigem falhas sem mudar o número da versão. Se o servidor usa o pacote da distribuição em dia, pode ser falso positivo: confira no gerenciador de pacotes.';
const DISTRO_NO_CABECALHO = /ubuntu|debian|deb\d|red ?hat|rhel|centos|\bel\d|fedora|amazon|suse|alma|rocky|-fips/i;
const COMPONENTES = {
  jquery: { nome: 'jQuery', npm: 'jquery', eol: 'jquery', js: /(?:\/\*!?\s*|\*\s)jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/, url: /(?:^|[/@])jquery[-@/]v?(\d+\.\d+\.\d+)/i, falhas: [
    ['CVE-2020-11022', 'média', [[null, '3.5.0']], 'XSS ao passar HTML para .html(), .append() e parecidos'],
    ['CVE-2020-11023', 'média', [['1.0.3', '3.5.0']], 'XSS com elementos <option> nas funções que mexem no HTML'],
    ['CVE-2019-11358', 'média', [[null, '3.4.0']], 'poluição de protótipo em jQuery.extend'],
    ['CVE-2015-9251', 'média', [[null, '3.0.0']], 'XSS em Ajax para outro domínio sem dataType'],
    ['CVE-2012-6708', 'média', [[null, '1.9.0']], 'XSS no seletor $() com texto vindo da URL'],
  ] },
  jqueryui: { nome: 'jQuery UI', npm: 'jquery-ui', js: /jQuery UI - v(\d+\.\d+\.\d+)/, url: /(?:^|[/@])jquery[-.]?ui[-@/]v?(\d+\.\d+\.\d+)|\/ui\/(\d+\.\d+\.\d+)\/jquery-ui/i, falhas: [
    ['CVE-2022-31160', 'média', [[null, '1.13.2']], 'XSS ao reiniciar o checkboxradio'],
    ['CVE-2021-41182', 'média', [[null, '1.13.0']], 'XSS na opção altField do calendário'],
    ['CVE-2021-41183', 'média', [[null, '1.13.0']], 'XSS nas opções de texto do calendário'],
    ['CVE-2021-41184', 'média', [[null, '1.13.0']], 'XSS na opção "of" do .position()'],
    ['CVE-2016-7103', 'média', [[null, '1.12.0']], 'XSS na opção closeText do diálogo'],
  ] },
  bootstrap: { nome: 'Bootstrap', npm: 'bootstrap', eol: 'bootstrap', js: /Bootstrap v(\d+\.\d+\.\d+)/, url: /(?:^|[/@])(?:twitter-)?bootstrap[-@/]v?(\d+\.\d+\.\d+)/i, ciclos: { 3: '2019-07-24', 4: '2023-01-01' }, migrar: 'Atualizar para o Bootstrap 5.', falhas: [
    ['CVE-2019-8331', 'média', [[null, '3.4.1'], ['4.0.0', '4.3.1']], 'XSS no data-template do tooltip e do popover'],
    ['CVE-2018-14040', 'média', [[null, '3.4.0'], ['4.0.0', '4.1.2']], 'XSS no data-parent do collapse'],
    ['CVE-2018-14041', 'média', [[null, '3.4.0'], ['4.0.0', '4.1.2']], 'XSS no data-target do scrollspy'],
    ['CVE-2018-14042', 'média', [[null, '3.4.0'], ['4.0.0', '4.1.2']], 'XSS no data-container do tooltip'],
    ['CVE-2024-6484', 'média', [['2.0.0', '4.0.0']], 'XSS no carrossel (sem correção na versão 3)'],
    ['CVE-2024-6531', 'média', [['4.0.0', '5.0.0']], 'XSS no carrossel (sem correção na versão 4)'],
  ] },
  angularjs: { nome: 'AngularJS', npm: 'angular', eol: 'angularjs', js: /AngularJS v(1\.\d+\.\d+)/, url: /(?:^|[/@])(?:angularjs|angular\.js|angular)[-@/]v?(1\.\d+\.\d+)/i, ciclos: { 1: '2021-12-31' },
    migrar: 'Migrar para o Angular atual ou outro framework mantido.', falhas: [
    ['CVE-2019-10768', 'alta', [[null, '1.7.9']], 'poluição de protótipo em angular.merge'],
    ['CVE-2020-7676', 'média', [[null, '1.8.0']], 'XSS por falha na limpeza de <option> dentro de <select>'],
  ] },
  lodash: { nome: 'Lodash', npm: 'lodash', js: /@license[\s*]*Lodash[^]{0,30000}?['"](4\.\d+\.\d+)['"]/, url: /(?:^|[/@])lodash(?:\.js)?[-@/]v?(\d+\.\d+\.\d+)/i, falhas: [
    ['CVE-2019-10744', 'crítica', [[null, '4.17.12']], 'poluição de protótipo em defaultsDeep'],
    ['CVE-2020-8203', 'alta', [[null, '4.17.20']], 'poluição de protótipo em zipObjectDeep'],
    ['CVE-2021-23337', 'alta', [[null, '4.17.21']], 'injeção de comando na função template'],
  ] },
  handlebars: { nome: 'Handlebars', npm: 'handlebars', js: /handlebars v(\d+\.\d+\.\d+)/i, url: /(?:^|[/@])handlebars(?:\.js)?[-@/]v?(\d+\.\d+\.\d+)/i, falhas: [
    ['CVE-2021-23369', 'crítica', [[null, '4.7.7']], 'execução de código ao compilar template não confiável'],
    ['CVE-2021-23383', 'crítica', [[null, '4.7.7']], 'poluição de protótipo com a opção compat'],
    ['CVE-2019-19919', 'crítica', [[null, '4.3.0']], 'poluição de protótipo que leva a execução de código'],
  ] },
  dompurify: { nome: 'DOMPurify', npm: 'dompurify', js: /DOMPurify (\d+\.\d+\.\d+)/, url: /(?:^|[/@])dompurify[-@/]v?(\d+\.\d+\.\d+)/i, falhas: [
    ['CVE-2024-45801', 'alta', [[null, '2.5.4'], ['3.0.0', '3.1.3']], 'a limpeza pode ser burlada com HTML muito aninhado (XSS)'],
    ['CVE-2025-26791', 'média', [[null, '3.2.4']], 'burla da limpeza com SAFE_FOR_TEMPLATES (XSS)'],
    ['CVE-2020-26870', 'média', [[null, '2.0.17']], 'burla da limpeza por mutação do HTML (XSS)'],
  ] },
  moment: { nome: 'Moment.js', npm: 'moment', js: /moment\.js[^]{0,40}?version\s*:\s*(\d+\.\d+\.\d+)/i, url: /(?:^|[/@])moment(?:\.js)?[-@/]v?(\d+\.\d+\.\d+)/i, falhas: [
    ['CVE-2022-31129', 'alta', [['2.18.0', '2.29.4']], 'texto de data longo trava a página (ReDoS)'],
  ] },
  vue: { nome: 'Vue', npm: 'vue', eol: 'vue', js: /Vue\.js v(\d+\.\d+\.\d+)/, url: /(?:^|[/@])vue[-@/]v?(\d+\.\d+\.\d+)/i, ciclos: { 2: '2023-12-31' }, migrar: 'Migrar para o Vue 3.', falhas: [] },

  apache: { nome: 'Apache', servidor: true, cpe: ['apache:http_server'], eol: 'apache-http-server', cabecalho: /\bApache\/(\d+\.\d+\.\d+)/, ciclos: { '2.2': '2017-12-31' }, migrar: 'Atualizar para o Apache 2.4 mais recente.', falhas: [
    ['CVE-2021-41773', 'crítica', [['2.4.49', '2.4.50']], 'leitura de arquivos e execução de comandos por ../ (explorada na prática)'],
    ['CVE-2021-42013', 'crítica', [['2.4.49', '2.4.51']], 'path traversal com execução de comandos (correção incompleta da anterior)'],
    ['CVE-2024-38475', 'crítica', [['2.4.0', '2.4.60']], 'mod_rewrite permite ler arquivos ou executar código'],
    ['CVE-2024-38476', 'crítica', [['2.4.0', '2.4.60']], 'cabeçalhos devolvidos pela aplicação podem levar a vazamento, SSRF ou execução de código'],
    ['CVE-2024-40898', 'alta', [['2.4.0', '2.4.62']], 'SSRF no mod_rewrite em servidor Windows, pode vazar o hash NTLM'],
    ['CVE-2023-25690', 'crítica', [['2.4.0', '2.4.56']], 'request smuggling no mod_proxy'],
    ['CVE-2021-44790', 'crítica', [['2.4.0', '2.4.52']], 'estouro de memória no mod_lua'],
  ] },
  nginx: { nome: 'nginx', servidor: true, semSuporteSev: 'média', cpe: ['f5:nginx', 'nginx:nginx'], eol: 'nginx', cabecalho: /\bnginx\/(\d+\.\d+\.\d+)/, falhas: [
    ['CVE-2025-23419', 'média', [['1.11.4', '1.26.3'], ['1.27.0', '1.27.4']], 'reaproveitar a sessão TLS permite pular a exigência de certificado do cliente'],
    ['CVE-2024-7347', 'média', [['1.5.13', '1.26.2'], ['1.27.0', '1.27.1']], 'arquivo MP4 malicioso derruba o processo (só com o módulo mp4)'],
    ['CVE-2021-23017', 'alta', [['0.6.18', '1.20.1']], 'falha no resolver de DNS (só se a diretiva resolver estiver em uso)'],
    ['CVE-2019-9511', 'alta', [['1.9.5', '1.16.1'], ['1.17.0', '1.17.3']], 'HTTP/2 pode ser derrubado com poucas requisições'],
  ] },
  php: { nome: 'PHP', servidor: true, cpe: ['php:php'], eol: 'php', cabecalho: /\bPHP\/(\d+\.\d+\.\d+)/, ciclos: { '7.4': '2022-11-28', '8.0': '2023-11-26', '8.1': '2025-12-31', '8.2': '2026-12-31', '8.3': '2027-12-31', '8.4': '2028-12-31', '8.5': '2029-12-31' }, falhas: [
    ['CVE-2024-4577', 'crítica', [[null, '8.1.29'], ['8.2.0', '8.2.20'], ['8.3.0', '8.3.8']], 'execução de código no PHP-CGI em Windows (explorada na prática)'],
    ['CVE-2024-8926', 'alta', [['8.1.0', '8.1.30'], ['8.2.0', '8.2.24'], ['8.3.0', '8.3.12']], 'burla da correção do CVE-2024-4577 no PHP-CGI em Windows'],
    ['CVE-2019-11043', 'crítica', [['7.1.0', '7.1.33'], ['7.2.0', '7.2.24'], ['7.3.0', '7.3.11']], 'execução de código com nginx + PHP-FPM'],
    ['CVE-2012-1823', 'crítica', [[null, '5.3.12'], ['5.4.0', '5.4.2']], 'execução de código pelo PHP-CGI'],
  ] },
  openssl: { nome: 'OpenSSL', servidor: true, cpe: ['openssl:openssl'], eol: 'openssl', semSuporteSev: 'média', cabecalho: /\bOpenSSL\/(\d+\.\d+\.\d+[a-z]?)/, ciclos: { '1.0': '2019-12-31', '1.1': '2023-09-11', '3.0': '2026-09-07', '3.1': '2025-03-14', '3.2': '2025-11-23', '3.3': '2026-04-09', '3.4': '2026-10-22', '3.5': '2030-04-08' }, falhas: [
    ['CVE-2014-0160', 'alta', [['1.0.1', '1.0.1g']], 'Heartbleed: vaza memória do servidor, inclusive senhas e a chave do certificado'],
    ['CVE-2022-3602', 'alta', [['3.0.0', '3.0.7']], 'estouro de memória ao validar certificado'],
    ['CVE-2025-9230', 'média', [['3.0.0', '3.0.18'], ['3.2.0', '3.2.6'], ['3.3.0', '3.3.5'], ['3.4.0', '3.4.3'], ['3.5.0', '3.5.4']], 'leitura e escrita fora da memória ao decifrar mensagens CMS com senha'],
  ] },
  iis: { nome: 'IIS', servidor: true, cpe: ['microsoft:internet_information_services'], cabecalho: /\bMicrosoft-IIS\/(\d+\.\d+)/, ciclos: { '6.0': '2015-07-14', '7.0': '2020-01-14', '7.5': '2020-01-14', '8.0': '2023-10-10', '8.5': '2023-10-10' },
    migrar: 'Migrar para um Windows Server com suporte (IIS 10).', falhas: [
    ['CVE-2017-7269', 'crítica', [['6.0', '7.0']], 'estouro de memória no WebDAV, executa código (explorada na prática)'],
  ] },
};
// "1.0.1f" -> [1, 0, 1, 6]: a letra do OpenSSL vira a 4ª parte.
const partesVersao = v => { const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?([a-z]?)/i.exec(v || ''); return m && [+m[1], +(m[2] || 0), +(m[3] || 0), m[4] ? m[4].toLowerCase().charCodeAt(0) - 96 : 0]; };
const compararVersao = (a, b) => { for (let i = 0; i < 4; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };
// Faixa: [desde, até, marcas]. desde null = qualquer; até null = sem versão corrigida; marca "i" = até inclusive, "x" = desde exclusive.
const naFaixa = (v, [de, ate, m = '']) => {
  if (de) { const c = compararVersao(v, partesVersao(de)); if (m.includes('x') ? c <= 0 : c < 0) return false; }
  if (ate == null) return true;
  const c = compararVersao(v, partesVersao(ate)); return m.includes('i') ? c <= 0 : c < 0;
};
const corrigidaEm = fx => fx && fx[1] && !(fx[2] || '').includes('i') ? fx[1] : null;
const NIVEL_SEV = { crítica: 4, alta: 3, média: 2, baixa: 1, info: 0 };

// ----- Base baixada da internet (atualizada todo dia pelo servidor) -----
// Junta a base embutida acima com a baixada: OSV (bibliotecas npm), NVD (servidores) e endoflife.date (fim de suporte).
// As falhas embutidas mantêm o resumo em português; as novas entram com o resumo da fonte.
export const FONTES_COMPONENTES = Object.fromEntries(Object.entries(COMPONENTES).map(([k, c]) => [k, { nome: c.nome, npm: c.npm, cpe: c.cpe, eol: c.eol }]));
export const VERSAO_OK = /^\d+(?:\.\d+){0,3}[a-z]?$/i;
const DATA_OK = /^\d{4}-\d{2}-\d{2}$/;
let BASE = null;
// Confere tudo o que vem do arquivo: um arquivo estragado não pode derrubar a varredura.
export function usarBaseExterna(base) {
  BASE = null;
  if (!base || typeof base !== 'object' || !base.componentes || typeof base.componentes !== 'object') return false;
  const comps = {};
  for (const chave of Object.keys(COMPONENTES)) {
    const b = base.componentes[chave]; if (!b || typeof b !== 'object') continue;
    const falhas = (Array.isArray(b.falhas) ? b.falhas : []).filter(f => Array.isArray(f) && typeof f[0] === 'string' && f[0].length < 40 && f[1] in NIVEL_SEV && Array.isArray(f[2]) && f[2].length
      && f[2].every(fx => Array.isArray(fx) && (fx[0] == null || VERSAO_OK.test(fx[0])) && (fx[1] == null || VERSAO_OK.test(fx[1])) && (fx[2] == null || /^[ix]{0,2}$/.test(fx[2]))))
      .map(f => [f[0], f[1], f[2], String(f[3] || '').slice(0, 300), !!f[4]]);
    const ciclos = {};
    for (const [r, ate] of Object.entries(b.ciclos && typeof b.ciclos === 'object' ? b.ciclos : {})) if (/^\d+(?:\.\d+){0,2}$/.test(r) && (ate === true || DATA_OK.test(ate))) ciclos[r] = ate;
    comps[chave] = { falhas, ciclos: Object.keys(ciclos).length ? ciclos : null };
  }
  BASE = { geradaEm: base.geradaEm, componentes: comps };
  return true;
}
function componenteEfetivo(chave, comp) {
  const ext = BASE?.componentes[chave]; if (!ext) return comp;
  const minhas = new Set(comp.falhas.map(f => f[0]));
  const exploradas = new Set(ext.falhas.filter(f => f[4]).map(f => f[0]));
  return { ...comp, ciclos: ext.ciclos || comp.ciclos,
    falhas: [...comp.falhas.map(f => exploradas.has(f[0]) ? [...f.slice(0, 4), true] : f), ...ext.falhas.filter(f => !minhas.has(f[0]))] };
}
// Ramo da versão nos ciclos de suporte: { ramo, ate } se sem suporte hoje; null se tem suporte ou o ramo é desconhecido e mais novo.
// ate === true: o suporte acabou, mas a data não é conhecida.
function suporteDe(comp, v, hoje) {
  if (!comp.ciclos) return null;
  const ramos = Object.entries(comp.ciclos).map(([r, ate]) => ({ r, ate, p: r.split('.').map(Number) }));
  const meu = ramos.filter(x => x.p.every((n, i) => v[i] === n)).sort((a, b) => b.p.length - a.p.length)[0]; // o mais específico (1.1.1 antes de 1.1)
  if (meu) return meu.ate === true || meu.ate < hoje ? { ramo: meu.r, ate: meu.ate === true ? null : meu.ate } : null;
  const maisVelho = ramos.reduce((a, b) => compararVersao(partesVersao(a.r), partesVersao(b.r)) <= 0 ? a : b);
  return compararVersao(v, partesVersao(maisVelho.r)) < 0 ? { ramo: v.slice(0, maisVelho.p.length).join('.'), ate: null } : null;
}
// Procura componentes no texto (conteúdo de .js, endereço ou cabeçalhos) e devolve os que têm falha conhecida ou estão sem suporte.
export function componentesEm(texto, onde, hoje = new Date().toISOString().slice(0, 10)) {
  const achados = [];
  for (const [chave, embutido] of Object.entries(COMPONENTES)) {
    const m = embutido[onde] && embutido[onde].exec(texto || '');
    const versao = m && m.slice(1).find(Boolean); const v = partesVersao(versao);
    if (!v) continue;
    const comp = componenteEfetivo(chave, embutido);
    // Ordem: exploradas na prática, depois as mais graves, depois as mais novas.
    const anoDe = id => +(/-(\d{4})-/.exec(id)?.[1] || 0);
    const falhas = comp.falhas.filter(f => f[2].some(fx => naFaixa(v, fx)))
      .sort((a, b) => !!b[4] - !!a[4] || NIVEL_SEV[b[1]] - NIVEL_SEV[a[1]] || anoDe(b[0]) - anoDe(a[0]));
    const semSuporte = suporteDe(comp, v, hoje);
    if (!falhas.length && !semSuporte) continue;
    // Para onde atualizar: ramo ainda com suporte por pelo menos 6 meses; senão, a maior versão corrigida.
    const folga = new Date(Date.parse(hoje) + 180 * 864e5).toISOString().slice(0, 10);
    const ramoBom = comp.ciclos && Object.entries(comp.ciclos).filter(([, ate]) => typeof ate === 'string' && ate > folga).sort((a, b) => compararVersao(partesVersao(a[0]), partesVersao(b[0])))[0]?.[0];
    const fixas = falhas.map(f => corrigidaEm(f[2].find(fx => naFaixa(v, fx))));
    // Se alguma falha não tem versão corrigida conhecida, o número vira só um mínimo: o caminho é a versão mais nova do ramo.
    const semCorrecao = fixas.includes(null);
    const corrigida = fixas.filter(Boolean).sort((a, b) => compararVersao(partesVersao(b), partesVersao(a)))[0] || null;
    let sev = [...falhas.map(f => f[1]), ...(semSuporte ? [comp.semSuporteSev || (comp.servidor ? 'alta' : 'média')] : [])].sort((a, b) => NIVEL_SEV[b] - NIVEL_SEV[a])[0];
    // Pacote de distribuição (Ubuntu, Debian, Red Hat...): recebe correções sem mudar o número; não dá para afirmar que está vulnerável.
    const distro = comp.servidor && DISTRO_NO_CABECALHO.test(texto);
    if (distro && NIVEL_SEV[sev] > NIVEL_SEV['média']) sev = 'média';
    achados.push({ chave, comp, versao, falhas, semSuporte, sev, ramoBom, corrigida, semCorrecao, distro });
  }
  return achados;
}
function infoComponente({ comp, versao, falhas, semSuporte, sev, ramoBom, corrigida, semCorrecao, distro }) {
  const n = falhas.length;
  const risco = (distro ? `O cabeçalho indica o ${comp.nome} ${versao} empacotado por uma distribuição Linux, que costuma corrigir as falhas sem mudar o número da versão. Por isso a gravidade foi limitada a média: confirme se os pacotes do servidor estão atualizados. ` : '') + (n ? `O sistema usa ${comp.nome} ${versao}, que tem ${n === 1 ? 'uma falha de segurança publicada' : `${n} falhas de segurança publicadas`} (CVE). Quem ataca procura justamente essas versões, porque o caminho para explorar já é conhecido.`
    : `O sistema usa ${comp.nome} ${versao}, que não recebe mais correções de segurança. Qualquer falha descoberta daqui em diante fica aberta para sempre.`)
    + (comp.servidor && !distro ? ' ' + DISTRO : '');
  const exploradas = falhas.filter(f => f[4]).length;
  const correcao = semSuporte ? (ramoBom ? `Atualizar o ${comp.nome} para uma versão com suporte (${ramoBom} ou mais nova).` : comp.migrar || (corrigida ? `Atualizar o ${comp.nome} para a versão ${corrigida} ou mais nova.` : `Atualizar o ${comp.nome} para a versão mais nova.`))
    : !corrigida ? `Atualizar o ${comp.nome} para a versão mais nova.`
    : semCorrecao ? `Atualizar o ${comp.nome} para a versão mais nova do ramo (no mínimo ${corrigida}).` : `Atualizar o ${comp.nome} para a versão ${corrigida} ou mais nova.`;
  return { sev, titulo: n ? `${comp.nome} ${versao} com falha${n > 1 ? 's' : ''} conhecida${n > 1 ? 's' : ''}` : `${comp.nome} ${versao} sem suporte`,
    risco: risco + (exploradas ? ` ${exploradas === 1 ? 'Uma delas já foi usada' : `${exploradas} delas já foram usadas`} em ataques reais (lista do governo americano, CISA).` : ''), correcao, tags: 'cve,outdated',
    cves: falhas.slice(0, MAX_CVES).map(([id, s, , resumo, kev]) => ({ id, sev: s, resumo: resumoCve(resumo, kev) })), cwes: [1395] };
}
// Versão antiga de PHP ou Apache pode ter centenas de CVEs: o relatório mostra as mais importantes.
const MAX_CVES = 15;
const resumoCve = (resumo, kev) => kev && !/explorada/i.test(resumo) ? `${resumo} (explorada na prática)` : resumo;
function evidenciaComponente({ comp, falhas, semSuporte }, visto) {
  return [`Visto em: ${visto}`,
    ...falhas.slice(0, MAX_CVES).map(([cve, sev, , resumo, kev]) => `${cve} (${sev}): ${resumoCve(resumo, kev)}`),
    ...(falhas.length > MAX_CVES ? [`… e mais ${falhas.length - MAX_CVES} falhas publicadas para esta versão.`] : []),
    ...(semSuporte ? [`Sem suporte${semSuporte.ate ? ' desde ' + semSuporte.ate.split('-').reverse().join('/') : ''} (${comp.nome} ${semSuporte.ramo})`] : [])].join('\n');
}
// Segredos específicos de código front-end, além dos SEGREDOS gerais.
const SEGREDOS_JS = [
  [/AIza[0-9A-Za-z_-]{35}/, 'Chave Google API'],
  [/ya29\.[0-9A-Za-z_-]+/, 'Token de acesso Google'],
  [/(?:api[_-]?key|apikey|secret|token|password|senha)\s*[:=]\s*['"][0-9A-Za-z_\-]{16,}['"]/i, 'Credencial embutida no código'],
  [/eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}/, 'Token JWT no código'],
];
const RE_JWT = /eyJ[\w-]{6,}\.[\w-]{4,}\.[\w-]*/g; // 3º segmento pode ser vazio (alg: none)

function analisarJwt(tok) {
  const p = tok.split('.'); if (p.length !== 3) return null;
  let h; try { h = JSON.parse(Buffer.from(p[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch { return null; }
  if (!h || !h.alg) return null;
  if (/^none$/i.test(h.alg)) return 'o sistema emite o token sem assinatura (alg: none)';
  if (/^HS(256|384|512)$/.test(h.alg)) {
    const alg = { HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' }[h.alg];
    const assinado = p[0] + '.' + p[1];
    for (const seg of JWT_SEGREDOS) {
      const esp = createHmac(alg, seg).update(assinado).digest('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      if (esp === p[2]) return `assinado com o segredo fraco "${seg}"`;
    }
  }
  return null;
}

function limitador(n) {
  let ativos = 0; const fila = [];
  return async fn => {
    while (ativos >= n) await new Promise(r => fila.push(r));
    ativos++;
    try { return await fn(); } finally { ativos--; fila.shift()?.(); }
  };
}

// http/https do Node em vez de fetch: permite aceitar certificado interno (inseguro) por alvo.
function pedir(url, { method = 'GET', headers = {}, body, inseguro = false, sinal } = {}) {
  return new Promise(res => {
    let pronto = false; const feito = v => { if (!pronto) { pronto = true; res(v); } };
    let u; try { u = new URL(url); } catch { return feito(null); }
    const dados = body == null ? null : Buffer.from(String(body));
    const r = (u.protocol === 'https:' ? https : http).request(u, {
      method, rejectUnauthorized: !inseguro, timeout: 15000, signal: sinal,
      headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', 'accept-language': 'pt-BR,pt;q=0.9,en;q=0.8', ...(dados && { 'content-type': 'application/x-www-form-urlencoded', 'content-length': dados.length }), ...headers },
    }, resp => {
      const partes = []; let n = 0;
      const fim = () => {
        const h = new Headers();
        for (let i = 0; i < resp.rawHeaders.length; i += 2) { try { h.append(resp.rawHeaders[i], resp.rawHeaders[i + 1]); } catch { /* cabeçalho malformado */ } }
        feito({ url, status: resp.statusCode, headers: h, corpo: Buffer.concat(partes).toString('utf8').slice(0, 2e6) });
      };
      resp.on('data', d => { partes.push(d); n += d.length; if (n >= 2e6) { fim(); resp.destroy(); } });
      resp.on('end', fim); resp.on('error', fim); resp.on('close', fim);
    });
    r.on('timeout', () => r.destroy());
    r.on('error', () => feito(null));
    r.end(dados);
  });
}

const trecho = (t, i) => t.slice(Math.max(0, i - 80), i + 160).replace(/\s+/g, ' ').trim();
const ehHtml = r => /html/i.test(r.headers.get('content-type') || '');

function attr(s, n) {
  const m = s.match(new RegExp(`(?:^|\\s)${n}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return m && (m[1] ?? m[2] ?? m[3]).replace(/&amp;/g, '&');
}

function links(html, base) {
  const out = new Set();
  for (const m of html.matchAll(/(?:href|src|action)\s*=\s*["']([^"'#]+)/gi)) {
    try { out.add(new URL(m[1].replace(/&amp;/g, '&'), base).href); } catch { /* link inválido */ }
  }
  return out;
}

function formularios(html, base) {
  const out = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    let acao; try { acao = new URL(attr(m[1], 'action') || base, base).href; } catch { continue; }
    const campos = {}; let senha = null, usuario = null, codigo = null;
    for (const i of m[2].matchAll(/<(?:input|textarea|select)\b([^>]*)>/gi)) {
      const nome = attr(i[1], 'name'); if (!nome) continue;
      const tipo = (attr(i[1], 'type') || 'text').toLowerCase();
      if (['submit', 'button', 'image', 'file', 'reset'].includes(tipo)) continue;
      if (['checkbox', 'radio'].includes(tipo) && !/(?:^|\s)checked\b/i.test(i[1])) continue; // desmarcado: o navegador não envia
      if (tipo === 'radio' && nome in campos) continue;
      campos[nome] = attr(i[1], 'value') ?? (['checkbox', 'radio'].includes(tipo) ? 'on' : tipo === 'email' ? 'teste@exemplo.com' : tipo === 'number' ? '1' : 'teste');
      if (tipo === 'password') senha ??= nome;
      if (['text', 'number', 'tel'].includes(tipo) && !codigo && (/one-time-code/i.test(attr(i[1], 'autocomplete') || '') || /otp|totp|mfa|2fa|codigo|code|verifica|pin|otc/i.test(nome)) && !/csrf|xsrf|state|nonce|authenticity/i.test(nome)) codigo = nome;
      // campo do usuário: o primeiro de texto, preferindo nomes como login/usuario/email/cpf
      if (['text', 'email', 'tel'].includes(tipo) && (!usuario || /user|login|email|cpf|usuario|matricula/i.test(nome) && !/user|login|email|cpf|usuario|matricula/i.test(usuario))) usuario = nome;
    }
    out.push({ metodo: (attr(m[1], 'method') || 'get').toUpperCase(), acao, campos, temSenha: !!senha, senha, usuario, codigo });
  }
  return out;
}

const CIFRAS_FRACAS = 'DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:EDH-RSA-DES-CBC3-SHA:RC4-SHA:RC4-MD5:ECDHE-RSA-RC4-SHA:NULL-SHA:NULL-MD5:NULL-SHA256:EXP-RC4-MD5:EXP-DES-CBC-SHA:DES-CBC-SHA@SECLEVEL=0';
// Prazo do certificado: gravidade sobe conforme chega perto do fim (30 dias baixa, 15 média, 7 alta).
export function prazoCertificado(cert, agora = Date.now()) {
  const fim = new Date(cert.valid_to);
  const dias = Math.floor((fim - agora) / 864e5);
  const sev = dias <= 7 ? 'alta' : dias <= 15 ? 'média' : dias <= 30 ? 'baixa' : null;
  const emissor = cert.issuer?.O || cert.issuer?.CN || 'emissor desconhecido';
  return { dias, sev, vence: fim.toLocaleDateString('pt-BR'), venceIso: fim.toISOString(), emissor: Array.isArray(emissor) ? emissor[0] : emissor };
}
// Certificado de um endereço HTTPS, para a conferência diária (sem varredura).
export async function certificadoDe(endereco) {
  const u = new URL(endereco);
  if (u.protocol !== 'https:') return null;
  const t = await conectarTls(u.hostname.replace(/^\[|\]$/g, ''), +u.port || 443);
  if (!t) return { erro: 'Não foi possível abrir conexão TLS' };
  if (!t.cert?.valid_to) return { erro: 'O servidor não mandou certificado' };
  return { ...prazoCertificado(t.cert), valido: t.autorizado, erro: t.autorizado ? '' : t.erro };
}

function conectarTls(host, port, extra = {}) {
  return new Promise(res => {
    // servername = SNI: sem ele muitos servidores (IIS, CDNs) derrubam a conexão.
    // Cifra que o OpenSSL desta máquina não conhece faz o connect falhar na hora: conta como "não conectou".
    let s;
    try { s = tls.connect({ host, port, rejectUnauthorized: false, ...(!net.isIP(host) && { servername: host }), ...extra }, () => {
      res({ autorizado: s.authorized, erro: String(s.authorizationError || ''), cert: s.getPeerCertificate(), cifra: s.getCipher()?.name, versao: s.getProtocol() }); s.end();
    }); } catch { return res(null); }
    s.on('error', () => res(null));
    s.setTimeout(8000, () => { s.destroy(); res(null); });
  });
}

function nuclei(alvo, cabecalhos, add, sinal, template = null) {
  const sev = { critical: 'crítica', high: 'alta', medium: 'média', low: 'baixa', info: 'info' };
  const args = ['-u', alvo, '-jsonl', '-silent', '-nc', '-rl', '30', '-severity', 'low,medium,high,critical', '-etags', 'dos,intrusive,fuzz'];
  if (template) args.push('-id', template);
  for (const [k, v] of Object.entries(cabecalhos)) args.push('-H', `${k}: ${v}`);
  return new Promise(res => {
    const p = spawn(process.env.NUCLEI_BIN || 'nuclei', args, { stdio: ['ignore', 'pipe', 'ignore'], signal: sinal });
    let buf = '';
    p.stdout.on('data', d => {
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const linha = buf.slice(0, i); buf = buf.slice(i + 1);
        try {
          const j = JSON.parse(linha);
          // O template traz CVE, CWE e nota CVSS na classificação (quando a falha tem).
          const cl = j.info?.classification || {};
          const lista = x => [].concat(x || []).map(String).filter(Boolean);
          const cvss = Number(cl['cvss-score']) || undefined;
          const cves = lista(cl['cve-id']).filter(x => /^cve-\d{4}-\d{4,7}$/i.test(x)).map(x => ({ id: x.toUpperCase(), sev: sev[j.info?.severity] || 'info', ...(cvss && { cvss }) }));
          const cwes = lista(cl['cwe-id']).map(x => Number(/\d+/.exec(x)?.[0])).filter(Boolean);
          add('nuclei:' + j['template-id'], j['matched-at'] || alvo, (j['extracted-results'] || []).join(', '), {
            ...(cves.length && { cves }), ...(cwes.length && { cwes }),
            sev: sev[j.info?.severity] || 'info', titulo: j.info?.name || j['template-id'],
            risco: j.info?.description || 'Detectado por template do Nuclei.', tags: [].concat(j.info?.tags || []).join(',').slice(0, 300), correcao: j.info?.remediation || 'Ver as referências do template ' + j['template-id'] + '.',
          });
        } catch { /* linha que não é JSON */ }
      }
    });
    p.on('error', () => res(false)); // nuclei não instalado: segue sem ele
    p.on('close', code => res(code === 0));
  });
}

// ---------- APIs: Swagger / OpenAPI (JSON) ----------
// Endereços onde as ferramentas mais comuns publicam a especificação.
const CAMINHOS_API = ['openapi.json', 'swagger.json', 'v3/api-docs', 'v2/api-docs', 'swagger/v1/swagger.json', 'api-docs', 'api/openapi.json', 'api/swagger.json'];
const resolverRef = (spec, x, prof = 0) => {
  if (!x?.$ref || prof > 8) return x;
  const alvo = x.$ref.replace(/^#\//, '').split('/').reduce((o, k) => o?.[k.replace(/~1/g, '/').replace(/~0/g, '~')], spec);
  return resolverRef(spec, alvo, prof + 1);
};
// Valor de exemplo para um esquema: o exemplo da própria especificação, ou algo do tipo certo.
function exemploDe(spec, esquema, prof = 0) {
  const s = resolverRef(spec, esquema) || {};
  if (prof > 4) return null;
  if (s.example !== undefined) return s.example;
  if (s.default !== undefined) return s.default;
  if (s.enum?.length) return s.enum[0];
  const tipo = s.type || (s.properties ? 'object' : s.items ? 'array' : 'string');
  if (s.allOf) return Object.assign({}, ...s.allOf.map(x => exemploDe(spec, x, prof + 1)).filter(o => o && typeof o === 'object'));
  if (s.oneOf || s.anyOf) return exemploDe(spec, (s.oneOf || s.anyOf)[0], prof + 1);
  if (tipo === 'object') return Object.fromEntries(Object.entries(s.properties || {}).slice(0, 30).map(([k, v]) => [k, exemploDe(spec, v, prof + 1)]));
  if (tipo === 'array') return [exemploDe(spec, s.items, prof + 1)];
  if (tipo === 'integer' || tipo === 'number') return 1;
  if (tipo === 'boolean') return true;
  return { email: 'teste@exemplo.com', date: '2026-01-01', 'date-time': '2026-01-01T00:00:00Z', uuid: '00000000-0000-4000-8000-000000000000', uri: 'https://exemplo.com' }[s.format] || 'teste';
}
// Rotas da especificação: { metodo, url, query, corpo, seguranca }. Só o que dá para montar com exemplos.
export function rotasDaApi(spec, urlSpec) {
  let base;
  try {
    if (spec.openapi) base = new URL(String(spec.servers?.[0]?.url || '/').replace(/\{[^}]*\}/g, ''), urlSpec);
    else base = new URL((spec.basePath || '/'), spec.host ? `${spec.schemes?.[0] || new URL(urlSpec).protocol.slice(0, -1)}://${spec.host}` : urlSpec);
  } catch { return []; }
  const raiz = base.href.replace(/\/$/, '');
  const rotas = [];
  for (const [caminho, item] of Object.entries(spec.paths || {}).slice(0, 300)) {
    for (const metodo of ['get', 'post', 'put', 'patch']) {
      const op = item?.[metodo]; if (!op) continue;
      const params = [...(item.parameters || []), ...(op.parameters || [])].map(p => resolverRef(spec, p)).filter(Boolean);
      const valor = p => { const v = exemploDe(spec, p.schema || p); return v == null || typeof v === 'object' ? '1' : String(v); };
      const urlCaminho = caminho.replace(/\{([^}]+)\}/g, (_, n) => encodeURIComponent(valor(params.find(p => p.in === 'path' && p.name === n) || {})));
      const query = Object.fromEntries(params.filter(p => p.in === 'query').map(p => [p.name, valor(p)]));
      let corpo = null;
      const esquema = spec.openapi ? resolverRef(spec, op.requestBody)?.content?.['application/json']?.schema : params.find(p => p.in === 'body')?.schema;
      if (esquema) { const c = exemploDe(spec, esquema); if (c && typeof c === 'object' && !Array.isArray(c)) corpo = c; }
      const seguranca = (op.security ?? spec.security ?? []).some(s => Object.keys(s).length);
      rotas.push({ metodo: metodo.toUpperCase(), url: raiz + urlCaminho, query, corpo, seguranca });
    }
  }
  return rotas;
}

// ---------- Navegador sem janela (Edge ou Chrome), para sistemas em React, Angular, Vue... ----------
const NAVEGADORES = process.platform === 'win32'
  ? [[process.env['ProgramFiles(x86)'], 'Microsoft\\Edge\\Application\\msedge.exe'], [process.env.ProgramFiles, 'Microsoft\\Edge\\Application\\msedge.exe'],
    [process.env.ProgramFiles, 'Google\\Chrome\\Application\\chrome.exe'], [process.env['ProgramFiles(x86)'], 'Google\\Chrome\\Application\\chrome.exe']].filter(([a]) => a).map(([a, b]) => join(a, b))
  : ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable'];
export const acharNavegador = () => process.env.SONDA_NAVEGADOR || NAVEGADORES.find(p => existsSync(p)) || null;
// Sinais de página montada por JavaScript.
const SPA = /<app-root|ng-version=|data-reactroot|id=["'](root|app|__next|__nuxt)["'][^>]*>\s*<\/div>|__NEXT_DATA__|window\.__NUXT__/i;

// Abre o navegador sem janela e conecta pelo protocolo de depuração (CDP). Devolve a aba pronta para usar.
async function abrirNavegador({ inseguro }) {
  const exe = acharNavegador();
  if (!exe) throw Object.assign(new Error('Nenhum navegador (Edge ou Chrome) encontrado no servidor da Sonda.'), { simples: true });
  if (typeof WebSocket === 'undefined') throw Object.assign(new Error('O Node do servidor é antigo para controlar o navegador (precisa da versão 22 ou mais nova).'), { simples: true });
  const pasta = await mkdtemp(join(tmpdir(), 'sonda-navegador-'));
  const args = ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-sync',
    '--disable-background-networking', '--disable-dev-shm-usage', '--mute-audio', '--remote-debugging-port=0', `--user-data-dir=${pasta}`, 'about:blank'];
  // Primeiro com a sandbox do navegador. No Linux, se o sistema não deixar (serviço, root, AppArmor), tenta sem ela.
  let proc = null; let semSandbox = false; let ws = null;
  const fechar = async () => {
    try { ws?.close(); } catch { /* já fechado */ }
    proc?.kill();
    await new Promise(r => setTimeout(r, 300));
    await rm(pasta, { recursive: true, force: true }).catch(() => {});
  };
  const abrir = async extra => {
    let saiu = false;
    proc = spawn(exe, [...extra, ...args], { stdio: 'ignore', env: { ...process.env, HOME: process.env.HOME || pasta } });
    proc.on('exit', () => { saiu = true; }); proc.on('error', () => { saiu = true; });
    for (let i = 0; i < 100 && !saiu; i++) {
      const p = (await readFile(join(pasta, 'DevToolsActivePort'), 'utf8').catch(() => '')).split('\n')[0];
      if (p) return p;
      await new Promise(r => setTimeout(r, 150));
    }
    proc.kill(); return null;
  };
  try {
    let porta = await abrir([]);
    if (!porta && process.platform === 'linux') { semSandbox = true; porta = await abrir(['--no-sandbox']); }
    if (!porta) throw Object.assign(new Error('O navegador não abriu.'), { simples: true });
    const versao = await (await fetch(`http://127.0.0.1:${porta}/json/version`)).json();
    ws = new WebSocket(versao.webSocketDebuggerUrl);
    await new Promise((ok, falha) => { ws.onopen = ok; ws.onerror = () => falha(new Error('não conectou no navegador')); });
    let seq = 0; const pendentes = new Map(); const eventos = [];
    ws.onmessage = e => {
      const m = JSON.parse(e.data);
      if (m.id && pendentes.has(m.id)) { const p = pendentes.get(m.id); pendentes.delete(m.id); if (m.error) p.falha(new Error(m.error.message)); else p.ok(m.result); }
      else eventos.forEach(f => f(m));
    };
    const cmd = (method, params = {}, sessionId) => new Promise((ok, falha) => {
      const id = ++seq; pendentes.set(id, { ok, falha });
      ws.send(JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) }));
      setTimeout(() => { if (pendentes.delete(id)) falha(new Error('o navegador não respondeu: ' + method)); }, 20000);
    });
    const { targetId } = await cmd('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cmd('Target.attachToTarget', { targetId, flatten: true });
    const s = (m, p) => cmd(m, p, sessionId);
    let carregou = () => {};
    eventos.push(m => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') carregou(); });
    await s('Page.enable'); await s('Network.enable');
    if (inseguro) await s('Security.setIgnoreCertificateErrors', { ignore: true });
    // Espera a página carregar (no máximo 15 s) depois de uma ação: navegar, clicar.
    const esperarCarga = async (acao, ms = 15000) => { await Promise.race([new Promise(r => { carregou = r; Promise.resolve(acao()).catch(r); }), new Promise(r => setTimeout(r, ms))]); };
    const avaliar = async expr => { const { result } = await s('Runtime.evaluate', { expression: expr, returnByValue: true }).catch(() => ({})); return result?.value; };
    return { s, eventos, sessionId, esperarCarga, avaliar, semSandbox, fechar };
  } catch (e) { await fechar(); throw e; }
}

// Abre o navegador, visita as páginas e devolve os links e as chamadas de API que o JavaScript fez.
async function navegar({ paginas, cookies, inseguro, dentro, aoVisitar, sinal }) {
  const chamadas = new Map(); const links = new Set(); const htmls = [];
  let nav;
  try {
    nav = await abrirNavegador({ inseguro });
    const { s, eventos, sessionId } = nav;
    eventos.push(m => {
      if (m.sessionId !== sessionId) return;
      if (m.method === 'Network.requestWillBeSent' && ['XHR', 'Fetch'].includes(m.params.type)) {
        const q = m.params.request; let u; try { u = new URL(q.url); } catch { return; }
        if (!dentro(u)) return;
        const k = q.method + ' ' + u.href;
        if (!chamadas.has(k) && chamadas.size < 200) chamadas.set(k, { metodo: q.method, url: u.href, corpo: q.postData || null, tipo: q.headers?.['Content-Type'] || q.headers?.['content-type'] || '' });
      }
    });
    // Nada de sair, apagar ou excluir enquanto navega.
    await s('Network.setBlockedURLs', { urls: ['*logout*', '*logoff*', '*signout*', '*sign-out*', '*/sair*', '*excluir*', '*delete*', '*remover*'] });
    if (cookies.length) await s('Network.setCookies', { cookies });
    for (const url of paginas) {
      if (sinal?.aborted) break;
      aoVisitar?.(url);
      await nav.esperarCarga(() => s('Page.navigate', { url }));
      await new Promise(r => setTimeout(r, 1500)); // as chamadas de API que a tela faz logo depois de abrir
      const v = await nav.avaliar('JSON.stringify({ l: [...document.querySelectorAll("a[href]")].map(a => a.href).slice(0, 500), h: document.documentElement.outerHTML.slice(0, 500000), u: location.href })');
      const r = v ? JSON.parse(v) : null;
      if (r) { r.l.forEach(l => links.add(l)); htmls.push({ url: r.u, html: r.h }); }
    }
    return { ok: true, detalhe: `${paginas.length} ${paginas.length === 1 ? 'página aberta' : 'páginas abertas'} no navegador${nav.semSandbox ? ' (sem a sandbox, que o servidor não permitiu)' : ''}; ${chamadas.size} ${chamadas.size === 1 ? 'chamada' : 'chamadas'} de API encontradas.`, chamadas: [...chamadas.values()], links: [...links], htmls };
  } catch (e) {
    return { ok: false, detalhe: e.simples ? e.message : `Não consegui usar o navegador: ${e.message}` };
  } finally { await nav?.fechar(); }
}

// Login pelo navegador, para SSO (Microsoft Entra, Google, Keycloak, ADFS, Okta) e telas montadas por JavaScript.
// Em cada etapa, preenche o que aparecer (usuário, senha, código de 6 dígitos), clica no botão e espera a próxima,
// até voltar para o sistema. No fim, entrega os cookies do sistema para a varredura seguir sem navegador.
const ETAPA_LOGIN = `(() => {
  const vis = e => { const r = e.getBoundingClientRect(); const st = getComputedStyle(e); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && !e.disabled && !e.readOnly; };
  const txt = i => [i.name, i.id, i.placeholder, i.getAttribute('aria-label'), i.autocomplete].join(' ');
  const ins = [...document.querySelectorAll('input')].filter(vis);
  const senha = ins.find(i => i.type === 'password');
  const codigo = ins.find(i => i !== senha && /^(text|number|tel)$/.test(i.type) && /one-time-code|otp|totp|mfa|2fa|codigo|código|code|verifica|pin\\b|otc/i.test(txt(i)));
  const usuario = ins.find(i => i !== codigo && (i.type === 'email' || /^text$/.test(i.type) && /user|login|e-?mail|cpf|usuario|usuário|matricula|account|conta|loginfmt/i.test(txt(i))));
  return JSON.stringify({ u: location.href, senha: !!senha, codigo: !!codigo, usuario: !!usuario && !usuario.value, titulo: document.title.slice(0, 120) });
})()`;
const PREENCHER = (valores) => `(() => {
  const v = ${JSON.stringify(valores)};
  const vis = e => { const r = e.getBoundingClientRect(); const st = getComputedStyle(e); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && !e.disabled; };
  const txt = i => [i.name, i.id, i.placeholder, i.getAttribute('aria-label'), i.autocomplete].join(' ');
  const set = (el, x) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, x); el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); };
  const ins = [...document.querySelectorAll('input')].filter(vis);
  const senha = ins.find(i => i.type === 'password');
  const codigo = ins.find(i => i !== senha && /^(text|number|tel)$/.test(i.type) && /one-time-code|otp|totp|mfa|2fa|codigo|código|code|verifica|pin\\b|otc/i.test(txt(i)));
  const usuario = ins.find(i => i !== codigo && (i.type === 'email' || /^text$/.test(i.type) && /user|login|e-?mail|cpf|usuario|usuário|matricula|account|conta|loginfmt/i.test(txt(i))));
  let ultimo = null;
  if (usuario && !usuario.value && v.usuario) { set(usuario, v.usuario); ultimo = usuario; }
  if (senha && v.senha) { set(senha, v.senha); ultimo = senha; }
  if (codigo && v.codigo) { set(codigo, v.codigo); ultimo = codigo; }
  const raiz = ultimo?.form || document;
  const botoes = [...raiz.querySelectorAll('button, input[type=submit], [role=button]')].filter(vis);
  const nome = b => (b.innerText || b.value || b.getAttribute('aria-label') || '').trim();
  const PROXIMO = /^(entrar|acessar|login|log in|sign in|next|próximo|proximo|avançar|avancar|continuar|continue|verificar|verify|confirmar|confirm|enviar|submit|ok|sim|yes|aceitar|accept)$/i;
  const SAIR = /cancel|voltar|back|esqueci|forgot|sair|logout|não|nao|^no$/i;
  const b = botoes.find(x => PROXIMO.test(nome(x))) || (ultimo && botoes.find(x => (x.type === 'submit') && !SAIR.test(nome(x))));
  if (b) { b.click(); return 'clicou: ' + nome(b); }
  if (ultimo?.form) { ultimo.form.requestSubmit ? ultimo.form.requestSubmit() : ultimo.form.submit(); return 'enviou o formulário'; }
  return '';
})()`;
async function loginNavegador({ cred, codigo, origem, caminhoLogin, inseguro, sinal }) {
  let nav;
  try {
    nav = await abrirNavegador({ inseguro });
    await nav.esperarCarga(() => nav.s('Page.navigate', { url: cred.url }));
    let ultimaUrl = ''; let repeticoes = 0; const passos = [];
    for (let i = 0; i < 12; i++) {
      if (sinal?.aborted) throw new Error('cancelada');
      await new Promise(r => setTimeout(r, 1200)); // telas que montam o formulário por JavaScript
      const e = JSON.parse(await nav.avaliar(ETAPA_LOGIN) || '{}');
      if (e.codigo && codigo) e.valorCodigo = await codigo();
      if (!e.u) break;
      const aqui = new URL(e.u);
      const deVolta = aqui.origin === origem && !e.senha && !e.codigo && !e.usuario && aqui.pathname !== caminhoLogin;
      if (deVolta) {
        const { cookies } = await nav.s('Network.getAllCookies');
        const host = new URL(origem).hostname;
        const doSistema = cookies.filter(c => { const d = c.domain.replace(/^\./, ''); return host === d || host.endsWith('.' + d); });
        return { ok: true, cookies: doSistema.map(c => [c.name, c.value]), detalhe: `Entrou como ${cred.usuario} pelo navegador${passos.length > 1 ? ` (${passos.length} etapas: ${[...new Set(passos)].join(' → ')})` : ''}.` };
      }
      if (e.codigo && !codigo) return { ok: false, detalhe: `O login pediu o código de verificação (2 fatores) em ${aqui.host}. Cadastre o segredo do app autenticador do usuário de teste no sistema.` };
      repeticoes = e.u === ultimaUrl ? repeticoes + 1 : 0; ultimaUrl = e.u;
      if (repeticoes >= 3) return { ok: false, detalhe: `O login parou em ${aqui.host}${aqui.pathname} ("${e.titulo}"): usuário ou senha recusados, captcha, ou uma etapa que a Sonda não sabe preencher.` };
      const feito = await nav.avaliar(PREENCHER({ usuario: cred.usuario, senha: e.senha ? cred.senha : '', codigo: e.valorCodigo || '' }));
      if (!feito && !e.senha && !e.codigo && !e.usuario) continue; // página intermediária que redireciona sozinha
      passos.push(aqui.host);
      await nav.esperarCarga(() => new Promise(r => setTimeout(r, 50)), 10000);
    }
    return { ok: false, detalhe: 'O login pelo navegador não voltou para o sistema depois de 12 etapas.' };
  } catch (e) {
    if (e.message === 'cancelada') throw e;
    return { ok: false, detalhe: e.simples ? e.message : `Não consegui entrar pelo navegador: ${e.message}` };
  } finally { await nav?.fechar(); }
}

// Descoberta: nomes do domínio que já ganharam certificado HTTPS. Todo certificado público fica registrado
// (Certificate Transparency) e o crt.sh deixa consultar. Não acessa os sites: só pergunta ao DNS se o nome existe.
export const DOMINIO_OK = /^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
export const NOME_ESQUECIDO = /(^|[.-])(homolog\w*|hml|hmg|teste?s?|test|dev|desenv\w*|stage|staging|stg|qa|uat|old|antigo|legado|legacy|backup|bkp|tmp|temp|admin|painel|beta|demo|sandbox|preprod|pre-prod)([.-]|\d|$)/i;
export async function descobrirNomes(dominio, { sinal, dns = null } = {}) {
  dominio = String(dominio || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (!DOMINIO_OK.test(dominio)) throw new Error('Domínio inválido. Use algo como empresa.com.br.');
  const base = process.env.SONDA_CRTSH_URL || 'https://crt.sh/';
  let r;
  try { r = await fetch(`${base}?q=${encodeURIComponent('%.' + dominio)}&output=json`, { signal: sinal || AbortSignal.timeout(60000), headers: { accept: 'application/json' } }); }
  catch (e) { throw new Error(`O crt.sh não respondeu (${e.name === 'TimeoutError' ? 'demorou demais' : e.message}). Tente de novo em alguns minutos.`); }
  if (!r.ok) throw new Error(`O crt.sh respondeu HTTP ${r.status}. Tente de novo em alguns minutos.`);
  const txt = await r.text();
  if (txt.length > 40 * 1024 * 1024) throw new Error('Resposta grande demais do crt.sh.');
  let lista; try { lista = JSON.parse(txt || '[]'); } catch { throw new Error('O crt.sh mandou uma resposta que não é JSON.'); }
  const nomes = new Map();
  for (const c of Array.isArray(lista) ? lista : []) {
    for (let n of String(c.name_value || '').split('\n')) {
      n = n.trim().toLowerCase().replace(/^\*\./, '');
      if (!(n === dominio || n.endsWith('.' + dominio)) || !DOMINIO_OK.test(n)) continue;
      const desde = String(c.not_before || '').slice(0, 10); const ate = String(c.not_after || '').slice(0, 10);
      const x = nomes.get(n) || { nome: n, primeiro: desde, ultimo: ate };
      if (desde && (!x.primeiro || desde < x.primeiro)) x.primeiro = desde;
      if (ate && ate > (x.ultimo || '')) x.ultimo = ate;
      nomes.set(n, x);
    }
    if (nomes.size >= 1000) break;
  }
  // Responde no DNS? (16 por vez, no máximo 3 s cada)
  const { lookup } = await import('node:dns/promises');
  const todos = [...nomes.values()].sort((a, b) => a.nome.localeCompare(b.nome));
  for (let i = 0; i < todos.length; i += 16) await Promise.all(todos.slice(i, i + 16).map(async x => {
    x.ip = await Promise.race([lookup(x.nome).then(r => r.address, () => ''), new Promise(r => setTimeout(() => r(''), 3000))]);
    x.atencao = NOME_ESQUECIDO.test(x.nome.slice(0, -dominio.length));
    const t = await riscoTomada(x.nome, { dns }).catch(() => null); if (t) x.tomada = t;
  }));
  return todos;
}

// ---------- Portas de serviços internos ----------
// [porta, serviço, teste sem senha]. Só conexão TCP e um comando de leitura inofensivo; SSH, HTTP e HTTPS não entram.
const PORTAS = [
  [21, 'FTP (senhas trafegam sem criptografia)'], [23, 'Telnet (senhas trafegam sem criptografia)'], [445, 'SMB (compartilhamento de arquivos do Windows)'],
  [1433, 'SQL Server'], [1521, 'Oracle'], [3306, 'MySQL/MariaDB'], [5432, 'PostgreSQL'], [27017, 'MongoDB'],
  [3389, 'Área de trabalho remota (RDP)'], [5900, 'VNC (acesso remoto)'],
  [6379, 'Redis', 'redis'], [11211, 'Memcached', 'memcached'], [9200, 'Elasticsearch', 'http:/:cluster_name'], [5984, 'CouchDB', 'http:/_all_dbs:^\\['],
  [2375, 'API do Docker sem TLS', 'http:/version:ApiVersion'],
];
// Abre a conexão, manda "envio" (se houver) e devolve o que chegar em até 2,5 s; null se a porta não abrir.
function conversar(host, porta, envio) {
  return new Promise(ok => {
    let dados = ''; let aberto = false; let fim = false;
    const s = net.connect({ host, port: porta });
    const acabar = () => { if (fim) return; fim = true; s.destroy(); ok(aberto ? dados : null); };
    s.setTimeout(2500, acabar);
    s.on('connect', () => { aberto = true; if (envio) s.write(envio); else acabar(); });
    s.on('data', b => { dados += b.toString('latin1'); if (dados.length > 4096) acabar(); });
    s.on('error', acabar); s.on('close', acabar);
  });
}
async function servicoSemSenha(host, porta, teste) {
  if (teste === 'redis') { const r = await conversar(host, porta, 'PING\r\n'); return /^\+PONG/.test(r || '') && 'respondeu PING sem pedir senha'; }
  if (teste === 'memcached') { const r = await conversar(host, porta, 'stats\r\n'); return /^STAT /m.test(r || '') && 'mostrou as estatísticas sem pedir senha'; }
  const [, caminho, padrao] = teste.split(':');
  const r = await conversar(host, porta, `GET ${caminho} HTTP/1.0\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
  const corpo = String(r || '').split('\r\n\r\n').slice(1).join('');
  return /^HTTP\/1\.[01] 200/.test(r || '') && new RegExp(padrao, 'm').test(corpo) && `GET ${caminho} respondeu sem pedir senha`;
}
// lista: [[porta, nome, teste]]; no teste, portas do servidor falso. Endereço da própria máquina só com lista explícita.
export async function conferirPortas(host, lista = null) {
  host = host.replace(/^\[|\]$/g, '');
  if (!lista && (/^(localhost|127\.|::1$|0\.)/.test(host))) return [];
  const achados = [];
  await Promise.all((lista || PORTAS).map(async ([porta, nome, teste]) => {
    if (await conversar(host, porta) === null) return;
    const aberto = teste ? await servicoSemSenha(host, porta, teste).catch(() => false) : false;
    achados.push(aberto ? { id: 'servico_sem_senha', evidencia: `Porta ${porta}: ${nome} ${aberto}` } : { id: 'porta_exposta', evidencia: `Porta ${porta} aberta: ${nome}` });
  }));
  return achados.sort((a, b) => a.evidencia.localeCompare(b.evidencia, 'pt-BR', { numeric: true }));
}

// ---------- Subdomínio que pode ser tomado ----------
// [nome do alvo do CNAME, provedor, texto da página quando o serviço não existe mais (se o nome ainda resolve)]
const PROVEDORES_TOMADA = [
  [/\.(azurewebsites\.net|cloudapp\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net|azure-api\.net|azurefd\.net|azurestaticapps\.net|azurecontainer\.io)$/, 'Microsoft Azure'],
  [/\.elasticbeanstalk\.com$/, 'AWS Elastic Beanstalk'],
  [/(^|\.)s3[.-]([a-z0-9-]+\.)?amazonaws\.com$|\.s3-website[.-][a-z0-9-]+\.amazonaws\.com$/, 'Amazon S3', /NoSuchBucket|The specified bucket does not exist/],
  [/\.github\.io$/, 'GitHub Pages', /There isn't a GitHub Pages site here/],
  [/\.(herokuapp|herokudns)\.com$/, 'Heroku', /no-such-app|No such app/],
  [/\.myshopify\.com$/, 'Shopify', /Sorry, this shop is currently unavailable/],
  [/\.pantheonsite\.io$/, 'Pantheon', /404 error unknown site/],
  [/\.surge\.sh$/, 'Surge', /project not found/],
  [/\.bitbucket\.io$/, 'Bitbucket', /Repository not found/],
  [/\.ghost\.io$/, 'Ghost', /Domain error|no longer here/],
  [/\.zendesk\.com$/, 'Zendesk', /Help Center Closed/],
  [/\.readthedocs\.io$/, 'Read the Docs', /unknown to Read the Docs/],
  [/\.fastly\.net$/, 'Fastly', /Fastly error: unknown domain/],
];
// Segue a cadeia de CNAME. Se o último alvo não existe (NXDOMAIN), o nome está "pendurado"; num provedor de nuvem,
// qualquer um cria o serviço com aquele nome. Se o alvo ainda existe, só nos provedores conhecidos abre a página
// inicial uma vez para ver a mensagem de "serviço não existe". dns e buscar são injetáveis no teste.
export async function riscoTomada(nome, { dns = null, buscar = fetch } = {}) {
  dns = dns?.resolveCname ? dns : await import('node:dns/promises');
  const comTempo = p => Promise.race([p, new Promise((_, n) => setTimeout(() => n(Object.assign(new Error('tempo'), { code: 'ETIMEOUT' })), 3000))]);
  const cadeia = []; let atual = nome; let pendurado = false;
  for (let i = 0; i < 6; i++) {
    try { const r = await comTempo(dns.resolveCname(atual)); if (!r?.length) break; atual = String(r[0]).replace(/\.$/, '').toLowerCase(); cadeia.push(atual); }
    catch (e) { pendurado = e.code === 'ENOTFOUND' && cadeia.length > 0; break; }
  }
  if (!cadeia.length) return null;
  const prov = PROVEDORES_TOMADA.find(([re]) => cadeia.some(n => re.test(n)));
  const ultimo = cadeia.at(-1);
  if (pendurado) return { alvo: ultimo, provedor: prov?.[1] || '', sev: prov ? 'alta' : 'média', motivo: `${nome} aponta para ${ultimo}${prov ? ` (${prov[1]})` : ''}, que não existe mais` };
  if (!prov?.[2]) return null;
  for (const esquema of ['https', 'http']) {
    try {
      const r = await buscar(`${esquema}://${nome}/`, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'Sonda' } });
      const m = (await r.text()).slice(0, 65536).match(prov[2]);
      if (m) return { alvo: ultimo, provedor: prov[1], sev: 'alta', motivo: `${nome} aponta para ${ultimo} (${prov[1]}), que responde "${m[0]}": o serviço não existe mais` };
      return null;
    } catch { /* tenta http */ }
  }
  return null;
}

// ---------- E-mail do domínio (SPF e DMARC) ----------
// Domínio "da empresa" a partir do nome do site: portal.empresa.com.br → empresa.com.br. Sem lista pública de sufixos:
// sufixo de 2 partes (com.br, co.uk, gov.br...) quando o penúltimo rótulo é curto e o último tem 2 letras.
const SEGUNDO_NIVEL = /^(com|net|org|gov|edu|mil|co|ac|or|ne|go|nom|art|eng|adv|med|ind|inf|sp|rj|mg|ltd|plc)$/;
export function dominioDeEmail(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!host.includes('.') || net.isIP(host.replace(/^\[|\]$/g, '')) || /\.(local|localhost|internal|intranet|lan|home|corp|test|example|invalid)$/.test(host)) return '';
  const p = host.split('.');
  const n = p.length >= 3 && p.at(-1).length === 2 && SEGUNDO_NIVEL.test(p.at(-2)) ? 3 : 2;
  return p.length >= n ? p.slice(-n).join('.') : '';
}
// Avalia os registros (TXT do domínio, TXT de _dmarc, MX). Devolve [{ id, evidencia, sev? }].
// Domínio sem MX (não recebe e-mail) ainda pode ser usado para golpe, mas o risco é menor: baixa.
export function avaliarEmail(dominio, { txt = [], dmarc = [], mx = [] }) {
  const achados = []; const semMx = !mx.length; const sev = semMx ? 'baixa' : undefined;
  const spfs = txt.map(t => [].concat(t).join('')).filter(t => /^v=spf1(\s|$)/i.test(t.trim()));
  const ev = t => `${dominio}: ${t}${semMx ? ' (o domínio não recebe e-mail, mas pode ser usado como remetente falso)' : ''}`;
  if (!spfs.length) achados.push({ id: 'email_sem_spf', evidencia: ev('nenhum registro SPF'), sev });
  else if (spfs.length > 1) achados.push({ id: 'email_sem_spf', evidencia: ev(`${spfs.length} registros SPF: os provedores tratam como inválido`), sev });
  else {
    const todos = /(^|\s)([+?~-]?)all(\s|$)/i.exec(spfs[0]); const q = todos ? todos[2] || '+' : '';
    if (q === '+') achados.push({ id: 'email_sem_spf', evidencia: ev(`SPF "${spfs[0].slice(0, 120)}" termina em +all: autoriza qualquer servidor`), sev: 'alta' });
    else if (q === '?' || (!todos && !/redirect=/i.test(spfs[0]))) achados.push({ id: 'email_sem_spf', evidencia: ev(`SPF "${spfs[0].slice(0, 120)}" não recusa ninguém (falta -all ou ~all)`), sev });
  }
  const d = dmarc.map(t => [].concat(t).join('')).filter(t => /^v=DMARC1/i.test(t.trim()));
  if (!d.length) achados.push({ id: 'email_sem_dmarc', evidencia: ev(`nenhum registro em _dmarc.${dominio}`), sev });
  else {
    const p = /(?:^|;)\s*p\s*=\s*(\w+)/i.exec(d[0])?.[1]?.toLowerCase();
    if (!p || p === 'none') achados.push({ id: 'email_sem_dmarc', evidencia: ev(`DMARC "${d[0].slice(0, 120)}" só monitora (p=none): e-mail falso continua sendo entregue`), sev: 'baixa' });
  }
  return achados;
}
// Consulta o DNS (resolvedor injetável no teste). Domínio que não existe ou DNS fora: não conclui nada.
export async function conferirEmail(host, dns = null) {
  const dominio = dominioDeEmail(host); if (!dominio) return [];
  dns ||= await import('node:dns/promises');
  const pedir = async f => { try { return await Promise.race([f(), new Promise((_, n) => setTimeout(() => n(new Error('tempo')), 5000))]); } catch (e) { if (/ENODATA|ENOTFOUND/.test(e.code)) return []; throw e; } };
  try {
    const [txt, dmarc, mx] = await Promise.all([pedir(() => dns.resolveTxt(dominio)), pedir(() => dns.resolveTxt('_dmarc.' + dominio)), pedir(() => dns.resolveMx(dominio))]);
    if (!txt.length && !mx.length && !(await pedir(() => dns.resolveNs(dominio))).length) return []; // domínio que não existe no DNS público
    return avaliarEmail(dominio, { txt, dmarc, mx });
  } catch { return []; }
}

// Código de 6 dígitos do app autenticador (TOTP, RFC 6238) a partir do segredo em base32.
function codigoTotp(segredo, agora = Date.now()) {
  const b32 = String(segredo).toUpperCase().replace(/[^A-Z2-7]/g, ''); let bits = ''; const bytes = [];
  for (const ch of b32) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0');
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(Math.floor(agora / 30e3)));
  const h = createHmac('sha1', Buffer.from(bytes)).update(c).digest(); const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// base: endereço do sistema (ex.: https://homologacao.empresa.com.br/portal). A varredura não sai desse caminho.
// login: { url, usuario, senha } para entrar sozinho pelo formulário de login e manter a sessão.
// Perfis de varredura: o quanto testar. "Só configuração" não manda nada nos parâmetros (seguro em produção).
export const PERFIS = {
  padrao: { nome: 'Padrão', descricao: 'Até 80 páginas (ou o que for escolhido) e todos os testes inofensivos.' },
  rapida: { nome: 'Rápida', descricao: 'Até 20 páginas, sem navegador e sem Nuclei. Boa para conferir uma correção ou rodar no pipeline.', max: 20, navegador: false, nuclei: false },
  completa: { nome: 'Completa', descricao: 'Até 300 páginas, com formulários POST e Nuclei. Demora mais e pode gravar dados de teste: prefira homologação.', max: 300, post: true },
  configuracao: { nome: 'Só configuração', descricao: 'HTTPS, cabeçalhos, cookies, arquivos expostos e bibliotecas. Não testa parâmetros nem formulários.', parametros: false, nuclei: false, post: false, forca: false },
};
export async function varrer({ perfil = 'padrao', alvo, base = alvo, login = null, cabecalhos = {}, maxPaginas = 80, testarPost = false, testarForca = false, inseguro = false, soLogin = false, reteste = null, login2 = null, openapi = null, navegador = 'auto', dns = null, portas = null, sinal, aoProgredir = () => {} }) {
  const inicio = new URL(alvo); const origem = inicio.origin; const https = inicio.protocol === 'https:';
  const caminhoBase = new URL(base).pathname;
  const prefixo = caminhoBase.endsWith('/') ? caminhoBase : caminhoBase + '/';
  const dentro = u => u.origin === origem && (u.pathname.startsWith(prefixo) || u.pathname + '/' === prefixo);
  const MARCA = 'snd' + randomBytes(4).toString('hex');
  const achados = []; const chaves = new Set();
  // ponto: onde o parâmetro foi testado (para testar de novo só aquela falha depois).
  const add = (id, url, evidencia = '', info, ponto) => {
    const k = `${id}|${url}|${String(evidencia).slice(0, 80)}`;
    if (chaves.has(k)) return; chaves.add(k);
    achados.push({ id, url, evidencia: String(evidencia).slice(0, String(id).startsWith('componente:') ? 1500 : 600), ...(info && { info }), ...(ponto && { ponto }) });
  };
  // Componente com CVE ou sem suporte. O mesmo script de CDN em várias páginas conta uma vez só (fica a 1ª página onde apareceu).
  const fontesVistas = new Set();
  const componente = (c, url, visto, fonte) => {
    if (fonte) { if (fontesVistas.has(c.chave + '|' + fonte)) return; fontesVistas.add(c.chave + '|' + fonte); }
    add('componente:' + c.chave, url, evidenciaComponente(c, visto), infoComponente(c));
  };
  const fase = f => { if (sinal?.aborted) throw new Error('cancelada'); aoProgredir(f, achados); };
  const pf = PERFIS[perfil] || PERFIS.padrao;
  if (pf.navegador === false) navegador = false;
  const lim = limitador(4); // no máximo 4 requisições ao mesmo tempo, para não derrubar produção

  // Cookies como um navegador: guarda o que o servidor manda e devolve nas próximas requisições.
  const pote = new Map();
  const cookieFixo = Object.entries(cabecalhos).find(([k]) => k.toLowerCase() === 'cookie')?.[1];
  const outros = Object.fromEntries(Object.entries(cabecalhos).filter(([k]) => k.toLowerCase() !== 'cookie'));
  const guardar = (r, jar = pote) => {
    for (const ck of r?.headers.getSetCookie() || []) {
      const [par, ...atributos] = ck.split(';'); const i = par.indexOf('=');
      const nome = par.slice(0, i).trim(); const valor = par.slice(i + 1).trim();
      if (!nome || i < 0) continue;
      if (!valor || /max-age=0|expires=[^;]*1970/i.test(atributos.join(';'))) jar.delete(nome); else jar.set(nome, valor);
    }
    return r;
  };
  const cru = (url, o = {}, jar = pote) => lim(() => {
    const cookie = [cookieFixo, ...[...jar].map(([k, v]) => `${k}=${v}`)].filter(Boolean).join('; ');
    return pedir(url, { ...o, inseguro, sinal, headers: { ...outros, ...(cookie && { cookie }), ...o.headers } });
  }).then(r => guardar(r, jar));
  // Segue redirecionamentos dentro do mesmo site (o login costuma ser POST → 302 → página inicial).
  async function seguir(url, o = {}, jar = pote) {
    let r;
    for (let i = 0; i < 6; i++) {
      r = await cru(url, o, jar);
      const loc = r && r.status >= 300 && r.status < 400 && r.headers.get('location');
      if (!loc) return r;
      const prox = new URL(loc, url);
      if (prox.origin !== origem) return r;
      url = prox.href; o = {};
    }
    return r;
  }

  let sessao = null; let sessao2 = null; let relogins = 0;
  const paginasLogadas = new Map(); // url → tamanho, das páginas da área logada vistas pelo usuário principal
  // Código de 6 dígitos do usuário de teste: nunca usa o mesmo duas vezes (muitos sistemas recusam), espera o próximo.
  let passoUsado = 0;
  const proximoCodigo = async () => {
    let p = Math.floor(Date.now() / 30e3);
    if (p <= passoUsado) { await new Promise(r => setTimeout(r, (passoUsado + 1) * 30e3 - Date.now() + 300)); p = Math.floor(Date.now() / 30e3); }
    passoUsado = p; return codigoTotp(login.totp);
  };
  const PEDE_CODIGO = /autenticador|authenticator|duas etapas|dois fatores|2 fatores|two-factor|2fa|c[óo]digo de verifica|verification code|one-time/i;
  async function entrar(cred = login, jar = pote) {
    if (login.navegador) {
      const r = await loginNavegador({ cred, codigo: cred === login && login.totp ? proximoCodigo : null, origem, caminhoLogin: new URL(cred.url).pathname, inseguro, sinal });
      if (r.ok) for (const [k, v] of r.cookies) jar.set(k, v);
      return { ok: r.ok, detalhe: r.detalhe };
    }
    const pg = await seguir(cred.url, {}, jar);
    if (!pg) return { ok: false, detalhe: 'A página de login não respondeu.' };
    const f = formularios(pg.corpo, pg.url).find(x => x.temSenha);
    if (!f) return { ok: false, detalhe: `Não achei formulário com campo de senha em ${pg.url}.` };
    if (!f.usuario) return { ok: false, detalhe: 'Achei o campo de senha, mas não o campo de usuário.' };
    const antes = new Map(jar);
    const dados = new URLSearchParams({ ...f.campos, [f.usuario]: cred.usuario, [f.senha]: cred.senha });
    let r = f.metodo === 'GET'
      ? await seguir(Object.assign(new URL(f.acao), { search: dados }).href, {}, jar)
      : await seguir(f.acao, { method: 'POST', body: dados, headers: { origin: origem, referer: pg.url } }, jar);
    if (!r) return { ok: false, detalhe: 'O envio do login não teve resposta.' };
    // Segunda etapa: a tela pede o código do app autenticador.
    const fc = !formularios(r.corpo, r.url).some(x => x.temSenha) && formularios(r.corpo, r.url).find(x => x.codigo);
    let comCodigo = false;
    if (fc && (cred === login && login.totp || PEDE_CODIGO.test(r.corpo))) {
      if (!(cred === login && login.totp)) return { ok: false, detalhe: 'O sistema pediu o código de verificação (2 fatores). Cadastre o segredo do app autenticador do usuário de teste no sistema.' };
      const d2 = new URLSearchParams({ ...fc.campos, [fc.codigo]: await proximoCodigo() });
      const pgCodigo = r.url;
      r = fc.metodo === 'GET'
        ? await seguir(Object.assign(new URL(fc.acao), { search: d2 }).href, {}, jar)
        : await seguir(fc.acao, { method: 'POST', body: d2, headers: { origin: origem, referer: pgCodigo } }, jar);
      if (!r) return { ok: false, detalhe: 'O envio do código de verificação não teve resposta.' };
      if (formularios(r.corpo, r.url).some(x => x.codigo && !x.temSenha) && PEDE_CODIGO.test(r.corpo)) return { ok: false, detalhe: 'O código de verificação foi recusado. Confira o segredo cadastrado e se o relógio do servidor da Sonda está certo.' };
      comCodigo = true;
    }
    if (formularios(r.corpo, r.url).some(x => x.temSenha)) return { ok: false, detalhe: 'O sistema voltou para a tela de login: usuário ou senha recusados (ou o login exige captcha/2 fatores).' };
    const ok = { ok: true, detalhe: `Entrou como ${cred.usuario} (campos "${f.usuario}" e "${f.senha}"${comCodigo ? ', com o código de verificação' : ''}).` };
    // Session fixation: algum cookie de sessão de antes do login continuou igual depois de entrar.
    for (const [k, v] of jar)
      if (SESSAO.test(k) && !/csrf|xsrf/i.test(k) && antes.has(k) && antes.get(k) === v) { add('sessao_fixa', login.url, `Cookie "${k}" não mudou após o login`); break; }
    if (r.status < 400) return ok;
    // Entrou (o servidor criou/trocou cookie de sessão), mas a página seguinte quebrou: segue logado e avisa.
    const sessaoNova = [...jar].some(([k, v]) => antes.get(k) !== v);
    if (sessaoNova) return { ...ok, detalhe: `${ok.detalhe} Atenção: a página aberta depois do login (${new URL(r.url).pathname}) respondeu HTTP ${r.status}, um erro do próprio sistema.` };
    const pista = (r.corpo.match(/<title>([^<]{3,120})<\/title>/i)?.[1] || r.corpo.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 200);
    return { ok: false, detalhe: `O login respondeu HTTP ${r.status} e nenhuma sessão foi criada.${pista ? ` Resposta do sistema: "${pista}"` : ''}` };
  }
  // Se a sessão cair no meio (redireciona para o login ou 401), entra de novo e repete a requisição.
  const caiu = r => {
    const loc = r.status >= 300 && r.status < 400 && r.headers.get('location');
    return r.status === 401 || (loc && new URL(loc, r.url).pathname === new URL(login.url).pathname);
  };
  async function req(url, o = {}) {
    let r = await cru(url, o);
    if (r && sessao?.ok && relogins < 3 && caiu(r)) {
      relogins++; sessao = await entrar();
      if (sessao.ok) r = await cru(url, o);
    }
    return r;
  }
  // Testa se o login trava depois de várias senhas erradas. Usa um usuário que não existe,
  // então nunca bloqueia uma conta de verdade.
  async function forcaBruta() {
    const pg = await seguir(login.url);
    const f = pg && formularios(pg.corpo, pg.url).find(x => x.temSenha);
    if (!f || !f.usuario) return;
    const usuarioFalso = 'naoexiste_' + MARCA;
    let bloqueou = false, ultimo, primeiro;
    for (let i = 0; i < 6 && !bloqueou; i++) {
      const dados = new URLSearchParams({ ...f.campos, [f.usuario]: usuarioFalso, [f.senha]: 'ErradaSnd' + i });
      const t = Date.now();
      const r = f.metodo === 'GET'
        ? await seguir(Object.assign(new URL(f.acao), { search: dados }).href)
        : await seguir(f.acao, { method: 'POST', body: dados, headers: { origin: origem, referer: pg.url } });
      if (!r) return;
      ultimo = r; primeiro ||= r;
      if (r.status === 429 || Date.now() - t > 4000 || /bloque|muitas tentativas|aguarde|captcha|too many|locked|limite de tentativas/i.test(r.corpo)) bloqueou = true;
    }
    if (!bloqueou && formularios(ultimo.corpo, ultimo.url).some(x => x.temSenha))
      add('forca_bruta', login.url, '6 tentativas de senha errada sem bloqueio, atraso nem captcha');
    // O usuário de teste com uma senha errada (uma tentativa só): a mensagem muda em relação ao usuário que não existe?
    if (!bloqueou && primeiro && formularios(primeiro.corpo, primeiro.url).some(x => x.temSenha)) {
      const pg2 = await seguir(login.url); const f2 = pg2 && formularios(pg2.corpo, pg2.url).find(x => x.temSenha);
      if (!f2?.usuario) return;
      const dados = new URLSearchParams({ ...f2.campos, [f2.usuario]: login.usuario, [f2.senha]: 'ErradaSnd' + MARCA });
      const r = f2.metodo === 'GET' ? await seguir(Object.assign(new URL(f2.acao), { search: dados }).href) : await seguir(f2.acao, { method: 'POST', body: dados, headers: { origin: origem, referer: pg2.url } });
      const dif = r && formularios(r.corpo, r.url).some(x => x.temSenha) && respostasDiferentes(primeiro, r, usuarioFalso, login.usuario);
      if (dif) add('enumeracao_login', login.url, `Usuário que não existe: ${dif.a} · usuário que existe, com senha errada: ${dif.b}`);
    }
  }

  if (login) {
    if (testarForca) { fase('Testando limite de tentativas de login'); await forcaBruta().catch(() => {}); pote.clear(); }
    fase('Fazendo login');
    sessao = await entrar();
    if (soLogin) return { sessao };
  }

  // Reteste: refaz só a checagem de uma falha, nos locais onde ela apareceu.
  const so = reteste?.id;
  const quer = (...ids) => !so || ids.includes(so);
  const itensUrl = reteste ? [...new Set(reteste.itens.map(a => a.url).filter(u => /^https?:\/\//.test(u)))] : [];

  // 1. HTTPS / certificado
  fase('Verificando HTTPS');
  if (!quer('sem_https', 'tls_invalido', 'tls_expirando', 'tls_antigo', 'tls_cifra_fraca', 'tls_sem_pfs', 'tls_chave_fraca')) { /* reteste de outra falha */ }
  else if (!https) add('sem_https', origem);
  else {
    const host = inicio.hostname.replace(/^\[|\]$/g, ''); const port = +inicio.port || 443;
    const t = await conectarTls(host, port);
    if (!t) add('tls_invalido', origem, 'Não foi possível abrir conexão TLS');
    else {
      if (!t.autorizado) add('tls_invalido', origem, t.erro);
      else {
        const p = prazoCertificado(t.cert);
        if (p.sev) add('tls_expirando', origem, `Vence em ${p.vence} (${p.dias <= 0 ? 'hoje' : p.dias === 1 ? 'amanhã' : `daqui a ${p.dias} dias`}). Emitido por ${p.emissor}.`,
          { ...CATALOGO.tls_expirando, sev: p.sev, titulo: `Certificado HTTPS vence em ${p.dias <= 1 ? (p.dias <= 0 ? 'menos de 1 dia' : '1 dia') : `${p.dias} dias`}` });
      }
      // Chave curta: RSA abaixo de 2048 bits já é considerada quebrável.
      if (t.cert.bits && !t.cert.asn1Curve && t.cert.bits < 2048) add('tls_chave_fraca', origem, `Chave RSA de ${t.cert.bits} bits`);
    }
    if (await conectarTls(host, port, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' })) add('tls_antigo', origem);
    // Cifras quebradas: o servidor não deveria aceitar nenhuma destas.
    const fraca = await conectarTls(host, port, { maxVersion: 'TLSv1.2', ciphers: CIFRAS_FRACAS });
    if (fraca) add('tls_cifra_fraca', origem, `Aceitou ${fraca.cifra || 'cifra fraca'}`);
    // Sem sigilo de encaminhamento: só troca de chave RSA (quem roubar a chave do certificado decifra o tráfego gravado).
    const semPfs = await conectarTls(host, port, { maxVersion: 'TLSv1.2', ciphers: 'AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256' });
    if (semPfs) add('tls_sem_pfs', origem, `Aceitou ${semPfs.cifra || 'troca de chave RSA'}`);
  }

  // Portas de banco de dados, acesso remoto e afins no servidor do sistema (só conexão e leitura inofensiva)
  if (quer('porta_exposta', 'servico_sem_senha') && pf.portas !== false) {
    fase('Conferindo portas de serviços internos');
    for (const a of await conferirPortas(inicio.hostname, portas)) if (quer(a.id)) add(a.id, origem, a.evidencia);
  }
  // Nome do sistema apontando para serviço de nuvem que não existe mais
  if (quer('subdominio_tomavel')) {
    const t = await riscoTomada(inicio.hostname, { dns }).catch(() => null);
    if (t) add('subdominio_tomavel', origem, t.motivo, t.sev !== 'alta' ? { ...CATALOGO.subdominio_tomavel, sev: t.sev } : undefined);
  }
  // E-mail do domínio: SPF e DMARC (só consulta DNS; nada vai para o sistema)
  if (quer('email_sem_spf', 'email_sem_dmarc')) {
    fase('Conferindo o e-mail do domínio');
    for (const a of await conferirEmail(inicio.hostname, dns)) if (quer(a.id)) add(a.id, origem, a.evidencia, a.sev ? { ...CATALOGO[a.id], sev: a.sev } : undefined);
  }

  // 2. Rastreamento
  const fila = reteste ? [...new Set([inicio.href, ...itensUrl.filter(u => dentro(new URL(u)))])] : [inicio.href]; if (reteste) maxPaginas = fila.length;
  const vistas = new Set(); const formas = new Set(); const pontos = new Map(); const pastas = new Set();
  const scripts = new Set(); const formasCsrf = new Set();
  let cabecalhosVistos = false;
  const TOKEN_CSRF = /name\s*=\s*["']?[^"'>\s]*(csrf|xsrf|authenticity|verif|nonce|_token|requestverification)/i;
  const registrar = (metodo, url, campos) => {
    if (reteste) return;
    if (metodo !== 'GET' && !testarPost) return;
    const u = new URL(url);
    const params = metodo === 'GET' ? { ...Object.fromEntries(u.searchParams), ...campos } : campos;
    u.search = '';
    const nomes = Object.keys(params); if (!nomes.length) return;
    pontos.set(metodo + u.href + nomes.sort(), { metodo, url: u.href, params });
  };
  // Chamada de API com corpo JSON: testa cada campo simples (texto, número, sim/não) do corpo.
  const registrarJson = (metodo, url, corpo) => {
    if (reteste || (metodo !== 'GET' && !testarPost)) return;
    const params = Object.fromEntries(Object.entries(corpo).filter(([, v]) => v == null || ['string', 'number', 'boolean'].includes(typeof v)).map(([k, v]) => [k, v == null ? '' : String(v)]));
    if (!Object.keys(params).length) return;
    pontos.set('json' + metodo + url + Object.keys(params).sort(), { metodo, url, params, corpo, json: true });
  };
  const enfileirar = href => {
    let u; try { u = new URL(href); } catch { return; }
    u.hash = '';
    if (!dentro(u) || ESTATICO.test(u.pathname) || PERIGOSO.test(u.pathname + u.search)) return;
    if (u.search) registrar('GET', u.href, {});
    // /produto?id=1 e /produto?id=2 são a mesma página para efeito de teste
    const forma = u.pathname + '?' + [...u.searchParams.keys()].sort();
    if (formas.has(forma) || fila.length > 2000) return;
    formas.add(forma); fila.push(u.href);
  };
  formas.add(inicio.pathname + '?' + [...inicio.searchParams.keys()].sort());
  if (inicio.search) registrar('GET', inicio.href, {});

  // robots.txt e sitemap.xml revelam páginas que não têm link em lugar nenhum.
  fase('Lendo robots.txt e sitemap');
  const semear = async pth => {
    const r = await req(origem + pth);
    if (!r || r.status !== 200 || !r.corpo) return;
    for (const m of r.corpo.matchAll(/(?:Disallow|Allow)\s*:\s*(\/\S*)/gi)) { try { enfileirar(new URL(m[1], origem).href); } catch { /* caminho inválido */ } }
    for (const m of r.corpo.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) enfileirar(m[1]);
    for (const m of r.corpo.matchAll(/Sitemap\s*:\s*(\S+)/gi)) {
      const s = await req(m[1].trim());
      if (s?.corpo) for (const l of s.corpo.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) enfileirar(l[1]);
    }
  };
  if (!reteste) for (const pth of new Set(['/robots.txt', '/sitemap.xml', prefixo + 'robots.txt', prefixo + 'sitemap.xml'])) await semear(pth);

  // Formulários de uma página (do HTML baixado ou do que o navegador montou).
  function lerFormularios(html, url) {
    for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
      const f = formularios('<form' + m[1] + '>' + m[2] + '</form>', url)[0];
      if (!f) continue;
      if (f.temSenha && (f.acao.startsWith('http:') || url.startsWith('http:'))) add('senha_sem_https', url, 'Formulário envia para ' + f.acao);
      if (dentro(new URL(f.acao)) && !PERIGOSO.test(f.acao) && !(login && f.temSenha)) registrar(f.metodo, f.acao, f.campos);
      // CSRF: formulário que altera dados (POST), na área logada, sem campo de token anti-CSRF.
      if (login && f.metodo === 'POST' && !f.temSenha && dentro(new URL(f.acao)) && !TOKEN_CSRF.test(m[2]) && !formasCsrf.has(f.acao)) {
        formasCsrf.add(f.acao); add('sem_csrf', f.acao, 'Formulário POST sem token anti-CSRF; confira também o SameSite do cookie de sessão');
      }
    }
  }
  let spaVisto = false;
  async function rastrear() {
  while (fila.length && vistas.size < maxPaginas) {
    const lote = fila.splice(0, Math.min(4, maxPaginas - vistas.size));
    lote.forEach(u => vistas.add(u));
    fase(`Rastreando páginas (${vistas.size})`);
    for (const r of await Promise.all(lote.map(u => req(u)))) {
      if (!r) continue;
      const p = new URL(r.url).pathname; pastas.add(p.slice(0, p.lastIndexOf('/') + 1));
      passivo(r);
      if (r.status >= 300 && r.status < 400) { const loc = r.headers.get('location'); if (loc && !reteste) enfileirar(new URL(loc, r.url).href); continue; }
      if (!ehHtml(r)) continue;
      if (r.status === 200 && login && sessao?.ok && !reteste && SAIR.test(r.corpo) && paginasLogadas.size < 200) paginasLogadas.set(r.url, r.corpo.length);
      if (r.status === 200 && !cabecalhosVistos) { cabecalhosVistos = true; checarCabecalhos(r); }
      if (!reteste) for (const l of links(r.corpo, r.url)) enfileirar(l);
      if (r.status === 200 && SPA.test(r.corpo)) spaVisto = true;
      coletarRecursos(r);
      lerFormularios(r.corpo, r.url);
    }
  }
  }
  await rastrear();

  // Scripts/estilos de outro domínio sem integrity (SRI), e arquivos .js do próprio site para análise.
  function coletarRecursos(r) {
    for (const m of r.corpo.matchAll(/<script\b([^>]*?)\bsrc\s*=\s*["']([^"']+)["']([^>]*)>/gi)) {
      let u; try { u = new URL(m[2].replace(/&amp;/g, '&'), r.url); } catch { continue; }
      const tag = m[1] + m[3];
      if (u.origin !== origem && !/\bintegrity\s*=/i.test(tag)) add('sem_sri', r.url, 'Script externo sem integrity: ' + u.href);
      for (const c of componentesEm(u.pathname, 'url')) componente(c, r.url, 'script carregado de ' + u.href, u.href);
      if (u.origin === origem && /\.js(\?|$)/i.test(u.pathname) && scripts.size < 40) scripts.add(u.href);
    }
    for (const m of r.corpo.matchAll(/<link\b([^>]*?)>/gi)) {
      if (!/rel\s*=\s*["']?stylesheet/i.test(m[1])) continue;
      const href = attr(m[1], 'href'); if (!href) continue;
      let u; try { u = new URL(href, r.url); } catch { continue; }
      if (u.origin !== origem && !/\bintegrity\s*=/i.test(m[1])) add('sem_sri', r.url, 'Estilo externo sem integrity: ' + u.href);
      for (const c of componentesEm(u.pathname, 'url')) componente(c, r.url, 'estilo carregado de ' + u.href, u.href);
    }
  }

  function checarCabecalhos(r) {
    const h = n => r.headers.get(n) || '';
    const csp = h('content-security-policy');
    if (https && !h('strict-transport-security')) add('sem_hsts', r.url);
    if (!csp) add('sem_csp', r.url);
    if (!/frame-ancestors/i.test(csp) && !h('x-frame-options')) add('sem_clickjacking', r.url);
    if (!/nosniff/i.test(h('x-content-type-options'))) add('sem_nosniff', r.url);
    if (!h('referrer-policy')) add('sem_referrer', r.url);
    const versoes = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'].filter(n => /\d/.test(h(n))).map(n => `${n}: ${h(n)}`);
    if (versoes.length) add('versao_exposta', r.url, versoes.join('\n'));
    const servidor = ['server', 'x-powered-by'].filter(n => h(n)).map(n => `${n}: ${h(n)}`).join('\n');
    for (const c of componentesEm(servidor, 'cabecalho')) componente(c, r.url, 'cabeçalho ' + servidor.replace(/\n/g, ' · '));
    // Página da área logada precisa proibir cache; senão fica guardada em proxy/navegador compartilhado.
    if (login && sessao?.ok && !/no-store|private|no-cache/i.test(h('cache-control'))) add('cache_logado', r.url, 'Cache-Control: ' + (h('cache-control') || '(ausente)'));
  }

  function passivo(r) {
    for (const ck of r.headers.getSetCookie()) {
      const nome = ck.split('=')[0].trim(); const a = ck.toLowerCase();
      if (https && !/;\s*secure/.test(a)) add('cookie_sem_secure', origem, 'Cookie: ' + nome);
      if (SESSAO.test(nome) && !/;\s*httponly/.test(a)) add('cookie_sem_httponly', origem, 'Cookie: ' + nome);
      if (!/;\s*samesite/.test(a)) add('cookie_sem_samesite', origem, 'Cookie: ' + nome);
    }
    if (!r.corpo) return;
    for (const [re, nome] of SEGREDOS) { const m = r.corpo.match(re); if (m) add('segredo_exposto', r.url, `${nome}: ${m[0].slice(0, 10)}… (mascarado)`); }
    const e = r.corpo.match(ERRO) || r.corpo.match(SQL_ERRO);
    if (e) add('erro_detalhado', r.url, trecho(r.corpo, e.index));
    if (/<title>\s*(Index of \/|Directory listing for)/i.test(r.corpo)) add('listagem_diretorio', r.url);
    const misto = https && ehHtml(r) && r.corpo.match(/<(?:script|iframe)[^>]+src\s*=\s*["'](http:\/\/[^"']+)/i);
    if (misto) add('conteudo_misto', r.url, misto[1]);
  }

  // APIs descritas por Swagger/OpenAPI: cada rota vira um ponto de teste.
  let infoApi = null; let infoNavegador = null;
  if (!reteste) {
    fase('Procurando a especificação da API (Swagger/OpenAPI)');
    let spec = null; let urlSpec = null;
    const candidatos = openapi ? [openapi] : [...new Set([origem + '/', origem + prefixo])].flatMap(r => CAMINHOS_API.map(c => r + c));
    for (const c of candidatos) {
      const r = await req(c, { headers: { accept: 'application/json' } });
      if (r?.status !== 200 || !r.corpo) continue;
      try { const j = JSON.parse(r.corpo); if (j && (j.openapi || j.swagger) && j.paths) { spec = j; urlSpec = c; break; } }
      catch { if (openapi) infoApi = { ok: false, detalhe: 'A especificação não está em JSON. A Sonda lê só JSON (a maioria das ferramentas também publica nesse formato).' }; }
    }
    if (spec) {
      if (!openapi) add('api_doc_exposta', urlSpec, `${spec.openapi ? 'OpenAPI ' + spec.openapi : 'Swagger ' + spec.swagger}, ${Object.keys(spec.paths).length} rotas`);
      const rotas = rotasDaApi(spec, urlSpec).filter(r => { try { const u = new URL(r.url); return dentro(u) && !PERIGOSO.test(u.pathname); } catch { return false; } });
      infoApi = { ok: true, detalhe: `${rotas.length} ${rotas.length === 1 ? 'rota lida' : 'rotas lidas'} de ${urlSpec}` };
      const comQuery = r => { const u = new URL(r.url); u.search = new URLSearchParams(r.query); return u.href; };
      for (const r of rotas) {
        if (r.metodo === 'GET' && Object.keys(r.query).length) registrar('GET', comQuery(r), {});
        if (r.corpo) registrarJson(r.metodo, comQuery(r), r.corpo);
      }
      // Rota que a especificação diz exigir autenticação, mas responde sem credencial nenhuma.
      await Promise.all(rotas.filter(r => r.seguranca && r.metodo === 'GET').slice(0, 30).map(async r => {
        const x = await lim(() => pedir(comQuery(r), { inseguro, sinal, headers: { accept: 'application/json' } }));
        if (x?.status === 200 && x.corpo && !ehHtml(x)) add('api_sem_autenticacao', `GET ${comQuery(r)}`, `Respondeu HTTP 200 sem credencial nenhuma (${x.corpo.length} bytes)`);
      }));
    } else if (openapi && !infoApi) infoApi = { ok: false, detalhe: `Não achei a especificação em ${openapi}.` };

    // Sistemas montados por JavaScript: abre as páginas num navegador e pega as chamadas de API que a tela faz.
    if (navegador === true || (navegador === 'auto' && spaVisto)) {
      const host = inicio.hostname;
      const cookies = [...pote].map(([name, value]) => ({ name, value, domain: host, path: '/' }));
      for (const par of String(cookieFixo || '').split(';')) { const i = par.indexOf('='); if (i > 0) cookies.push({ name: par.slice(0, i).trim(), value: par.slice(i + 1).trim(), domain: host, path: '/' }); }
      const paginasNav = [...new Set([inicio.href, ...[...vistas].filter(u => { try { const x = new URL(u); return dentro(x) && !ESTATICO.test(x.pathname); } catch { return false; } })])].slice(0, Math.min(maxPaginas, 20));
      let abertas = 0;
      const nav = await navegar({ paginas: paginasNav, cookies, inseguro, dentro, sinal, aoVisitar: () => fase(`Abrindo as páginas num navegador (${++abertas} de ${paginasNav.length})`) });
      infoNavegador = { ok: nav.ok, detalhe: nav.detalhe };
      if (nav.ok) {
        for (const h of nav.htmls) { try { lerFormularios(h.html, h.url); } catch { /* HTML estranho */ } }
        for (const c of nav.chamadas) {
          if (c.metodo === 'GET') { if (new URL(c.url).search) registrar('GET', c.url, {}); continue; }
          if (/json/i.test(c.tipo) && c.corpo) { try { const corpo = JSON.parse(c.corpo); if (corpo && typeof corpo === 'object' && !Array.isArray(corpo)) registrarJson(c.metodo, c.url, corpo); } catch { /* não é JSON */ } }
          else if (c.corpo && /form-urlencoded/i.test(c.tipo)) registrar(c.metodo, c.url, Object.fromEntries(new URLSearchParams(c.corpo)));
        }
        // Links que só existem depois do JavaScript: rastreia também.
        const antes = vistas.size;
        for (const l of nav.links) enfileirar(l);
        maxPaginas = Math.max(maxPaginas, vistas.size + 20);
        await rastrear();
        if (vistas.size > antes) infoNavegador.detalhe += ` ${vistas.size - antes} páginas novas rastreadas.`;
      }
    }
  }

  // Controle de acesso: (a) página da área logada que abre sem login; (b) usuário comum que abre página restrita.
  if (login && sessao?.ok && !reteste && paginasLogadas.size) {
    fase('Testando controle de acesso');
    const semSenha = r => !formularios(r.corpo, r.url).some(x => x.temSenha);
    await Promise.all([...paginasLogadas.keys()].slice(0, 40).map(async url => {
      const r = await lim(() => pedir(url, { inseguro, sinal, headers: outros }));
      if (r?.status === 200 && ehHtml(r) && SAIR.test(r.corpo) && semSenha(r)) add('sem_autenticacao', url, 'Abriu sem login nenhum e mostrou a página da área logada (com o link de sair)');
    }));
    if (login2) {
      const jar2 = new Map();
      sessao2 = await entrar({ url: login.url, usuario: login2.usuario, senha: login2.senha }, jar2);
      if (sessao2.ok) {
        // O que o usuário comum alcança pelos menus dele.
        const dele = new Set(); const filaC = [inicio.href];
        while (filaC.length && dele.size < maxPaginas) {
          const url = filaC.shift(); if (dele.has(url)) continue;
          dele.add(url); fase(`Testando controle de acesso (${dele.size})`);
          const r = await seguir(url, {}, jar2);
          if (!r || !ehHtml(r)) continue;
          dele.add(r.url);
          for (const l of links(r.corpo, r.url)) {
            let x; try { x = new URL(l); } catch { continue; }
            x.hash = '';
            if (dentro(x) && !ESTATICO.test(x.pathname) && !PERIGOSO.test(x.pathname + x.search) && !dele.has(x.href) && filaC.length < 2000) filaC.push(x.href);
          }
        }
        // Páginas que só apareceram para o usuário principal: o comum abre digitando o endereço?
        for (const [url, tamanho] of paginasLogadas) {
          if (dele.has(url) || url === login.url) continue;
          const r = await cru(url, {}, jar2);
          if (r?.status !== 200 || !ehHtml(r) || !semSenha(r) || NEGADO.test(r.corpo)) continue;
          if (Math.abs(r.corpo.length - tamanho) <= tamanho * 0.35) add('acesso_indevido', url, `O usuário "${login2.usuario}" abriu esta página digitando o endereço; ela só aparece nos menus de "${login.usuario}"`);
        }
      }
    }
  }

  // 3. Arquivos esquecidos, diagnóstico, listagem de pastas, CORS e métodos
  fase('Procurando arquivos expostos');
  const extras = [
    // na raiz do servidor e na pasta do sistema (ex.: /.env e /portal/.env)
    ...[...new Set([origem, origem + prefixo.slice(0, -1)])].flatMap(raiz => ARQUIVOS.filter(([, , id]) => quer(id)).map(async ([caminho, assinatura, id]) => {
      const r = await req(raiz + caminho);
      const m = r && r.status === 200 && r.corpo.match(assinatura);
      if (m) add(id, raiz + caminho, `HTTP 200 · ${r.corpo.length} bytes · conteúdo confirmado (não copiado para o relatório)`);
    })),
    ...[...pastas].filter(p => p !== '/' && quer('listagem_diretorio')).slice(0, 20).map(async p => {
      const r = await req(origem + p);
      if (r?.status === 200 && /<title>\s*(Index of \/|Directory listing for)/i.test(r.corpo)) add('listagem_diretorio', origem + p);
    }),
    quer('cors_null', 'cors_aberto') && (async () => {
      for (const o of ['https://site-malicioso.example', 'null']) {
        const r = await req(inicio.href, { headers: { origin: o } });
        const acao = r?.headers.get('access-control-allow-origin'); const cred = r?.headers.get('access-control-allow-credentials') === 'true';
        if (acao === o && o === 'null') add('cors_null', inicio.href, 'Access-Control-Allow-Origin: null');
        else if (acao === o && cred) add('cors_aberto', inicio.href, `Origin: ${o} → Access-Control-Allow-Origin: ${acao}, Allow-Credentials: true`);
      }
    })(),
    quer('metodos_perigosos') && (async () => {
      const o = await req(inicio.href, { method: 'OPTIONS' });
      const allow = o?.headers.get('allow') || o?.headers.get('access-control-allow-methods') || '';
      if (/PUT|DELETE|TRACE|CONNECT/i.test(allow)) add('metodos_perigosos', inicio.href, 'Allow: ' + allow);
      const t = await req(inicio.href, { method: 'TRACE' });
      if (t?.status === 200 && /^TRACE /m.test(t.corpo)) add('metodos_perigosos', inicio.href, 'TRACE devolve a requisição (Cross-Site Tracing)');
    })(),
    // GraphQL com introspecção aberta
    quer('graphql_introspection') && (async () => {
      const corpo = JSON.stringify({ query: '{__schema{types{name}}}' });
      for (const ep of new Set(['/graphql', '/api/graphql', '/v1/graphql', '/query', prefixo + 'graphql'])) {
        const r = await req(origem + ep, { method: 'POST', body: corpo, headers: { 'content-type': 'application/json' } });
        if (r && r.status < 400 && /"__schema"|"types"\s*:\s*\[/.test(r.corpo || '')) { add('graphql_introspection', origem + ep, 'A introspecção respondeu o esquema completo da API'); break; }
      }
    })(),
    // Host header injection: o Host enviado volta num link ou redirect
    quer('host_header') && (async () => {
      const marca = MARCA + '.example.com';
      const r = await req(inicio.href, { headers: { host: marca } });
      const loc = r?.headers.get('location') || '';
      if (loc.includes(marca) || (r?.corpo && new RegExp('https?://' + marca.replace(/\./g, '\\.')).test(r.corpo)))
        add('host_header', inicio.href, 'O valor enviado no cabeçalho Host voltou num link/redirect da resposta');
    })(),
    // JWT fraco: token emitido pelo sistema (cookie ou cabeçalho) sem assinatura ou com segredo fácil
    quer('jwt_fraco') && (async () => {
      for (const val of [...pote.values(), ...Object.values(cabecalhos)])
        for (const tok of String(val).match(RE_JWT) || []) { const motivo = analisarJwt(tok); if (motivo) { add('jwt_fraco', origem, motivo); return; } }
    })(),
  ];
  await Promise.all(extras);

  // Arquivos .js do próprio site: segredos, source maps e bibliotecas com CVE.
  fase('Analisando arquivos JavaScript');
  if (so === 'sourcemap_exposto') for (const mapa of itensUrl) { const rm = await req(mapa); if (rm?.status === 200 && /"sources"\s*:/.test(rm.corpo || '')) add('sourcemap_exposto', mapa, 'O source map reconstrói o código-fonte original'); }
  if (reteste) { scripts.clear(); if (quer('segredo_js', 'lib_desatualizada') || so.startsWith('componente:')) itensUrl.forEach(u => scripts.add(u)); }
  await Promise.all([...scripts].map(async url => {
    const r = await req(url);
    if (!r || r.status !== 200 || !r.corpo) return;
    for (const [re, nome] of [...SEGREDOS, ...SEGREDOS_JS]) { const m = r.corpo.match(re); if (m) add('segredo_js', url, `${nome}: ${m[0].slice(0, 12)}… (mascarado)`); }
    for (const c of componentesEm(r.corpo, 'js')) componente(c, url, 'arquivo JavaScript do site');
    const sm = r.corpo.match(/[#@]\s*sourceMappingURL\s*=\s*(\S+)/);
    if (sm && !sm[1].startsWith('data:')) {
      let mapa; try { mapa = new URL(sm[1], url).href; } catch { return; }
      const rm = await req(mapa);
      if (rm?.status === 200 && /"sources"\s*:/.test(rm.corpo || '')) add('sourcemap_exposto', mapa, 'O source map reconstrói o código-fonte original');
    }
  }));

  // 4. Testes ativos em cada parâmetro encontrado
  const enviar = (p, nome, valor) => {
    if (p.json) return req(p.url, { method: p.metodo, body: JSON.stringify({ ...p.corpo, ...p.params, [nome]: valor }), headers: { 'content-type': 'application/json', accept: 'application/json' } });
    const params = { ...p.params, [nome]: valor };
    if (p.metodo === 'GET') { const u = new URL(p.url); u.search = new URLSearchParams(params); return req(u.href); }
    return req(p.url, { method: p.metodo, body: new URLSearchParams(params) });
  };
  // SSRF: um endereço da própria Sonda, que o sistema não teria motivo para buscar. Se buscar, a falha está provada.
  // Abre uma porta só durante a varredura, no endereço que o sistema enxerga (SONDA_SSRF_PORTA fixa a porta, para o firewall).
  let escuta = null; let nSsrf = 0; const ssrfPendentes = [];
  const abrirEscuta = () => escuta ||= (async () => {
    const ip = await new Promise(ok => {
      const sk = net.connect({ host: inicio.hostname.replace(/^\[|\]$/g, ''), port: Number(inicio.port) || (https ? 443 : 80) }, () => { ok(sk.localAddress?.replace(/^::ffff:/, '')); sk.destroy(); });
      sk.on('error', () => ok(null)); sk.setTimeout(5000, () => { sk.destroy(); ok(null); });
    });
    if (!ip) return null;
    const visitas = new Map();
    const srv = http.createServer((q, r) => { const id = q.url.slice(1, 60); if (!visitas.has(id)) visitas.set(id, q.socket.remoteAddress?.replace(/^::ffff:/, '') || ''); r.writeHead(200, { 'content-type': 'text/plain' }); r.end('sonda-ssrf-' + id); });
    const abriu = await new Promise(res => { srv.once('error', () => res(false)); srv.listen(Number(process.env.SONDA_SSRF_PORTA) || 0, ip, () => res(true)); });
    if (!abriu) return null;
    srv.unref(); sinal?.addEventListener('abort', () => srv.close());
    return { base: `http://${ip.includes(':') ? `[${ip}]` : ip}:${srv.address().port}/`, visitas, fechar: () => srv.close() };
  })();
  async function testar(p, nome) {
    const orig = p.params[nome] ?? '';
    const onde = `${p.metodo} ${p.url}  ·  parâmetro "${nome}"`;
    const addP = (id, ev) => add(id, onde, ev, undefined, { metodo: p.metodo, url: p.url, params: p.params, nome, ...(p.json && { json: true, corpo: p.corpo }) });
    const base = await enviar(p, nome, orig);
    const corpoBase = base?.corpo || '';

    const x = await enviar(p, nome, MARCA + '"\'<sx>');
    if (x && ehHtml(x) && new RegExp(MARCA + '[^<]{0,12}<sx>').test(x.corpo)) addP('xss_refletido', trecho(x.corpo, x.corpo.indexOf(MARCA)));

    const s = await enviar(p, nome, orig + '\'"');
    const se = s?.corpo.match(SQL_ERRO);
    if (se && !SQL_ERRO.test(corpoBase)) addP('sqli', trecho(s.corpo, se.index));

    const t = await enviar(p, nome, `${MARCA}{{13*97}}${MARCA}\${13*97}${MARCA}`);
    if (t?.corpo.includes(MARCA + '1261' + MARCA)) addP('ssti', trecho(t.corpo, t.corpo.indexOf(MARCA + '1261')));

    if (NOMES_REDIR.test(nome)) {
      const o = await enviar(p, nome, 'https://example.org/' + MARCA);
      const loc = o?.headers.get('location') || '';
      if (o?.status >= 300 && o.status < 400 && /^(https?:)?\/\/example\.org/i.test(loc)) addP('open_redirect', 'Location: ' + loc);
    }
    if (NOMES_SSRF.test(nome) || /^https?:\/\//i.test(orig)) {
      const e = await abrirEscuta();
      if (e) {
        const id = MARCA + 's' + (++nSsrf); const alvoSsrf = e.base + id;
        const r = await enviar(p, nome, alvoSsrf);
        if (r?.corpo?.includes('sonda-ssrf-' + id)) addP('ssrf', `O servidor buscou ${alvoSsrf} (um endereço da Sonda) e devolveu o conteúdo na resposta.`);
        else ssrfPendentes.push({ id, alvoSsrf, addP });
      }
    }
    if (NOMES_ARQ.test(nome)) {
      const LIDO = /root:[^:]*:0:0:|\[fonts\]|; for 16-bit app support/;
      for (const pl of ['../../../../../../../../etc/passwd', '..\\..\\..\\..\\..\\..\\windows\\win.ini', '....//....//....//....//....//etc/passwd', '/etc/passwd']) {
        const a = await enviar(p, nome, pl); const m = a?.corpo.match(LIDO);
        if (m && !LIDO.test(corpoBase)) { addP('path_traversal', trecho(a.corpo, m.index)); break; }
      }
    }

    // CRLF: uma quebra de linha no parâmetro criou um cabeçalho de resposta novo.
    const cr = await enviar(p, nome, orig + '\r\nSnd-Teste: ' + MARCA);
    if (cr?.headers.get('snd-teste') === MARCA) addP('crlf_injection', 'Quebra de linha no parâmetro virou um cabeçalho de resposta novo');

    // SQLi cego booleano: condição verdadeira deixa a página igual à normal, condição falsa muda bastante.
    // Dois pares de payload têm de concordar, para não acusar página que varia sozinha.
    if (corpoBase.length > 50) {
      let acertos = 0, abortar = false;
      for (const [vt, vf] of [["' AND '1'='1", "' AND '1'='2"], [' AND 1=1', ' AND 1=2']]) {
        const rt = await enviar(p, nome, orig + vt), rf = await enviar(p, nome, orig + vf);
        if (!rt?.corpo || !rf?.corpo) { abortar = true; break; }
        const b = corpoBase.length;
        if (Math.abs(rt.corpo.length - b) <= b * 0.05 && Math.abs(rf.corpo.length - b) >= b * 0.25) acertos++;
      }
      if (!abortar && acertos === 2) addP('sqli_cego_bool', 'A resposta muda conforme a condição SQL é verdadeira ou falsa (confirmado em dois testes)');
    }

    // SQLi/comando cego por tempo: payload pede espera de ATRASO s; confirma com espera de 0 s.
    // Caro (espera real): limitado aos primeiros parâmetros e só se a página normal é rápida.
    if (cegos < 15) {
      cegos++;
      const t0 = Date.now(); await enviar(p, nome, orig); const baseMs = Date.now() - t0;
      if (baseMs < ATRASO * 600) {
        const porTempo = async (lista, id) => {
          for (const tpl of lista) {
            const a0 = Date.now(); const r1 = await enviar(p, nome, orig + sleepDe(tpl, ATRASO)); const ms1 = Date.now() - a0;
            if (!r1 || ms1 < ATRASO * 900) continue;
            const b0 = Date.now(); await enviar(p, nome, orig + sleepDe(tpl, 0)); const ms0 = Date.now() - b0;
            if (ms1 - ms0 >= ATRASO * 700) { addP(id, `Atraso controlado: ${(ms1 / 1000).toFixed(1)}s com espera de ${ATRASO}s contra ${(ms0 / 1000).toFixed(1)}s com espera de 0s`); return true; }
          }
          return false;
        };
        await porTempo(SQLI_TEMPO, 'sqli_cego');
        await porTempo(CMD_TEMPO, 'cmd_injection');
      }
    }
  }
  let cegos = 0;
  // No reteste, só os pontos onde a falha apareceu (relatórios antigos: lidos do texto "GET url · parâmetro \"x\"").
  const doItem = a => {
    if (a.ponto) return [{ metodo: a.ponto.metodo, url: a.ponto.url, params: a.ponto.params, json: a.ponto.json, corpo: a.ponto.corpo }, a.ponto.nome];
    const m = /^(GET|POST|PUT|PATCH|DELETE) (\S+)\s+·\s+parâmetro "([^"]+)"/.exec(a.url || '');
    return m && [{ metodo: m[1], url: m[2], params: { [m[3]]: '' } }, m[3]];
  };
  const tarefas = reteste ? reteste.itens.map(doItem).filter(t => t && dentro(new URL(t[0].url))).slice(0, 20)
    : pf.parametros === false ? [] : [...pontos.values()].slice(0, 60).flatMap(p => Object.keys(p.params).slice(0, 10).map(n => [p, n]));
  let feitas = 0;
  fase(`Testando parâmetros (0 de ${tarefas.length})`);
  await Promise.all(tarefas.map(async ([p, n]) => { await testar(p, n); fase(`Testando parâmetros (${++feitas} de ${tarefas.length})`); }));
  // Recuperação de senha que revela quem tem conta. Só com "Testar formulários POST": pede de verdade a recuperação
  // do usuário de teste (ele recebe o e-mail) e a de um endereço que não existe, e compara as respostas.
  if (login?.usuario && (reteste ? so === 'recuperacao_revela' : testarPost)) {
    const CAMPO_CONTA = /mail|user|login|usuario|cpf|conta|account/i;
    const rec = reteste ? reteste.itens.find(a => a.ponto)?.ponto
      : [...pontos.values()].find(p => p.metodo === 'POST' && /esquec|recuper|forgot|reset|redefin|lost|recovery/i.test(p.url) && Object.keys(p.params).some(n => CAMPO_CONTA.test(n)));
    const campoConta = rec && (rec.nome || Object.keys(rec.params).find(n => CAMPO_CONTA.test(n)));
    if (campoConta) {
      const falso = login.usuario.includes('@') ? `naoexiste.${MARCA}@exemplo.com.br` : 'naoexiste_' + MARCA;
      const a = await enviar(rec, campoConta, falso); const b = await enviar(rec, campoConta, login.usuario);
      const dif = a && b && respostasDiferentes(a, b, falso, login.usuario);
      if (dif) add('recuperacao_revela', rec.url, `Conta que não existe: ${dif.a} · conta que existe: ${dif.b}`, undefined, { metodo: rec.metodo, url: rec.url, params: rec.params, nome: campoConta, ...(rec.json && { json: true, corpo: rec.corpo }) });
    }
  }
  // SSRF cego: o sistema buscou o endereço da Sonda, mas não mostrou o conteúdo. Espera os pedidos atrasados chegarem.
  if (escuta) {
    const e = await escuta;
    if (e && ssrfPendentes.length) {
      await new Promise(r => setTimeout(r, 2500));
      for (const x of ssrfPendentes) if (e.visitas.has(x.id)) x.addP('ssrf', `O servidor buscou sozinho ${x.alvoSsrf} (um endereço da Sonda), num pedido vindo de ${e.visitas.get(x.id) || 'endereço desconhecido'}. Não mostrou o conteúdo, mas faz pedidos para onde mandarem.`);
    }
    e?.fechar();
  }

  // 5. Nuclei (opcional): milhares de checagens de CVEs e painéis conhecidos
  fase('Rodando templates do Nuclei (se instalado)');
  const cookieFinal = [cookieFixo, ...[...pote].map(([k, v]) => `${k}=${v}`)].filter(Boolean).join('; ');
  const usouNuclei = !reteste ? pf.nuclei === false ? undefined : await nuclei(inicio.href, { ...outros, ...(cookieFinal && { Cookie: cookieFinal }) }, add, sinal)
    : so.startsWith('nuclei:') ? await nuclei(itensUrl[0] || inicio.href, { ...outros, ...(cookieFinal && { Cookie: cookieFinal }) }, add, sinal, so.slice(7)) : undefined;
  fase('Finalizando');
  if (reteste) return { achados: achados.filter(a => a.id === so), sessao };

  const ordem = a => SEVERIDADES.indexOf((a.info || CATALOGO[a.id]).sev);
  achados.sort((a, b) => ordem(a) - ordem(b));
  return { achados, paginas: vistas.size, parametros: tarefas.length, usouNuclei, sessao, ...(login2 && { sessao2 }), ...(infoApi && { api: infoApi }), ...(infoNavegador && { navegador: infoNavegador }) };
}
