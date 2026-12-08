// Telas do sistema. HTML puro, sem JavaScript: todo texto vindo de fora passa por esc().
import { CATALOGO, SEVERIDADES } from './scanner.js';
import { versaoAtual, temNovidade, estado as estadoAtualizacao } from './atualizacao.js';

export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const CL = { 'crítica': 'critica', 'alta': 'alta', 'média': 'media', 'baixa': 'baixa', 'info': 'info' };
const infoDe = a => a.info || CATALOGO[a.id] || { sev: 'info', titulo: a.id, risco: '', correcao: '' };
const data = iso => iso ? new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' }) : '';
const campoCsrf = c => `<input type="hidden" name="csrf" value="${c.csrf}">`;
const botao = (c, acao, texto, classe = '') => `<form method="post" action="${acao}" class="inline">${campoCsrf(c)}<button class="${classe}">${texto}</button></form>`;
const PAPEIS = { admin: 'Administrador', analista: 'Analista' };
const ACOES = {
  login: 'Entrou', login_falhou: 'Login recusado', sair: 'Saiu', instalar: 'Instalou o sistema', varredura_iniciada: 'Iniciou varredura',
  varredura_cancelada: 'Cancelou varredura', varredura_excluida: 'Excluiu varredura', varredura_recusada: 'Tentou alvo fora do escopo',
  sistema_add: 'Cadastrou sistema', sistema_alterado: 'Alterou sistema', sistema_remove: 'Removeu sistema', login_testado: 'Testou login de sistema',
  usuario_criado: 'Criou usuário', usuario_alterado: 'Alterou usuário', senha_redefinida: 'Redefiniu senha', senha_trocada: 'Trocou a própria senha',
  atualizacao_config: 'Configurou atualização', atualizacao_aplicada: 'Atualizou o sistema',
};
const curto = sha => sha ? sha.slice(0, 7) : 'desenvolvimento';

export function layout(titulo, corpo, c = {}, { ativo = '', refresh = false, limpo = false, recarregar = 4 } = {}) {
  const u = c.u; const admin = u?.papel === 'admin';
  const nav = u && !u.trocarSenha ? [['/', 'Varreduras', 'varreduras'], ...(admin
    ? [['/sistemas', 'Sistemas', 'sistemas'], ['/usuarios', 'Usuários', 'usuarios'], ['/auditoria', 'Auditoria', 'auditoria'], ['/atualizacoes', 'Atualizações', 'atualizacoes']] : [])]
    .map(([h, t, k]) => `<a href="${h}"${k === ativo ? ' class="ativo" aria-current="page"' : ''}>${t}</a>`).join('') : '';
  const aviso = admin && !u.trocarSenha && ativo !== 'atualizacoes' && temNovidade()
    ? `<div class="faixa-aviso"><div>Nova versão disponível: <b>${esc(estadoAtualizacao.ultimo.mensagem)}</b> <a href="/atualizacoes">Ver e atualizar</a></div></div>` : '';
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(titulo)} · Sonda</title><link rel="stylesheet" href="/estilo.css">${refresh ? `<meta http-equiv="refresh" content="${recarregar}">` : ''}</head>
<body${limpo ? ' class="impressao"' : ''}>${limpo ? '' : `<header class="topo"><div class="faixa"><a class="marca" href="/">Sonda</a><nav>${nav}</nav>
${u ? `<div class="conta"><a href="/conta">${esc(u.nome)}</a><span class="papel">${PAPEIS[u.papel]}</span>${botao(c, '/sair', 'Sair', 'link')}</div>` : ''}
</div></header>${aviso}`}<main>${c.aviso ? `<p class="ok">${esc(c.aviso)}</p>` : ''}${c.erro ? `<p class="erro">${esc(c.erro)}</p>` : ''}${corpo}</main>
${limpo ? '' : `<footer class="rodape">Sonda · versão ${curto(versaoAtual.commit)}</footer>`}</body></html>`;
}

export const telaLogin = c => layout('Entrar', `<section class="bloco estreito"><h1>Entrar</h1>
<form method="post" action="/login" class="form"><label>Usuário<input name="login" required autofocus autocomplete="username" autocapitalize="none"></label>
<label>Senha<input name="senha" type="password" required autocomplete="current-password"></label><button>Entrar</button></form></section>`, c);

export const telaInstalar = (c, arquivoToken) => layout('Instalação', `<section class="bloco estreito"><h1>Primeiro acesso</h1>
<p class="nota sem-margem">Crie a conta de administrador. O código de instalação aparece no terminal do servidor e no arquivo
<code>${esc(arquivoToken)}</code>.</p>
<form method="post" action="/instalar" class="form topo-form"><label>Código de instalação<input name="token" required autocomplete="off"></label>
<label>Seu nome<input name="nome" required maxlength="80"></label>
<label>Usuário<input name="login" required pattern="[a-zA-Z0-9._-]{3,40}" autocapitalize="none" autocomplete="username"></label>
<label>Senha <small>mínimo 12 caracteres</small><input name="senha" type="password" required minlength="12" autocomplete="new-password"></label>
<label>Repita a senha<input name="senha2" type="password" required minlength="12" autocomplete="new-password"></label>
<button>Criar administrador</button></form></section>`, c);

function contagem(achados) {
  const n = Object.fromEntries(SEVERIDADES.map(s => [s, 0]));
  for (const a of achados) n[infoDe(a).sev]++;
  return n;
}

export function telaPainel(c, { lista, sistemas, nomes }) {
  const linhas = lista.map(v => {
    const n = contagem(v.achados);
    return `<tr><td>${v.sistema ? `<span class="nome-sistema">${esc(v.sistema)}</span>` : ''}<a href="/varreduras/${v.id}">${esc(v.alvo)}</a>${v.logado ? ' <span class="tag">logado</span>' : ''}</td>
<td class="meta">${esc(nomes[v.usuarioId] || '—')}</td><td class="meta">${data(v.inicio)}</td><td><span class="estado ${v.situacao}">${esc(v.situacao)}</span></td>
${['crítica', 'alta', 'média', 'baixa'].map(k => `<td class="n ${n[k] ? CL[k] : 'zero'}">${n[k]}</td>`).join('')}</tr>`;
  }).join('');
  const form = sistemas.length ? `<form method="post" action="/varreduras" class="form">${campoCsrf(c)}
<div class="linha"><label class="largo">Sistema<select name="sistema" required>${sistemas.map(s => `<option value="${s.id}">${esc(s.nome)} — ${esc(s.url)}${s.login ? ' (login automático)' : ''}</option>`).join('')}</select></label>
<label class="largo">Começar em <small>opcional, caminho dentro do sistema</small><input name="caminho" placeholder="/cadastro/clientes" maxlength="300"></label></div>
<details class="mais"><summary>Opções avançadas</summary>
<label>Cabeçalhos extras <small>em vez do login automático: cole o Cookie ou Authorization de uma sessão. Não fica salvo.</small>
<textarea name="cabecalhos" rows="3" placeholder="Cookie: sessao=abc123&#10;Authorization: Bearer eyJ..."></textarea></label>
<div class="linha"><label class="curto">Máximo de páginas<input name="max" type="number" min="1" max="500" value="80"></label>
<label class="check"><input type="checkbox" name="post" value="1"> Testar formulários POST <small>pode criar registros: prefira homologação</small></label></div></details>
<button>Iniciar varredura</button></form>`
    : `<p class="vazio">Nenhum sistema cadastrado ainda. ${c.u.papel === 'admin' ? '<a href="/sistemas">Cadastre os sistemas da empresa</a> para começar.' : 'Peça ao administrador para cadastrar os sistemas.'}</p>`;
  return layout('Varreduras', `<section class="bloco"><h1>Nova varredura</h1>${form}</section>
<section class="bloco"><h2>Histórico</h2>${lista.length ? `<div class="rolagem"><table><thead><tr><th>Alvo</th><th>Por</th><th>Início</th><th>Situação</th>
<th class="n">Crít.</th><th class="n">Alta</th><th class="n">Média</th><th class="n">Baixa</th></tr></thead><tbody>${linhas}</tbody></table></div>`
    : '<p class="vazio">Nenhuma varredura ainda.</p>'}</section>`, c, { ativo: 'varreduras' });
}

export function telaRelatorio(c, v, quem, impressao = false) {
  const grupos = new Map();
  for (const a of v.achados) { if (!grupos.has(a.id)) grupos.set(a.id, { info: infoDe(a), itens: [] }); grupos.get(a.id).itens.push(a); }
  const n = contagem(v.achados);
  const rodando = v.situacao === 'rodando';
  const conteudo = ({ info, itens }) => `<div class="corpo"><h4>O risco</h4><p>${esc(info.risco)}</p><h4>Como corrigir</h4><p>${esc(info.correcao)}</p>
<h4>Onde</h4><ul>${itens.map(i => `<li><code>${esc(i.url)}</code>${i.evidencia ? `<pre>${esc(i.evidencia)}</pre>` : ''}</li>`).join('')}</ul></div>`;
  const cabecalho = g => `<span class="sev">${g.info.sev}</span><span class="tit">${esc(g.info.titulo)}</span><span class="qtd">${g.itens.length} ${g.itens.length > 1 ? 'locais' : 'local'}</span>`;
  const blocos = [...grupos.values()].map(g => impressao
    ? `<section class="achado s-${CL[g.info.sev]}"><div class="resumo">${cabecalho(g)}</div>${conteudo(g)}</section>`
    : `<details class="achado s-${CL[g.info.sev]}"${['crítica', 'alta'].includes(g.info.sev) ? ' open' : ''}><summary>${cabecalho(g)}</summary>${conteudo(g)}</details>`).join('');
  const semResposta = !rodando && v.paginas === 0
    ? '<p class="erro">Nenhuma página respondeu. Confira se o endereço está acessível a partir do servidor da Sonda; se o sistema usa certificado interno, marque "aceitar certificado interno" no cadastro do sistema.</p>' : '';
  const acoes = impressao ? '<p class="nota so-tela">Use Ctrl+P (ou ⌘+P) e escolha "Salvar como PDF".</p>' : `<div class="acoes">
${rodando ? botao(c, `/varreduras/${v.id}/cancelar`, 'Cancelar varredura', 'secundario') : ''}
<a href="/varreduras/${v.id}/imprimir">Versão para imprimir</a><a href="/varreduras/${v.id}.json">Baixar JSON</a>
${c.u.papel === 'admin' && !rodando ? botao(c, `/varreduras/${v.id}/excluir`, 'Excluir', 'link perigo') : ''}</div>`;
  return layout(`Relatório ${v.alvo}`, `<div class="cab"><div><p class="rotulo">Relatório de varredura</p><h1>${esc(v.alvo)}</h1></div>${acoes}</div>
<p class="meta">${v.sistema ? esc(v.sistema) + " · " : ""}Por ${esc(quem)} · início ${data(v.inicio)}${v.fim ? ` · fim ${data(v.fim)}` : ''} · ${v.logado ? 'com login' : 'sem login'}
${v.paginas != null ? ` · ${v.paginas} páginas, ${v.parametros} parâmetros testados` : ''}${v.usouNuclei === false ? ' · Nuclei não instalado' : ''}</p>
${rodando ? `<p class="progresso">${esc(v.fase)}</p>` : `<p class="estado ${v.situacao}">${esc(v.situacao)}${v.erro ? ': ' + esc(v.erro) : ''}</p>`}
${v.sessao ? `<p class="${v.sessao.ok ? "ok" : "erro"}">Login automático: ${esc(v.sessao.detalhe)}${v.sessao.ok ? "" : " A varredura seguiu sem login, então a área logada não foi testada."}</p>` : ""}${semResposta}<div class="numeros">${SEVERIDADES.map(k => `<div class="${n[k] ? CL[k] : 'zero'}"><b>${n[k]}</b><span>${k}</span></div>`).join('')}</div>
${blocos || (rodando ? '' : '<p class="vazio">Nenhuma falha encontrada nos testes feitos.</p>')}`, c, { ativo: 'varreduras', refresh: rodando, limpo: impressao });
}

export function telaSistemas(c, sistemas, nomes, editar = null) {
  const s = editar || {};
  const form = `<form method="post" action="${editar ? `/sistemas/${s.id}` : '/sistemas'}" class="form topo-form">${campoCsrf(c)}
<div class="linha"><label class="largo">Nome<input name="nome" required maxlength="80" value="${esc(s.nome)}" placeholder="Motociclo (homologação)"></label>
<label class="largo2">Endereço do sistema <small>a varredura não sai deste caminho</small><input name="url" type="url" required maxlength="300" value="${esc(s.url)}" placeholder="https://homologacao.empresa.com.br/portal"></label></div>
<label class="check"><input type="checkbox" name="inseguro" value="1"${s.inseguro ? ' checked' : ''}> Aceitar certificado interno <small>para HTTPS autoassinado</small></label>
<fieldset><legend>Login automático <small>opcional: a Sonda entra sozinha com um usuário de teste e testa a área logada</small></legend>
<div class="linha"><label class="largo2">Página de login<input name="loginUrl" type="url" maxlength="300" value="${esc(s.login?.url)}" placeholder="https://homologacao.empresa.com.br/portal/login"></label></div>
<div class="linha"><label class="largo">Usuário<input name="loginUsuario" maxlength="120" autocomplete="off" value="${esc(s.login?.usuario)}"></label>
<label class="largo">Senha <small>${s.login ? 'deixe em branco para manter' : ''}</small><input name="loginSenha" type="password" maxlength="200" autocomplete="new-password"></label></div>
<p class="nota sem-margem">Use um usuário criado só para testes. A senha fica cifrada no servidor e nunca volta para a tela. Apague a página de login para desligar.</p></fieldset>
<label>Observação <small>opcional</small><input name="obs" maxlength="120" value="${esc(s.obs)}"></label>
<button>${editar ? 'Salvar alterações' : 'Cadastrar sistema'}</button>${editar ? ' <a href="/sistemas" class="cancelar">Cancelar</a>' : ''}</form>`;
  return layout('Sistemas', `<section class="bloco"><h1>${editar ? 'Editar sistema' : 'Sistemas'}</h1>
<p class="nota sem-margem">Só os sistemas cadastrados aqui podem ser testados, cada um apenas dentro do seu endereço. Qualquer outro alvo é recusado.</p>${form}</section>
${editar ? '' : `<section class="bloco"><h2>Cadastrados</h2>${sistemas.length ? `<div class="rolagem"><table><thead><tr><th>Sistema</th><th>Login</th><th>Certificado</th><th>Cadastrado por</th><th></th></tr></thead><tbody>
${sistemas.map(x => `<tr><td><b>${esc(x.nome)}</b><br><code>${esc(x.url)}</code>${x.obs ? `<br><span class="meta">${esc(x.obs)}</span>` : ''}</td>
<td class="meta">${x.login ? `automático (${esc(x.login.usuario)})` : '—'}</td><td class="meta">${x.inseguro ? 'interno aceito' : 'exige válido'}</td>
<td class="meta">${esc(nomes[x.criadoPor] || '—')}<br>${data(x.criadoEm)}</td>
<td class="fim">${x.login ? botao(c, `/sistemas/${x.id}/testar`, 'Testar login', 'link') : ''}<a href="/sistemas/${x.id}" class="link-acao">Editar</a>${botao(c, `/sistemas/${x.id}/remover`, 'Remover', 'link perigo')}</td></tr>`).join('')}
</tbody></table></div>` : '<p class="vazio">Nenhum sistema cadastrado.</p>'}</section>`}`, c, { ativo: 'sistemas' });
}

export function telaAtualizacoes(c, { estado, config, rodando, inicializador }) {
  const novo = temNovidade();
  return layout('Atualizações', `<section class="bloco"><h1>Atualizações</h1>
<p>Versão em uso: <code>${curto(versaoAtual.commit)}</code>${versaoAtual.data ? ` <span class="meta">de ${data(versaoAtual.data)}</span>` : ''}</p>
${estado.falhou ? `<p class="erro">A versão <code>${curto(estado.falhou.commit)}</code> não conseguiu subir em ${data(estado.falhou.em)} e o sistema voltou sozinho para a anterior.</p>` : ''}
${estado.erro ? `<p class="erro">${esc(estado.erro)}</p>` : ''}
${novo ? `<div class="novidade"><h2>Nova versão: <code>${curto(estado.ultimo.sha)}</code></h2><ul class="commits">${estado.novidades.map(n => `<li><code>${curto(n.sha)}</code> ${esc(n.mensagem)} <span class="meta">${data(n.data)}</span></li>`).join('')}</ul>
${rodando ? `<p class="nota">Há ${rodando} varredura(s) rodando. Espere terminar para atualizar.</p>` : botao(c, '/atualizacoes/aplicar', 'Atualizar agora')}
${inicializador ? '<p class="nota">O sistema reinicia sozinho em poucos segundos. Se a versão nova não subir, ele volta para a atual.</p>' : '<p class="nota">Rodando sem o inicializador: depois de atualizar, reinicie com <code>node iniciar.js</code>.</p>'}</div>`
    : estado.ultimo ? '<p class="ok sem-margem">Está na versão mais nova.</p>' : ''}
<p class="meta">${estado.verificadoEm ? `Última verificação: ${data(estado.verificadoEm)}. ` : ''}Verifica sozinho a cada 30 minutos.</p>
${botao(c, '/atualizacoes/verificar', 'Verificar agora', 'secundario')}</section>
<section class="bloco"><h2>Origem das atualizações</h2><form method="post" action="/atualizacoes/config" class="form">${campoCsrf(c)}
<div class="linha"><label class="largo">Repositório no GitHub<input name="repo" required pattern="[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+" value="${esc(config.repo)}"></label>
<label class="curto">Ramo<input name="ramo" required maxlength="100" value="${esc(config.ramo)}"></label></div>
<label>Token de acesso <small>${config.temToken ? 'salvo (deixe em branco para manter; escreva "remover" para apagar)' : 'necessário se o repositório for privado'}</small>
<input name="token" type="password" autocomplete="off" maxlength="300"></label>
<p class="nota sem-margem">Crie em GitHub → Settings → Developer settings → Fine-grained tokens, só com acesso de leitura ao conteúdo deste repositório. Fica cifrado no servidor.</p>
<button>Salvar</button></form></section>`, c, { ativo: 'atualizacoes' });
}

export const telaAtualizando = (c, sha) => layout('Atualizando', `<section class="bloco estreito"><h1>Atualizando para ${curto(sha)}</h1>
<p class="progresso">Reiniciando o sistema. Esta página recarrega sozinha.</p></section>`, c, { refresh: true, recarregar: 6 });

export const telaUsuarios = (c, lista, senhaNova) => layout('Usuários', `${senhaNova ? `<div class="bloco destaque"><h2>Senha provisória de ${esc(senhaNova.login)}</h2>
<p><code class="grande">${esc(senhaNova.senha)}</code></p><p class="nota sem-margem">Passe para a pessoa por um canal seguro. Ela vai ser obrigada a trocar no primeiro acesso. Esta senha não aparece de novo.</p></div>` : ''}
<section class="bloco"><h1>Usuários</h1><form method="post" action="/usuarios" class="form">${campoCsrf(c)}<div class="linha">
<label class="largo">Nome<input name="nome" required maxlength="80"></label>
<label class="largo">Usuário<input name="login" required pattern="[a-zA-Z0-9._-]{3,40}" autocapitalize="none"></label>
<label>Papel<select name="papel"><option value="analista">Analista</option><option value="admin">Administrador</option></select></label></div>
<button>Criar usuário</button><p class="nota">Analista faz varreduras nos alvos liberados. Administrador também gerencia escopo, usuários e vê a auditoria.</p></form></section>
<section class="bloco"><div class="rolagem"><table><thead><tr><th>Nome</th><th>Usuário</th><th>Papel</th><th>Situação</th><th></th></tr></thead><tbody>
${lista.map(u => `<tr><td>${esc(u.nome)}</td><td><code>${esc(u.login)}</code></td><td>${PAPEIS[u.papel]}</td>
<td class="meta">${u.ativo ? (u.trocarSenha ? 'aguardando 1º acesso' : 'ativo') : '<span class="perigo">desativado</span>'}</td>
<td class="fim">${u.id === c.u.id ? '<span class="meta">você</span>' : [
    botao(c, `/usuarios/${u.id}/papel`, u.papel === 'admin' ? 'Tornar analista' : 'Tornar admin', 'link'),
    botao(c, `/usuarios/${u.id}/senha`, 'Redefinir senha', 'link'),
    botao(c, `/usuarios/${u.id}/ativo`, u.ativo ? 'Desativar' : 'Reativar', 'link' + (u.ativo ? ' perigo' : ''))].join('')}</td></tr>`).join('')}
</tbody></table></div></section>`, c, { ativo: 'usuarios' });

export const telaAuditoria = (c, registros) => layout('Auditoria', `<section class="bloco"><h1>Auditoria</h1>
<p class="nota sem-margem">Últimos ${registros.length} registros. O arquivo completo fica em <code>auditoria.jsonl</code> na pasta de dados.</p>
<div class="rolagem topo-form"><table><thead><tr><th>Quando</th><th>Quem</th><th>O quê</th><th>Detalhe</th><th>IP</th></tr></thead><tbody>
${registros.map(r => `<tr><td class="meta nowrap">${data(r.em)}</td><td>${esc(r.usuario)}</td><td>${esc(ACOES[r.acao] || r.acao)}</td>
<td class="quebra">${esc(r.detalhe)}</td><td class="meta">${esc(r.ip)}</td></tr>`).join('')}</tbody></table></div></section>`, c, { ativo: 'auditoria' });

export const telaConta = c => layout('Minha senha', `<section class="bloco estreito"><h1>${c.u.trocarSenha ? 'Crie sua senha' : 'Trocar senha'}</h1>
${c.u.trocarSenha ? '<p class="nota sem-margem">Você entrou com uma senha provisória. Escolha a sua para continuar.</p>' : ''}
<form method="post" action="/conta" class="form topo-form">${campoCsrf(c)}<label>Senha atual<input name="atual" type="password" required autocomplete="current-password"></label>
<label>Nova senha <small>mínimo 12 caracteres</small><input name="senha" type="password" required minlength="12" autocomplete="new-password"></label>
<label>Repita a nova senha<input name="senha2" type="password" required minlength="12" autocomplete="new-password"></label><button>Salvar</button></form></section>`, c);

export const telaSimples = (c, titulo, texto) => layout(titulo, `<section class="bloco"><p>${esc(texto)}</p><p><a href="/">Voltar</a></p></section>`, c);
