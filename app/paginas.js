// Telas do sistema. HTML puro, sem JavaScript: todo texto vindo de fora passa por esc().
// O visual segue o projeto em sonda-interface/ (sonda.css + classes de lá).
import { createHash } from 'node:crypto';
import { PERFIS, CATALOGO, SEVERIDADES, OWASP, PCI, LGPD, normasDe, referenciasDe, CWE_NOMES } from './scanner.js';
import { versaoAtual, temNovidade, notas as notasAtualizacao, estado as estadoAtualizacao } from './atualizacao.js';
import { varreduras as todasVarreduras, config, preferencias, tratamentos, FUSOS, FUSO_SERVIDOR, fusoPadrao, PRAZOS_PADRAO as PRAZOS_SUGERIDOS } from './banco.js';
// Muda a cada versão: o navegador baixa o CSS novo logo depois de atualizar (sem versão, a cada reinício).
const INICIO = Date.now();

export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const CL = { 'crítica': 'critica', 'alta': 'alta', 'média': 'media', 'baixa': 'baixa', 'info': 'info' };
const NIVEL = { 'crítica': 4, 'alta': 3, 'média': 2, 'baixa': 1, 'info': 0 };
export const ROTULO = { 'crítica': 'Crítica', 'alta': 'Alta', 'média': 'Média', 'baixa': 'Baixa', 'info': 'Info' };
const PLURAL = { 'crítica': 'Críticas', 'alta': 'Altas', 'média': 'Médias', 'baixa': 'Baixas', 'info': 'Informativas' };
const MINUSC = { 'crítica': ['crítica', 'críticas'], 'alta': ['alta', 'altas'], 'média': ['média', 'médias'], 'baixa': ['baixa', 'baixas'] };
const SEV4 = ['crítica', 'alta', 'média', 'baixa'];
const PAPEIS = { admin: 'Administrador', analista: 'Analista' };
const ACOES = {
  login: 'Entrou', login_falhou: 'Login recusado', sair: 'Saiu', instalar: 'Instalou o sistema', varredura_iniciada: 'Iniciou varredura',
  varredura_cancelada: 'Cancelou varredura', varredura_excluida: 'Excluiu varredura', varredura_recusada: 'Tentou alvo fora do escopo',
  sistema_add: 'Cadastrou sistema', sistema_alterado: 'Alterou sistema', sistema_remove: 'Removeu sistema', login_testado: 'Testou login de sistema',
  sso_configurado: 'Configurou login pela conta da empresa', usuario_criado: 'Criou usuário', usuario_alterado: 'Alterou usuário', senha_redefinida: 'Redefiniu senha', senha_trocada: 'Trocou a própria senha', duas_etapas_ligada: 'Ligou a verificação em duas etapas', duas_etapas_desligada: 'Desligou a verificação em duas etapas', duas_etapas_redefinida: 'Desligou as duas etapas de outra pessoa', codigos_recuperacao_gerados: 'Gerou códigos de recuperação', codigo_recuperacao_usado: 'Entrou com código de recuperação',
  falha_tratada: 'Tratou falha', atualizacao_config: 'Configurou atualização', atualizacao_aplicada: 'Atualizou o sistema', base_falhas: 'Atualizou a base de falhas', base_falhas_config: 'Ligou/desligou a base de falhas automática', varreduras_enxugadas: 'Apagou detalhes de varreduras antigas', config_alterada: 'Alterou configurações',
  endereco_configurado: 'Configurou endereço e HTTPS', dns_apontado: 'Apontou o nome no DNS', certificado_instalado: 'Instalou certificado HTTPS', certificado_falhou: 'Certificado HTTPS falhou', porta_alterada: 'Mudou a porta', so_cloudflare: 'Mudou o acesso só pela Cloudflare', falha_retestada: 'Testou falha de novo',
  avisos_configurados: 'Configurou avisos', aviso_falhou: 'Aviso não enviado', aviso_teste: 'Enviou aviso de teste',
  chamados_configurados: 'Configurou chamados', chamado_aberto: 'Abriu chamado', chamado_comentado: 'Comentou no chamado', chamado_falhou: 'Chamado não aberto',
  auditoria_exportada: 'Baixou a auditoria', certificado_vencendo: 'Certificado perto de vencer',
  descoberta: 'Procurou nomes do domínio', integracao_criada: 'Criou chave de integração', integracao_revogada: 'Revogou chave de integração', falhas_exportadas: 'Exportou planilha de falhas', link_criado: 'Criou link de relatório', link_revogado: 'Revogou link de relatório', link_aberto: 'Link de relatório aberto',
};
const GRUPOS_AUDITORIA = {
  acessos: ['Acessos', ['login', 'login_falhou', 'sair', 'senha_trocada', 'instalar', 'auditoria_exportada', 'duas_etapas_ligada', 'duas_etapas_desligada', 'duas_etapas_redefinida', 'codigos_recuperacao_gerados', 'codigo_recuperacao_usado']],
  varreduras: ['Varreduras', ['varredura_iniciada', 'varredura_cancelada', 'varredura_excluida', 'varredura_recusada', 'falha_tratada', 'falha_retestada']],
  sistemas: ['Sistemas', ['sistema_add', 'sistema_alterado', 'sistema_remove', 'login_testado', 'descoberta']],
  usuarios: ['Usuários', ['usuario_criado', 'usuario_alterado', 'senha_redefinida', 'sso_configurado']],
  atualizacoes: ['Atualizações', ['atualizacao_config', 'atualizacao_aplicada', 'base_falhas', 'base_falhas_config']],
  configuracoes: ['Configurações', ['config_alterada']],
  avisos: ['Avisos', ['avisos_configurados', 'aviso_teste', 'aviso_falhou']],
  chamados: ['Chamados', ['chamados_configurados', 'chamado_aberto', 'chamado_comentado', 'chamado_falhou']],
  integracoes: ['Integrações', ['integracao_criada', 'integracao_revogada']],
  links: ['Links de relatório', ['link_criado', 'link_revogado', 'link_aberto']],
  endereco: ['Endereço e HTTPS', ['endereco_configurado', 'dns_apontado', 'certificado_instalado', 'certificado_falhou', 'certificado_vencendo', 'porta_alterada', 'so_cloudflare']],
};
const RISCO = ['login_falhou', 'varredura_recusada', 'certificado_falhou', 'aviso_falhou', 'chamado_falhou', 'duas_etapas_desligada', 'duas_etapas_redefinida', 'codigo_recuperacao_usado'];
const curto = sha => sha ? sha.slice(0, 7) : 'desenvolvimento';
const plural = (n, um, varios) => `${n} ${n === 1 ? um : varios}`;
const semProtocolo = u => String(u || '').replace(/^https?:\/\//, '');
const infoDe = a => a.info || CATALOGO[a.id] || { sev: 'info', titulo: a.id, risco: '', correcao: '' };
const w5 = p => `w-${Math.min(100, Math.max(0, Math.round(p / 5) * 5))}`;

// ---------- Ícones (traços copiados do projeto de interface) ----------
const P = {
  alerta: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
  ok: '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
  terminal: '<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>',
  aviso: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  painel: '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
  varredura: '<path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><circle cx="12" cy="12" r="3"/><path d="m16 16-1.9-1.9"/>',
  sistemas: '<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01"/><path d="M6 17.5h.01"/>',
  usuarios: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  auditoria: '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
  atualizar: '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
  cima: '<path d="m18 15-6-6-6 6"/>',
  cadeado: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  sair: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  menu: '<path d="M4 6h16"/><path d="M4 12h16"/><path d="M4 18h16"/>',
  commit: '<circle cx="12" cy="12" r="3"/><path d="M3 12h6"/><path d="M15 12h6"/>',
  play: '<path d="M6 4.5v15a1 1 0 0 0 1.5.86l12.5-7.5a1 1 0 0 0 0-1.72L7.5 3.64A1 1 0 0 0 6 4.5z"/>',
  desce: '<path d="M22 17 13.5 8.5 8.5 13.5 2 7"/><path d="M16 17h6v-6"/>',
  sobe: '<path d="M22 7 13.5 15.5 8.5 10.5 2 17"/><path d="M16 7h6v6"/>',
  direita: '<path d="m9 18 6-6-6-6"/>',
  esquerda: '<path d="m15 18-6-6 6-6"/>',
  baixo: '<path d="m6 9 6 6 6-6"/>',
  logado: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="m16 11 2 2 4-4"/>',
  traco: '<path d="M5 12h14"/>',
  x: '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
  proibido: '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
  pausa: '<circle cx="12" cy="12" r="10"/><path d="M10 15V9"/><path d="M14 15V9"/>',
  mais: '<path d="M5 12h14"/><path d="M12 5v14"/>',
  parar: '<circle cx="12" cy="12" r="10"/><rect x="9" y="9" width="6" height="6" rx="1"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  caixa: '<rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/>',
  imprimir: '<path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><path d="M6 9V3a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v6"/><rect x="6" y="14" width="12" height="8" rx="1"/>',
  json: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 12a1 1 0 0 0-1 1v1a1 1 0 0 1-1 1 1 1 0 0 1 1 1v1a1 1 0 0 0 1 1"/><path d="M14 18a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1 1 1 0 0 1-1-1v-1a1 1 0 0 0-1-1"/>',
  lixo: '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
  info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
  globo: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  lapis: '<path d="M21.17 6.81a1 1 0 0 0-3.99-3.99L3.84 16.17a2 2 0 0 0-.5.83l-1.32 4.35a.5.5 0 0 0 .62.62l4.35-1.32a2 2 0 0 0 .83-.5z"/>',
  entrar: '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="m10 17 5-5-5-5"/><path d="M15 12H3"/>',
  relogio: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  ajustes: '<path d="M20 7h-9"/><path d="M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>',
  escudo: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  chamado: '<path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z"/><path d="M13 5v2"/><path d="M13 17v2"/><path d="M13 11v2"/>',
  sino: '<path d="M10.268 21a2 2 0 0 0 3.464 0"/><path d="M3.262 15.326A1 1 0 0 0 4 17h16a1 1 0 0 0 .74-1.673C19.41 13.956 18 12.499 18 8A6 6 0 0 0 6 8c0 4.499-1.411 5.956-2.738 7.326"/>',
  baixar: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
};
const ic = (nome, extra = '') => `<svg class="icone${extra ? ' ' + extra : ''}" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${P[nome]}</svg>`;
const MARCA = '<svg class="marca-simbolo" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect class="simbolo-fundo" width="24" height="24" rx="6"/><path class="simbolo-traco" d="M12 4.2v8.4"/><path class="simbolo-traco" d="M12 6.6h2.4M12 9.4h1.4"/><path class="simbolo-prumo" d="M8.4 12.3h7.2a.5.5 0 0 1 .42.77l-3.6 5.7a.5.5 0 0 1-.84 0l-3.6-5.7a.5.5 0 0 1 .42-.77z"/></svg>';

// ---------- Datas ----------
const fmt = (iso, o) => new Date(iso).toLocaleString('pt-BR', o);
const dataCompleta = iso => iso ? fmt(iso, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }).replace(',', '') : '';
const diaMes = iso => fmt(iso, { day: '2-digit', month: '2-digit' });
const hora = iso => fmt(iso, { hour: '2-digit', minute: '2-digit' });
function relativa(iso) {
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (s < 60) return `há ${Math.round(s)} s`;
  if (s < 3600) return `há ${Math.round(s / 60)} min`;
  if (s < 86400) return `há ${Math.round(s / 3600)} h`;
  return `há ${plural(Math.round(s / 86400), 'dia', 'dias')}`;
}
const quando = (iso, extra = '') => iso ? `<time class="data${extra}" datetime="${esc(iso)}"><span class="data-relativa">${relativa(iso)}</span><span class="data-completa">${dataCompleta(iso)}</span></time>` : '<span class="texto-3">—</span>';
function duracao(a, b) {
  const min = Math.round((new Date(b) - new Date(a)) / 60000);
  return min < 1 ? 'menos de 1 min' : min < 60 ? `${min} min` : `${Math.floor(min / 60)} h ${min % 60} min`;
}

// ---------- Peças ----------
const campoCsrf = c => `<input type="hidden" name="csrf" value="${c.csrf}">`;
const formBotao = (c, acao, conteudo, classe = 'botao botao--secundario botao--pequeno') => `<form method="post" action="${acao}">${campoCsrf(c)}<button class="${classe}" type="submit">${conteudo}</button></form>`;
const confirmar = (c, acao, resumo, texto, botao, classeResumo = 'botao botao--fantasma botao--pequeno', rotulo = '') => `<details class="confirmar">
  <summary class="${classeResumo}"${rotulo ? ` aria-label="${esc(rotulo)}"` : ''}>${resumo}</summary>
  <div class="confirmar-caixa" role="dialog" aria-label="Confirmar"><p>${texto}</p>${formBotao(c, acao, botao, 'botao botao--perigo-cheio botao--pequeno')}</div>
</details>`;
const nivel = sev => `<span class="nivel nivel--${NIVEL[sev]}" aria-hidden="true"><i></i><i></i><i></i><i></i></span>`;
const gravidade = sev => `<span class="gravidade gravidade--${CL[sev]}">${nivel(sev)}${ROTULO[sev]}</span>`;
const ALERTA_IC = { erro: 'alerta', sucesso: 'ok', aviso: 'aviso', info: 'info' };
const alerta = (tipo, html, extra = '') => `<div class="alerta alerta--${tipo}" role="${tipo === 'erro' ? 'alert' : 'status'}">${ic(ALERTA_IC[tipo])}<div>${html}</div>${extra}</div>`;
const avisos = c => (c.aviso ? alerta('sucesso', esc(c.aviso)) : '') + (c.erro ? alerta('erro', esc(c.erro)) : '');
const opcional = '<span class="opcional">opcional</span>';
function campo(id, rotulo, entrada, { dica = '', opc = false } = {}) {
  return `<div class="campo"><label class="campo-rotulo" for="${id}"><span>${rotulo}${opc ? ' ' + opcional : ''}</span></label>
${entrada.replace('<input ', `<input id="${id}" ${dica ? `aria-describedby="${id}-dica" ` : ''}`).replace('<textarea ', `<textarea id="${id}" `)}${dica ? `<p class="campo-dica" id="${id}-dica">${dica}</p>` : ''}</div>`;
}
const cabecalho = (titulo, { sub = '', sobre = '', acoes = '' } = {}) => `<header class="cabecalho-pagina">
  <div class="titulo-bloco">${sobre ? `<p class="sobretitulo">${sobre}</p>` : ''}<h1 class="titulo-pagina">${titulo}</h1>${sub ? `<p class="subtitulo">${sub}</p>` : ''}</div>${acoes ? `<div class="acoes">${acoes}</div>` : ''}
</header>`;
const migalha = (href, texto, atual) => `<a href="${href}">${texto}</a>${ic('direita', 'icone--14')}<span>${atual}</span>`;
const iniciais = nome => String(nome || '?').trim().split(/\s+/).map(p => p[0]).filter(Boolean).slice(0, 2).join('').toUpperCase();
const rodapeVersao = `Sonda · versão ${esc(versaoAtual.numero || '')} · <span class="mono">${curto(versaoAtual.commit)}</span>`;
const cabecaHtml = (titulo, refresh) => `<!DOCTYPE html><html lang="pt-BR" class="tema-auto"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark"><title>${esc(titulo)} · Sonda</title><link rel="stylesheet" href="/estilo.css?v=${esc((versaoAtual.commit || String(INICIO)).slice(0, 12))}">${refresh ? `<meta http-equiv="refresh" content="${esc(refresh)}">` : ''}</head>`;

// ---------- Contas de falhas ----------
// Conta tipos de falha (um "Falta CSP" em 23 páginas é uma falha), como o relatório mostra.
export function agrupar(achados) {
  const grupos = new Map();
  for (const a of achados || []) { if (!grupos.has(a.id)) grupos.set(a.id, { id: a.id, info: infoDe(a), itens: [] }); grupos.get(a.id).itens.push(a); }
  return [...grupos.values()].sort((a, b) => NIVEL[b.info.sev] - NIVEL[a.info.sev]);
}
function contagem(achados) {
  const n = Object.fromEntries(SEVERIDADES.map(s => [s, 0]));
  for (const g of agrupar(achados)) n[g.info.sev]++;
  return n;
}
// ---------- Gestão de falhas ----------
// O tratamento vale por sistema e por tipo de falha. Falso positivo e risco aceito saem das contas.
export const ESTADOS = { aberta: 'Aberta', em_correcao: 'Em correção', risco_aceito: 'Risco aceito', falso_positivo: 'Falso positivo' };
const SELO_ESTADO = { em_correcao: 'selo--marca', risco_aceito: 'selo--contorno', falso_positivo: 'selo--contorno' };
const tratamentoDe = (sid, fid) => tratamentos[sid]?.[fid] || null;
const desconsiderada = (sid, fid) => ['risco_aceito', 'falso_positivo'].includes(tratamentoDe(sid, fid)?.estado);
const abertos = v => (v.achados || []).filter(a => !desconsiderada(v.sistemaId, a.id));
const seloEstado = t => t ? `<span class="selo ${SELO_ESTADO[t.estado]}">${ESTADOS[t.estado]}</span>` : '';
const ancora = id => 'f-' + String(id).toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
const DIA = 864e5;
// Concluídas do sistema até a varredura v, da mais nova para a mais antiga.
const historicoAte = v => [...todasVarreduras.values()].filter(x => x.sistemaId === v.sistemaId && x.situacao === 'concluída' && x.inicio <= v.inicio).sort((a, b) => b.inicio.localeCompare(a.inicio));
// Desde quando a falha aparece sem parar: volta nas concluídas enquanto ela continua lá.
function abertaDesde(hist, v, fid) {
  let desde = v.inicio;
  for (const x of hist) { if (x.achados.some(a => a.id === fid)) desde = x.inicio; else if (x.id !== v.id) break; }
  return desde;
}
// Prazo para corrigir: { vence, dias } (dias < 0 = atrasada). Info não tem prazo.
function prazoDe(sev, desde) {
  const dias = preferencias.prazos?.[sev]; if (!dias) return null;
  const vence = new Date(new Date(desde).getTime() + dias * DIA);
  return { vence: vence.toISOString(), dias: Math.ceil((vence - Date.now()) / DIA) };
}
// Quantos tipos de falha abertos da varredura passaram do prazo.
function foraDoPrazo(v) {
  const hist = historicoAte(v);
  return agrupar(abertos(v)).filter(g => { const p = prazoDe(g.info.sev, abertaDesde(hist, v, g.id)); return p && p.dias < 0; }).length;
}
// Nota de A a F pela última varredura concluída: a pior falha aberta define a letra; falha fora do prazo derruba uma letra.
// A nada aberto · B só baixas · C alguma média · D alguma alta · F alguma crítica · E = D com falha atrasada.
const LETRAS = ['A', 'B', 'C', 'D', 'E', 'F'];
const BASE_NOTA = { 'crítica': 5, 'alta': 3, 'média': 2, 'baixa': 1 };
export function notaDe(v) {
  if (!v) return null;
  const n = contagem(abertos(v)); const pior = SEV4.find(k => n[k] > 0);
  const atrasadas = foraDoPrazo(v);
  const i = Math.min(5, (pior ? BASE_NOTA[pior] : 0) + (atrasadas && pior !== 'crítica' ? 1 : 0));
  const motivo = `${pior ? `Pior falha aberta: ${MINUSC[pior][0]}` : 'Nenhuma falha aberta'}${atrasadas ? `; ${plural(atrasadas, 'falha fora do prazo', 'falhas fora do prazo')}` : ''}`;
  return { letra: LETRAS[i], motivo };
}
const CLASSE_NOTA = { A: 'a', B: 'b', C: 'c', D: 'd', E: 'e', F: 'f' };
export const seloNota = (nt, grande = false) => nt ? `<span class="nota nota--${CLASSE_NOTA[nt.letra]}${grande ? ' nota--grande' : ''}" title="Nota ${nt.letra}: ${esc(nt.motivo)}"><span class="visualmente-oculto">Nota </span>${nt.letra}</span>` : '';

// ---------- Agenda e avisos ----------
export const DIAS_SEMANA = ['domingo', 'segunda', 'terça', 'quarta', 'quinta', 'sexta', 'sábado'];
// Próxima execução depois de "depois", na hora local do servidor. agenda: { freq: diaria|semanal|mensal, hora: 'HH:MM', dia }
export function proximaExecucao(a, depois) {
  const [h, m] = a.hora.split(':').map(Number);
  const d = new Date(depois); d.setHours(h, m, 0, 0);
  if (a.freq === 'semanal') { d.setDate(d.getDate() + ((a.dia - d.getDay() + 7) % 7)); if (d <= depois) d.setDate(d.getDate() + 7); }
  else if (a.freq === 'mensal') { d.setDate(a.dia); if (d <= depois) { d.setDate(1); d.setMonth(d.getMonth() + 1); d.setDate(a.dia); } }
  else if (d <= depois) d.setDate(d.getDate() + 1);
  return d;
}
// Horário proibido do sistema ({ de, ate }, pode virar a meia-noite): nada de varredura nesse intervalo.
const minutos = t => { const [h, m] = t.split(':').map(Number); return h * 60 + m; };
export function bloqueadoEm(s, d = new Date()) {
  const b = s?.bloqueio; if (!b) return false;
  const m = d.getHours() * 60 + d.getMinutes(); const de = minutos(b.de); const ate = minutos(b.ate);
  return de <= ate ? m >= de && m < ate : m >= de || m < ate;
}
export const textoBloqueio = b => `não testa das ${b.de} às ${b.ate}`;
// Janela de manutenção ({ de, ate, motivo } em ISO): nada de varredura nem aviso do sistema nesse período.
// A agenda não muda: a varredura que caiu dentro da janela roda uma vez quando ela acaba.
export const emManutencao = (s, d = new Date()) => { const m = s?.manutencao; return !!m && new Date(m.de) <= d && d < new Date(m.ate); };
export const manutencaoFutura = (s, d = new Date()) => !!s?.manutencao && new Date(s.manutencao.de) > d;
const diaHora = iso => fmt(iso, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(',', '');
export const fimManutencao = m => diaHora(m.ate);
// Por que o sistema não pode ser testado agora (ou '' se pode).
export function impedimento(s, d = new Date()) {
  if (emManutencao(s, d)) return `${s.nome} está em manutenção até ${diaHora(s.manutencao.ate)}${s.manutencao.motivo ? ` (${s.manutencao.motivo})` : ''}. Nada é testado nesse período.`;
  if (bloqueadoEm(s, d)) return `${s.nome} não pode ser testado agora: o cadastro proíbe varreduras das ${s.bloqueio.de} às ${s.bloqueio.ate}.`;
  return '';
}
// Data ISO → valor de <input type="datetime-local"> no fuso do servidor.
const paraCampoData = iso => { if (!iso) return ''; const d = new Date(iso); const p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };
export const proximaDoSistema = s => s.agenda ? proximaExecucao(s.agenda, new Date(s.agenda.ultima || s.agenda.desde)) : null;
export const descricaoAgenda = a => `${a.freq === 'diaria' ? 'todo dia' : a.freq === 'semanal' ? (a.dia === 0 || a.dia === 6 ? 'todo ' : 'toda ') + DIAS_SEMANA[a.dia] : `todo dia ${a.dia}`}, ${a.hora}`;
const rotuloSev = sev => ROTULO[sev] || sev;
// Falhas novas da varredura em relação à concluída anterior do mesmo sistema (sem as desconsideradas).
export function novasDaVarredura(v, minimo = 'baixa') {
  const anterior = historicoAte(v).find(x => x.id !== v.id);
  const antes = new Set((anterior?.achados || []).map(a => a.id));
  return agrupar(abertos(v)).filter(g => !antes.has(g.id) && NIVEL[g.info.sev] >= NIVEL[minimo])
    .map(g => ({ sev: rotuloSev(g.info.sev), titulo: g.info.titulo, paginas: new Set(g.itens.map(i => i.url)).size, id: g.id, info: g.info, itens: g.itens }));
}
// Falhas que estavam na varredura concluída anterior do sistema e não apareceram nesta (mesmo perfil, para comparar igual com igual).
export function sumiramNaVarredura(v) {
  const anterior = historicoAte(v).find(x => x.id !== v.id);
  if (!anterior || (anterior.perfil || 'padrao') !== (v.perfil || 'padrao')) return [];
  const agora = new Set((v.achados || []).map(a => a.id));
  return [...new Set((anterior.achados || []).map(a => a.id))].filter(id => !agora.has(id));
}
// Falhas atrasadas na varredura mais recente de cada sistema.
export function atrasadasPorSistema(sistemas) {
  const r = [];
  for (const s of sistemas) {
    const v = [...todasVarreduras.values()].filter(x => x.sistemaId === s.id && x.situacao === 'concluída').sort((a, b) => b.inicio.localeCompare(a.inicio))[0];
    if (!v) continue;
    const hist = historicoAte(v);
    const itens = agrupar(abertos(v)).map(g => ({ g, p: prazoDe(g.info.sev, abertaDesde(hist, v, g.id)) })).filter(x => x.p && x.p.dias < 0)
      .map(({ g, p }) => ({ sev: rotuloSev(g.info.sev), titulo: g.info.titulo, dias: -p.dias }));
    if (itens.length) r.push({ sistema: s.nome, sistemaId: s.id, varredura: v.id, itens });
  }
  return r;
}
// ---------- Evolução e relatório executivo ----------
// Quando vence o prazo de uma falha aberta desde "desde" (em ms), ou null para info.
const venceEm = (sev, desde) => { const d = preferencias.prazos?.[sev]; return d ? new Date(desde).getTime() + d * DIA : null; };
// Uma linha por varredura concluída do sistema (da mais antiga para a mais nova):
// abertas por gravidade, novas, corrigidas (sumiram da varredura) e atrasadas naquele dia.
export function evolucaoDoSistema(sid, lista) {
  const feitas = concluidas(lista, sid);
  return feitas.map((v, i) => {
    const ant = feitas[i - 1] || null;
    const hist = historicoAte(v); const quando = new Date(v.fim || v.inicio).getTime();
    const grupos = agrupar(abertos(v));
    const idsAgora = new Set((v.achados || []).map(a => a.id));
    const idsAnt = ant ? new Set((ant.achados || []).map(a => a.id)) : null;
    const corrigidas = ant ? agrupar(abertos(ant)).filter(g => !idsAgora.has(g.id)).map(g => {
      const desde = abertaDesde(historicoAte(ant), ant, g.id);
      return { sev: g.info.sev, titulo: g.info.titulo, desde, em: v.inicio, dias: Math.max(0, Math.round((new Date(v.inicio) - new Date(desde)) / DIA)) };
    }) : [];
    return {
      v, n: contagem(abertos(v)), corrigidas,
      novas: idsAnt ? grupos.filter(g => !idsAnt.has(g.id)).length : 0,
      atrasadas: grupos.filter(g => { const t = venceEm(g.info.sev, abertaDesde(hist, v, g.id)); return t && t < quando; }).length,
    };
  });
}
const media = l => l.length ? Math.round(l.reduce((t, x) => t + x, 0) / l.length) : null;
// Corrigida dentro do prazo da gravidade (sem prazo definido, conta como no prazo).
const noPrazo = x => { const d = preferencias.prazos?.[x.sev]; return !d || x.dias <= d; };
// Tempo de correção de um grupo de falhas corrigidas: média, mediana, mais lenta e quantas ficaram no prazo.
function tempoCorrecao(l) {
  const dias = l.map(x => x.dias).sort((a, b) => a - b);
  return { n: l.length, media: media(dias), mediana: dias.length ? dias[Math.floor((dias.length - 1) / 2)] : null, maior: dias.at(-1) ?? null, noPrazo: l.filter(noPrazo).length,
    porSev: Object.fromEntries(SEV4.map(k => [k, media(l.filter(x => x.sev === k).map(x => x.dias))])) };
}
// Agrupa os sistemas por responsável (nome ou 1º e-mail); quem não tem fica em "Sem responsável".
export function correcaoPorResponsavel(com) {
  const grupos = new Map();
  for (const x of com) {
    const nome = x.s.responsavel?.nome || x.s.responsavel?.emails?.[0] || '';
    const g = grupos.get(nome) || { nome, sistemas: [], corrigidas: [], atrasadas: 0 };
    g.sistemas.push(x.s.nome); g.corrigidas.push(...x.corrigidas); g.atrasadas += x.atrasadas; grupos.set(nome, g);
  }
  return [...grupos.values()].map(g => ({ ...g, t: tempoCorrecao(g.corrigidas) }))
    .sort((a, b) => !a.nome - !b.nome || (b.t.media ?? -1) - (a.t.media ?? -1) || b.atrasadas - a.atrasadas || a.nome.localeCompare(b.nome, 'pt-BR'));
}
// Resumo de todos os sistemas nos últimos "dias": situação atual, a do começo do período e o que mudou.
export function resumoExecutivo(sistemas, lista, dias = 30) {
  const inicio = new Date(Date.now() - dias * DIA).toISOString();
  const itens = sistemas.map(s => {
    const pontos = evolucaoDoSistema(s.id, lista);
    const ult = pontos.at(-1);
    if (!ult) return { s, semDados: true };
    const base = pontos.filter(p => p.v.inicio <= inicio).at(-1) || null;
    const noPeriodo = pontos.filter(p => p.v.inicio > inicio);
    const corrigidas = noPeriodo.flatMap(p => p.corrigidas.filter(x => SEV4.includes(x.sev)));
    return {
      s, ult: ult.v, n: ult.n, nBase: base?.n || null, varreduras: noPeriodo.length,
      novas: noPeriodo.reduce((t, p) => t + p.novas, 0), corrigidas, t: tempoCorrecao(corrigidas), atrasadas: foraDoPrazo(ult.v),
      diasSemTeste: Math.floor((Date.now() - new Date(ult.v.fim || ult.v.inicio)) / DIA),
    };
  });
  const com = itens.filter(x => !x.semDados);
  const somar = campo => Object.fromEntries(SEV4.map(k => [k, com.reduce((t, x) => t + (x[campo]?.[k] || 0), 0)]));
  const corrigidas = com.flatMap(x => x.corrigidas);
  return {
    dias, inicio, itens, com, n: somar('n'), nBase: com.some(x => x.nBase) ? somar('nBase') : null,
    varreduras: com.reduce((t, x) => t + x.varreduras, 0), novas: com.reduce((t, x) => t + x.novas, 0),
    corrigidas: corrigidas.length, tempoMedio: media(corrigidas.map(x => x.dias)), t: tempoCorrecao(corrigidas), responsaveis: correcaoPorResponsavel(com), atrasadas: com.reduce((t, x) => t + x.atrasadas, 0),
    pontos: atrasadasPorSistema(sistemas),
  };
}
// Texto curto do resumo executivo, para os avisos do mês. Com "nome", é o resumo de um sistema só (para o responsável).
export function textoExecutivo(r, nome = '') {
  const total = soma4(r.n);
  return {
    titulo: nome ? `${nome}: resumo dos últimos ${r.dias} dias, ${plural(total, 'falha aberta', 'falhas abertas')}`
      : `Resumo dos últimos ${r.dias} dias: ${plural(total, 'falha aberta', 'falhas abertas')} em ${plural(r.com.length, 'sistema', 'sistemas')}`,
    linhas: [
      `${plural(r.corrigidas, 'falha corrigida', 'falhas corrigidas')}${r.tempoMedio != null ? ` (em média ${plural(r.tempoMedio, 'dia', 'dias')} para corrigir)` : ''}, ${plural(r.novas, 'nova', 'novas')}, ${plural(r.atrasadas, 'atrasada', 'atrasadas')}.`,
      ...r.com.map(x => `• ${x.s.nome}: ${resumoContagem(x.n)}${x.nBase ? ` (eram ${soma4(x.nBase)})` : ''}${x.atrasadas ? `, ${plural(x.atrasadas, 'atrasada', 'atrasadas')}` : ''}`),
    ],
  };
}

const textoPrazo = p =>p.dias < 0 ? `atrasada há ${plural(-p.dias, 'dia', 'dias')}` : p.dias === 0 ? 'vence hoje' : `faltam ${plural(p.dias, 'dia', 'dias')}`;

const soma4 = n => SEV4.reduce((t, k) => t + n[k], 0);
const piorSev = n => SEVERIDADES.find(k => n[k] > 0);
const resumoContagem = n => SEV4.filter(k => n[k]).map(k => `${n[k]} ${MINUSC[k][n[k] > 1 ? 1 : 0]}`).join(' · ') || 'nenhuma falha';
const celulasContagem = (n, vazio = false) => SEV4.map(k => `<td class="num coluna-g-movel">${vazio ? '<span class="contagem-vazia">—</span>' : `<span class="contagem-g contagem-g--${n[k] ? CL[k] : 'zero'}">${n[k]}</span>`}</td>`).join('')
  + `<td class="coluna-g-resumo" data-rotulo="Falhas">${vazio ? '—' : resumoContagem(n)}</td>`;
const thContagem = SEV4.map(k => `<th scope="col" class="num"><span class="marcador-g marcador-g--${CL[k]}"></span>${{ 'crítica': 'Crít.', 'alta': 'Alta', 'média': 'Méd.', 'baixa': 'Baixa' }[k]}</th>`).join('');
const concluidas = (lista, sid) => lista.filter(v => v.sistemaId === sid && v.situacao === 'concluída').sort((a, b) => a.inicio.localeCompare(b.inicio));
// "Testando parâmetros (14 de 52)" → { nome, detalhe, feito, total }
function lerFase(fase = '') {
  const m = /^(.*?)\s*\((.*)\)$/.exec(fase); const nome = (m ? m[1] : fase).replace(/ \(se instalado\)$/, '');
  const d = m?.[2] || ''; const n = /^(\d+) de (\d+)$/.exec(d);
  return { nome, detalhe: d === 'se instalado' ? '' : d, feito: n ? +n[1] : null, total: n ? +n[2] : null };
}
// "GET https://x/busca  ·  parâmetro "q"" → partes para mostrar
function lerLocal(url) {
  const m = /^([A-Z]+) (\S+)\s+·\s+parâmetro "(.*)"$/.exec(url);
  return m ? { metodo: m[1], url: m[2], param: m[3] } : { metodo: '', url, param: '' };
}

const SITUACOES = {
  'rodando': ['Rodando', null], 'concluída': ['Concluída', 'ok'], 'cancelada': ['Cancelada', 'proibido'],
  'falhou': ['Falhou', 'x'], 'interrompida': ['Interrompida', 'pausa'],
};
const CL_SIT = { 'rodando': 'rodando', 'concluída': 'concluida', 'cancelada': 'cancelada', 'falhou': 'falhou', 'interrompida': 'interrompida' };
const selo = (sit, texto = SITUACOES[sit][0], extra = '') => `<span class="situacao situacao--${CL_SIT[sit]}${extra}">${sit === 'rodando' ? '<span class="pulso" aria-hidden="true"></span>' : ic(SITUACOES[sit][1])}${texto}</span>`;
function detalheSituacao(v) {
  if (v.situacao === 'rodando') { const f = lerFase(v.fase); return f.detalhe ? `${f.nome} · ${f.detalhe}` : f.nome; }
  if (v.situacao === 'concluída') return v.fim ? duracao(v.inicio, v.fim) : '';
  if (v.situacao === 'cancelada') return v.fim ? `às ${hora(v.fim)}` : '';
  if (v.situacao === 'falhou') return v.paginas === 0 ? 'Nenhuma página respondeu' : (v.erro || '').slice(0, 60);
  return 'Sonda reiniciou';
}
const comSituacao = v => `<span>${selo(v.situacao)}<span class="situacao-detalhe">${esc(detalheSituacao(v))}</span></span>`;
const loginOk = v => v.logado && (!v.sessao || v.sessao.ok);
const seloLogado = `<span class="selo selo--marca">${ic('logado')}logado</span>`;

// ---------- Moldura das telas ----------
function navegacao(u, ativo, rodando, sufixo) {
  const item = (href, icone, texto, chave, extra = '') => `<li><a class="nav-item" href="${href}"${chave === ativo ? ' aria-current="page"' : ''}>${ic(icone)}<span>${texto}</span>${extra}</a></li>`;
  const contador = rodando ? `<span class="nav-contador" title="Varreduras rodando agora"><span class="pulso" aria-hidden="true"></span>${rodando}<span class="visualmente-oculto"> rodando</span></span>` : '';
  return `<nav class="nav-principal" aria-label="Principal${sufixo ? ' (celular)' : ''}"><div class="nav-grupo"><ul class="nav-grupo">${item('/', 'painel', 'Visão geral', 'visao')}${item('/varreduras', 'varredura', 'Varreduras', 'varreduras', contador)}</ul></div>${u.papel === 'admin'
    ? `<div class="nav-grupo"><p class="nav-grupo-titulo" id="nav-admin${sufixo}">Administração</p><ul class="nav-grupo" aria-labelledby="nav-admin${sufixo}">${item('/sistemas', 'sistemas', 'Sistemas', 'sistemas')}${item('/usuarios', 'usuarios', 'Usuários', 'usuarios')}${item('/auditoria', 'auditoria', 'Auditoria', 'auditoria')}${item('/atualizacoes', 'atualizar', 'Atualizações', 'atualizacoes')}${item('/avisos', 'sino', 'Avisos', 'avisos')}${item('/chamados', 'chamado', 'Chamados', 'chamados')}${item('/integracoes', 'terminal', 'Integrações', 'integracoes')}${item('/endereco', 'globo', 'Endereço e HTTPS', 'endereco')}${item('/backup', 'caixa', 'Backup', 'backup')}${item('/configuracoes', 'ajustes', 'Configurações', 'configuracoes')}</ul></div>` : ''}</nav>`;
}

export function layout(titulo, corpo, c = {}, { ativo = '', refresh = 0 } = {}) {
  const u = c.u;
  if (!u || u.trocarSenha) return acesso(titulo, corpo, { refresh });
  const rodando = [...todasVarreduras.values()].filter(v => v.situacao === 'rodando').length;
  const sairForm = `<form method="post" action="/sair">${campoCsrf(c)}<button type="submit">${ic('sair')}Sair</button></form>`;
  const pessoa = `<span class="avatar" aria-hidden="true">${esc(iniciais(u.nome))}</span><span><span class="usuario-nome">${esc(u.nome)}</span><span class="usuario-papel">${PAPEIS[u.papel]}</span></span>`;
  const marca = empresa => `<a class="marca" href="/" aria-label="Sonda, ir para a visão geral">${MARCA}<span><span class="marca-nome">sonda</span>${empresa && preferencias.empresa ? `<span class="marca-empresa">${esc(preferencias.empresa)}</span>` : ''}</span></a>`;
  const sonda2 = estadoAtualizacao.go || (estadoAtualizacao.ultimo?.go && {});
  const faixa = u.papel !== 'admin' || ativo === 'atualizacoes' ? ''
    : temNovidade() ? `<div class="faixa-versao" role="region" aria-label="Atualização disponível">${ic('commit')}<span class="faixa-versao-msg"><strong>Nova versão disponível${estadoAtualizacao.ultimo.numero ? ` (${esc(estadoAtualizacao.ultimo.numero)})` : ''}:</strong> ${esc(estadoAtualizacao.ultimo.mensagem)}</span><a href="/atualizacoes">Ver e atualizar</a></div>`
    : sonda2 ? `<div class="faixa-versao" role="region" aria-label="Sonda 2 disponível">${ic('commit')}<span class="faixa-versao-msg"><strong>Sonda ${esc(sonda2.numero || '2')} disponível:</strong> um programa só, sem Node.js. A troca é feita uma vez no servidor, pelo instalador.</span><a href="/atualizacoes">Ver como trocar</a></div>` : '';
  const faixaCert = c.alertaCertificado && ativo !== 'endereco'
    ? `<div class="faixa-versao faixa-versao--aviso" role="region" aria-label="Certificado vencendo">${ic('cadeado')}<span class="faixa-versao-msg"><strong>O certificado HTTPS vence em ${fmt(c.alertaCertificado, { day: '2-digit', month: '2-digit' })}.</strong> A validação é à mão: renove para não aparecer aviso no navegador.</span><a href="/endereco">Renovar</a></div>` : '';
  return `${cabecaHtml(titulo, refresh)}
<body${refresh ? ' class="estatica"' : ''}>
<a class="pular-link" href="#conteudo">Pular para o conteúdo</a>
<div class="app">
<aside class="barra-lateral" aria-label="Navegação">
  ${marca(true)}
  ${navegacao(u, ativo, rodando, '')}
  <div class="lateral-rodape"><details class="menu-usuario">
    <summary aria-label="Menu de ${esc(u.nome)}">${pessoa}${ic('cima', 'chevron icone--14')}</summary>
    <div class="menu-flutuante"><a href="/conta">${ic('cadeado')}Minha senha</a><hr>${sairForm}</div>
  </details></div>
</aside>
<div class="principal">
<header class="topo-movel">
  ${marca(false)}
  <details class="menu-movel"><summary>${ic('menu')}<span class="abrir">Menu</span><span class="fechar">Fechar</span></summary>
    <div class="menu-movel-painel">${navegacao(u, ativo, rodando, '-m')}
      <div><div class="menu-movel-usuario">${pessoa}</div><div class="menu-movel-acoes"><a href="/conta">${ic('cadeado')}Minha senha</a>${sairForm}</div></div>
    </div></details>
</header>
${faixa}${faixaCert}
<main id="conteudo" class="conteudo" tabindex="-1">
${corpo}
</main>
<footer class="rodape">${rodapeVersao}</footer>
</div>
</div>
${refresh ? '' : notaAtualizacao(c)}
</body>
</html>`;
}

// Nota de atualização: aparece uma vez para cada pessoa, no primeiro acesso depois de atualizar.
// Sem JavaScript: o botão "Entendi" é um formulário que marca como visto e volta para a mesma página.
function notaAtualizacao(c) {
  const notas = notasAtualizacao;
  if (!notas?.length || !versaoAtual.commit || c.u.notasVistas === versaoAtual.commit) return '';
  const blocos = notas.map(n => `<section class="novidades-item"><h3>${esc(n.titulo)}</h3>${n.itens.length ? `<ul>${n.itens.map(i => `<li>${esc(i)}</li>`).join('')}</ul>` : ''}</section>`).join('');
  return `<div class="novidades-fundo">
<div class="novidades" role="dialog" aria-modal="true" aria-labelledby="novidades-titulo">
  <p class="novidades-rotulo">${ic('commit')}<span>Sonda atualizada para a versão ${esc(versaoAtual.numero || '')} · <span class="mono">${esc(versaoAtual.commit.slice(0, 7))}</span>${versaoAtual.data ? ` · ${esc(new Date(versaoAtual.data).toLocaleDateString('pt-BR'))}` : ''}</span></p>
  <h2 class="novidades-titulo" id="novidades-titulo">O que mudou</h2>
  <div class="novidades-corpo">${blocos}</div>
  <form class="novidades-acoes" method="post" action="/novidades/visto">${campoCsrf(c)}<input type="hidden" name="volta" value="${esc(c.caminho || '/')}"><button class="botao botao--primario" type="submit" autofocus>Entendi</button></form>
</div>
</div>`;
}

function acesso(titulo, corpo, { refresh = 0 } = {}) {
  return `${cabecaHtml(titulo, refresh)}
<body${refresh ? ' class="estatica"' : ''}>
<div class="acesso">
  <main class="acesso-centro" id="conteudo">
    <span class="acesso-fio" aria-hidden="true"></span>
    ${corpo}
  </main>
  <footer class="acesso-rodape"><span>${esc(preferencias.empresa)}</span><span>${rodapeVersao}</span></footer>
</div>
</body>
</html>`;
}
const marcaAcesso = `<div class="acesso-marca">${MARCA}<span class="marca-nome">sonda</span></div>`;

// ---------- 01 Entrar · 02 Instalação · 03 Senha ----------
const NOME_PROVEDOR = { microsoft: 'Microsoft', google: 'Google', oidc: 'conta da empresa' };
const ssoLigado = () => preferencias.sso?.ativo && preferencias.sso.clientId && preferencias.sso.segredo ? preferencias.sso : null;
export const telaLogin = c => acesso('Entrar', `${marcaAcesso}
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Entrar</h1>
  <p class="acesso-texto">${ssoLigado() ? 'Entre com a conta da empresa ou com o usuário e a senha da Sonda.' : 'Use o usuário e a senha que o administrador criou para você.'}</p>
  ${avisos(c)}
  ${ssoLigado() ? `<a class="botao botao--secundario botao--bloco botao-sso" href="/login/empresa">${ic('entrar')}Entrar com a ${ssoLigado().provedor === 'oidc' ? 'conta da empresa' : `conta ${NOME_PROVEDOR[ssoLigado().provedor]}`}</a>
  <p class="separador-ou"><span>ou</span></p>` : ''}
  <form class="formulario formulario--compacto" method="post" action="/login">
    ${campo('usuario', 'Usuário', `<input class="entrada" name="login" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required${c.erro ? '' : ' autofocus'} value="${esc(c.login)}">`)}
    ${campo('senha', 'Senha', `<input class="entrada" name="senha" type="password" autocomplete="current-password" required${c.erro ? ' autofocus' : ''}>`)}
    <button class="botao botao--primario botao--bloco" type="submit">Entrar</button>
  </form>
</div>`);

// Voltando do login da empresa: segue sozinha para o início (o navegador só manda o cookie numa navegação daqui).
export const telaEntrando = () => acesso('Entrando', `${marcaAcesso}
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Entrando…</h1>
  <p class="acesso-texto">Login pela conta da empresa confirmado.</p>
  <a class="botao botao--primario botao--bloco" href="/">Continuar</a>
</div>`, { refresh: '0; url=/' });

// Configuração do login pela conta da empresa (OpenID Connect).
export function telaContaEmpresa(c, { x = {}, retorno = '' }) {
  const f = c.form || null;
  const val = (k, salvo) => esc(f ? f[k] ?? '' : salvo ?? '');
  const prov = f ? f.provedor : x.provedor || 'microsoft';
  const opcao = (v, t) => `<label class="opcao-chamado"><input type="radio" name="provedor" value="${v}"${prov === v ? ' checked' : ''}><span>${t}</span></label>`;
  const tenant = x.provedor === 'microsoft' ? /microsoftonline\.com\/([^/]+)\/v2\.0$/.exec(x.emissor || '')?.[1] : '';
  const ligado = !!(f ? f.ativo === '1' : x.ativo);
  return layout('Conta da empresa', `${cabecalho('Entrar com a conta da empresa', { sobre: migalha('/usuarios', 'Usuários', 'Conta da empresa'), sub: 'As pessoas entram na Sonda com a conta Microsoft, Google ou do provedor da empresa. Quem sai da empresa perde o acesso junto.' })}${avisos(c)}
${x.ativo && !f ? alerta('sucesso', `<strong>Ligado.</strong> A tela de entrada mostra o botão "Entrar com a ${prov === 'oidc' ? 'conta da empresa' : 'conta ' + NOME_PROVEDOR[prov]}".`) : ''}
<div class="grade-lateral grade-lateral--larga">
<form class="formulario form-sso" method="post" action="/usuarios/conta-empresa">${campoCsrf(c)}
  <label class="caixa-selecao"><input type="checkbox" name="ativo" value="1"${ligado ? ' checked' : ''}><span class="caixa-selecao-texto">Permitir entrar com a conta da empresa</span><span class="campo-dica">Usuário e senha da Sonda continuam funcionando.</span></label>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Provedor</legend>
    <div class="opcoes-chamado">${opcao('microsoft', 'Microsoft (Entra ID)')}${opcao('google', 'Google Workspace')}${opcao('oidc', 'Outro (OpenID Connect)')}</div>
    <div class="so-microsoft">${campo('sso-tenant', 'ID do locatário (tenant) da Microsoft', `<input class="entrada entrada--mono" name="tenant" type="text" maxlength="80" spellcheck="false" autocapitalize="none" placeholder="00000000-0000-0000-0000-000000000000" value="${val('tenant', tenant)}">`, { dica: 'Fica em Entra ID → Visão geral. Use o ID, não "common": assim só contas da sua empresa entram.' })}</div>
    <div class="so-oidc">${campo('sso-emissor', 'Emissor (issuer)', `<input class="entrada entrada--mono" name="emissor" type="url" maxlength="300" spellcheck="false" autocapitalize="none" placeholder="https://sso.empresa.com.br/realms/empresa" value="${val('emissor', x.provedor === 'oidc' ? x.emissor : '')}">`, { dica: 'Keycloak, Okta, ADFS, Authentik... A Sonda lê o resto de /.well-known/openid-configuration.' })}</div>
  </fieldset>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Aplicativo registrado no provedor</legend>
    <div class="duas-colunas">
      ${campo('sso-client', 'Client ID', `<input class="entrada entrada--mono" name="clientId" type="text" maxlength="200" spellcheck="false" autocapitalize="none" value="${val('clientId', x.clientId)}">`, { dica: 'Também chamado de ID do aplicativo (cliente).' })}
      ${campo('sso-segredo', 'Client secret', `<input class="entrada entrada--mono" name="segredo" type="password" maxlength="500" autocomplete="new-password"${x.segredo ? ' placeholder="••••••••  (salvo)"' : ''}>`, { dica: x.segredo ? 'Salvo e cifrado. Deixe em branco para manter.' : 'Fica cifrado no servidor.' })}
    </div>
    <div class="campo"><span class="campo-rotulo">Endereço de retorno (redirect URI)</span><pre class="evidencia chave-nova-valor">${esc(retorno)}</pre><p class="campo-dica">Cadastre exatamente este endereço no aplicativo, como "Web". Ele vem do endereço que você está usando agora: entre pelo nome definitivo da Sonda antes de salvar.</p></div>
  </fieldset>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Quem pode entrar</legend>
    ${campo('sso-dominios', 'Domínios de e-mail permitidos', `<input class="entrada entrada--mono" name="dominios" type="text" maxlength="300" spellcheck="false" autocapitalize="none" placeholder="empresa.com.br" value="${val('dominios', (x.dominios || []).join(', '))}">`, { dica: 'Separe por vírgula. Em branco: qualquer domínio, mas só quem já tem usuário na Sonda com o mesmo e-mail.' })}
    <label class="caixa-selecao"><input type="checkbox" name="criar" value="1"${(f ? f.criar === '1' : x.criar) ? ' checked' : ''}><span class="caixa-selecao-texto">Criar como analista quem entrar pela primeira vez</span><span class="campo-dica">Só para e-mails dos domínios acima. Sem esta opção, a pessoa precisa ter um usuário na Sonda com o mesmo e-mail (cadastre em Usuários).</span></label>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar e conferir</button></div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>O botão leva ao login da empresa. Na volta, a Sonda confere a assinatura do token com as chaves públicas do provedor, o emissor, o aplicativo, a validade e se o login começou neste navegador.</p>
  <p>A pessoa entra no usuário da Sonda que tem o mesmo e-mail. Desativar o usuário na Sonda bloqueia a entrada, mesmo com a conta da empresa ativa. Quem tem verificação em duas etapas na Sonda continua digitando o código.</p>
  <h2 class="lado-titulo mt-4">Microsoft</h2>
  <p>Entra ID → Registros de aplicativo → Novo registro. Em Autenticação, adicione a plataforma Web com o endereço de retorno. Em Certificados e segredos, crie o client secret.</p>
  <h2 class="lado-titulo mt-4">Google</h2>
  <p>Google Cloud → APIs e serviços → Credenciais → ID do cliente OAuth (aplicativo da Web), com o endereço de retorno.</p>
</aside>
</div>`, c, { ativo: 'usuarios' });
}

// Segunda etapa do login: o código do app autenticador (ou um código de recuperação).
export const telaCodigo = c => acesso('Código de verificação', `${marcaAcesso}
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Código de verificação</h1>
  <p class="acesso-texto">Abra o app autenticador no celular e digite o código de 6 dígitos da Sonda.</p>
  ${c.erro ? alerta('erro', esc(c.erro)) : ''}
  <form class="formulario formulario--compacto" method="post" action="/login/codigo">
    ${campo('campo-codigo', 'Código', '<input class="entrada entrada--mono entrada-codigo" name="codigo" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required autofocus spellcheck="false">', { dica: 'Sem o celular? Digite um dos códigos de recuperação (ex.: ABCD-EFGH). Cada um vale uma vez.' })}
    <button class="botao botao--primario botao--bloco" type="submit">Confirmar</button>
  </form>
  <p class="mt-4 pequeno texto-2"><a href="/login">Voltar e entrar com outro usuário</a></p>
</div>`);

// Minha conta: ligar, conferir e desligar a verificação em duas etapas.
export function telaDuasEtapas(c, { ativo, desde, restantes, exigida, segredo, qr }) {
  const codigos = c.codigos ? `<section class="codigos-recuperacao" role="status" aria-labelledby="t-codigos">
  <h2 class="secao-titulo" id="t-codigos">${ic('cadeado')}Códigos de recuperação</h2>
  <p>Guarde em lugar seguro (gerenciador de senhas ou papel na gaveta). Se perder o celular, cada código deixa entrar <strong>uma vez</strong>. Eles <strong>não aparecem de novo</strong>.</p>
  <ul class="codigos-lista">${c.codigos.map(x => `<li><code>${esc(x)}</code></li>`).join('')}</ul>
</section>` : '';
  const forcada = exigida && !ativo && !c.u.duasEtapas?.ativo;
  const corpo = ativo ? `${codigos}
<div class="grade-lateral">
  <div>
    <div class="duas-etapas-estado">${ic('check')}<div><strong>Ligada</strong> desde ${esc(dataCompleta(desde))}.<span class="texto-2"> Ao entrar, a Sonda pede a senha e o código do app.</span></div></div>
    <dl class="duas-etapas-info"><div><dt>Códigos de recuperação</dt><dd>${restantes === 0 ? '<span class="texto-aviso">Nenhum sobrando. Gere novos.</span>' : `${restantes} de 8 sobrando`}</dd></div></dl>
    <section class="ajuste" aria-labelledby="t-novos"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="t-novos">Novos códigos de recuperação</h2><p>Os antigos param de valer na hora. Use se perdeu a lista ou se alguém pode ter visto.</p></div>
      <div class="ajuste-campos"><form class="formulario formulario--compacto" method="post" action="/conta/duas-etapas">${campoCsrf(c)}<input type="hidden" name="acao" value="codigos">
        ${campo('senha-codigos', 'Sua senha', '<input class="entrada" name="senha" type="password" autocomplete="current-password" required>')}
        <div class="formulario-acoes"><button class="botao botao--secundario" type="submit">Gerar novos códigos</button></div></form></div></section>
    ${exigida ? alerta('info', 'O administrador exige a verificação em duas etapas. Para trocar de celular, peça para ele desligar a sua em Usuários e ligue de novo com o celular novo.') : `<section class="ajuste" aria-labelledby="t-desligar"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="t-desligar">Desligar</h2><p>A conta volta a depender só da senha. Use para trocar de celular: desligue e ligue de novo com o celular novo.</p></div>
      <div class="ajuste-campos"><form class="formulario formulario--compacto" method="post" action="/conta/duas-etapas">${campoCsrf(c)}<input type="hidden" name="acao" value="desligar">
        ${campo('senha-desligar', 'Sua senha', '<input class="entrada" name="senha" type="password" autocomplete="current-password" required>')}
        ${campo('codigo-desligar', 'Código do app', '<input class="entrada entrada--mono" name="codigo" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required spellcheck="false">', { dica: 'Ou um código de recuperação.' })}
        <div class="formulario-acoes"><button class="botao botao--perigo" type="submit">Desligar verificação</button></div></form></div></section>`}
  </div>
  <aside class="prosa pequeno"><h2 class="lado-titulo">Por que usar</h2><p>Mesmo que alguém descubra sua senha, não entra sem o celular. A Sonda guarda relatórios com as falhas dos sistemas da empresa: é exatamente o que um atacante quer ler.</p></aside>
</div>` : `
${forcada ? alerta('aviso', '<strong>O administrador exige a verificação em duas etapas.</strong> Ligue agora para continuar usando a Sonda.') : ''}
<div class="grade-lateral">
  <ol class="duas-etapas-passos">
    <li><h2 class="passo-titulo">Instale um app autenticador no celular</h2><p class="texto-2">Google Authenticator, Microsoft Authenticator, Authy ou o do seu gerenciador de senhas. Qualquer um serve.</p></li>
    <li><h2 class="passo-titulo">Leia o QR code com o app</h2>
      <div class="duas-etapas-qr">${qr}<div><p class="texto-2">Não consegue ler? No app, escolha digitar a chave e use esta:</p><code class="chave-segredo" tabindex="0" aria-label="Chave para digitar no app">${esc(segredo.replace(/(.{4})/g, '$1 ').trim())}</code><p class="minimo texto-3">Tipo: baseado em tempo. Conta: ${esc(c.u.login)}.</p></div></div></li>
    <li><h2 class="passo-titulo">Digite o código que aparece no app</h2>
      <form class="formulario formulario--compacto duas-etapas-confirmar" method="post" action="/conta/duas-etapas">${campoCsrf(c)}<input type="hidden" name="acao" value="ligar">
        ${campo('codigo-ligar', 'Código de 6 dígitos', '<input class="entrada entrada--mono entrada-codigo" name="codigo" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required spellcheck="false">')}
        <div class="formulario-acoes"><button class="botao botao--primario" type="submit">${ic('cadeado')}Ligar verificação</button></div>
      </form></li>
  </ol>
  <aside class="prosa pequeno"><h2 class="lado-titulo">Como funciona</h2><p>Depois de ligar, para entrar na Sonda você digita a senha e o código de 6 dígitos que o app mostra. O código muda a cada 30 segundos e funciona sem internet no celular.</p><p>Ao ligar, você recebe 8 códigos de recuperação, para o caso de perder o celular.</p></aside>
</div>`;
  return layout('Verificação em duas etapas', `${cabecalho('Verificação em duas etapas', { sub: `${esc(c.u.nome)} · ${esc(c.u.login)}`, acoes: forcada ? '' : `<a class="botao botao--secundario" href="/conta">${ic('cadeado')}Trocar senha</a>` })}
${avisos(c)}${corpo}`, c);
}

export const telaInstalar = (c, arquivoToken) => acesso('Primeiro acesso', `${marcaAcesso}
<div class="acesso-cartao acesso-cartao--largo">
  <h1 class="acesso-titulo">Primeiro acesso</h1>
  <p class="acesso-texto">Crie o administrador da Sonda. Ele cadastra os sistemas que podem ser testados e as outras pessoas que vão usar a ferramenta.</p>
  ${avisos(c)}
  <ol class="passos-instalacao">
    <li><div>O código de instalação aparece na tela do servidor quando a Sonda inicia e também fica salvo neste arquivo:
      <div class="caminho-arquivo" tabindex="0" aria-label="Caminho do arquivo do código de instalação">${ic('terminal')}${esc(arquivoToken)}</div></div></li>
    <li><div>Copie o código e preencha os campos abaixo.</div></li>
  </ol>
  <form class="formulario formulario--compacto" method="post" action="/instalar">
    ${campo('campo-codigo', 'Código de instalação', '<input class="entrada entrada--mono" name="token" type="text" autocomplete="off" required spellcheck="false">')}
    ${campo('campo-empresa', 'Nome da empresa', `<input class="entrada" name="empresa" type="text" autocomplete="organization" maxlength="60" placeholder="Ex.: Minha Empresa Ltda" value="${esc(c.empresa)}">`, { opc: true, dica: 'Aparece no menu, na tela de entrada e nos relatórios. Dá para mudar depois em Configurações.' })}
    ${campo('campo-nome', 'Seu nome', `<input class="entrada" name="nome" type="text" autocomplete="name" required maxlength="80" value="${esc(c.nome)}">`)}
    ${campo('campo-usuario', 'Usuário', `<input class="entrada" name="login" type="text" autocomplete="username" required pattern="[a-zA-Z0-9._-]{3,40}" autocapitalize="none" spellcheck="false" value="${esc(c.login)}">`, { dica: 'É com ele que você vai entrar. Ex.: maria.silva' })}
    ${campo('campo-senha', 'Senha', '<input class="entrada" name="senha" type="password" autocomplete="new-password" required minlength="12">', { dica: 'Mínimo de 12 caracteres. Uma frase curta é mais fácil de lembrar.' })}
    ${campo('campo-senha2', 'Repita a senha', '<input class="entrada" name="senha2" type="password" autocomplete="new-password" required minlength="12">')}
    <button class="botao botao--primario botao--bloco" type="submit">Criar administrador</button>
  </form>
  <details class="restaurar-instalacao"${c.erroRestaurar ? ' open' : ''}>
    <summary>Já usava a Sonda em outro servidor? Restaure um backup</summary>
    <p class="acesso-texto">Em vez de criar o administrador, traga tudo de volta: usuários, sistemas, varreduras e histórico. Entre depois com um usuário do backup.</p>
    ${c.erroRestaurar ? alerta('erro', esc(c.erroRestaurar)) : ''}
    <form class="formulario formulario--compacto" method="post" action="/instalar/restaurar" enctype="multipart/form-data">
      ${campo('restaurar-codigo', 'Código de instalação', '<input class="entrada entrada--mono" id="restaurar-codigo" name="token" type="text" autocomplete="off" required spellcheck="false">')}
      ${campo('restaurar-arquivo', 'Arquivo do backup', '<input class="entrada" id="restaurar-arquivo" name="arquivo" type="file" accept=".sonda-backup" required>')}
      ${campo('restaurar-senha', 'Senha do backup', '<input class="entrada" id="restaurar-senha" name="senhaBackup" type="password" autocomplete="off" required>')}
      <button class="botao botao--secundario botao--bloco" type="submit">Restaurar backup</button>
    </form>
  </details>
</div>`);

export function telaConta(c) {
  const campos = (provisoria) => `${campo('campo-atual', provisoria ? 'Senha provisória' : 'Senha atual', '<input class="entrada" name="atual" type="password" autocomplete="current-password" required>', provisoria ? { dica: 'A que o administrador passou para você.' } : {})}
    ${campo('campo-nova', 'Nova senha', '<input class="entrada" name="senha" type="password" autocomplete="new-password" required minlength="12">', { dica: 'Mínimo de 12 caracteres.' })}
    ${campo('campo-nova2', 'Repita a nova senha', '<input class="entrada" name="senha2" type="password" autocomplete="new-password" required minlength="12">')}`;
  if (c.u.trocarSenha) return acesso('Crie sua senha', `${marcaAcesso}
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Crie sua senha</h1>
  <p class="acesso-texto">Olá, ${esc(c.u.nome.split(' ')[0])}. Você entrou com uma senha provisória.</p>
  ${c.erro ? alerta('erro', esc(c.erro)) : alerta('aviso', 'Para continuar, troque a senha provisória por uma senha só sua. É obrigatório.')}
  <form class="formulario formulario--compacto" method="post" action="/conta">${campoCsrf(c)}
    ${campos(true)}
    <button class="botao botao--primario botao--bloco" type="submit">Salvar senha e continuar</button>
  </form>
  <form class="mt-4" method="post" action="/sair">${campoCsrf(c)}<button class="botao botao--link" type="submit">Sair</button></form>
</div>`);
  return layout('Trocar senha', `${cabecalho('Trocar senha', { sub: `${esc(c.u.nome)} · ${esc(c.u.login)}` })}
${avisos(c)}
<div class="grade-lateral">
  <form class="formulario" method="post" action="/conta">${campoCsrf(c)}
    ${campos(false)}
    <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar nova senha</button><a class="botao botao--fantasma" href="/">Cancelar</a></div>
  </form>
  <aside class="prosa pequeno"><h2 class="lado-titulo">Ao trocar</h2><p>Suas outras sessões abertas, em outros navegadores ou computadores, são encerradas na hora.</p>
    <h2 class="lado-titulo">Verificação em duas etapas</h2><p>${c.u.duasEtapas?.ativo ? 'Ligada: ao entrar, a Sonda pede também o código do app no celular.' : 'Desligada. Com ela, quem descobrir sua senha não entra sem o seu celular.'}</p><p><a class="botao botao--secundario botao--pequeno" href="/conta/duas-etapas">${ic('cadeado')}${c.u.duasEtapas?.ativo ? 'Gerenciar' : 'Ligar agora'}</a></p></aside>
</div>`, c);
}

// ---------- 04 Visão geral ----------
function graficoSemanas(semanas) {
  const maior = Math.max(...semanas.map(s => soma4(s.n)));
  const topo = Math.max(10, Math.ceil(maior / 10) * 10);
  const y = v => (196 - v / topo * 174).toFixed(1);
  const larg = 598 / semanas.length;
  let svg = `<line class="base" x1="34" x2="632" y1="196" y2="196"/><text class="eixo" x="26" y="200" text-anchor="end">0</text>`;
  for (const g of [topo / 2, topo]) svg += `<line class="grade" x1="34" x2="632" y1="${y(g)}" y2="${y(g)}"/><text class="eixo" x="26" y="${+y(g) + 4}" text-anchor="end">${g}</text>`;
  semanas.forEach((s, i) => {
    const cx = (34 + larg * (i + 0.5)).toFixed(1); const x = (cx - 23).toFixed(1); const t = soma4(s.n);
    let base = 196; let segs = '';
    for (const k of SEV4) {
      const h = s.n[k] / topo * 174; if (!h) continue;
      segs += `<rect class="m-${CL[k]}" x="${x}" y="${(base - h).toFixed(1)}" width="46" height="${(base === 196 ? h : h - 2).toFixed(1)}"/>`;
      base -= h;
    }
    svg += `<g class="segmento"><title>${s.rotulo}: ${t} falhas abertas — ${resumoContagem(s.n)}</title>${segs}</g>${s.tem ? `<text class="rotulo-valor" x="${cx}" y="${(base - 7).toFixed(1)}" text-anchor="middle">${t}</text>` : ''}<text class="eixo${i === semanas.length - 1 ? ' atual' : ''}" x="${cx}" y="214" text-anchor="middle">${s.rotulo}</text>`;
  });
  return `<svg class="grafico" viewBox="0 0 640 232" role="img" aria-labelledby="graf-evolucao">${svg}</svg>`;
}
function minigrafico(nome, totais) {
  const max = Math.max(1, ...totais); const n = totais.length;
  const pts = totais.map((t, i) => [n === 1 ? 84 : 4 + i * 80 / (n - 1), 20 - t / max * 14].map(z => z.toFixed(1)));
  const rot = `${esc(nome)}: falhas por varredura, ${totais.join(', ')}`;
  return `<svg class="minigrafico grafico" viewBox="0 0 88 24" role="img" aria-label="${rot}"><title>${rot}</title>${n > 1 ? `<polyline class="linha-tendencia" points="${pts.map(p => p.join(',')).join(' ')}"/>` : ''}${pts.slice(0, -1).map(([x, y]) => `<circle class="ponto" cx="${x}" cy="${y}" r="1.6"/>`).join('')}<circle class="ponto-final" cx="${pts.at(-1)[0]}" cy="${pts.at(-1)[1]}" r="3"/></svg>`;
}
function tendencia(agora, antes) {
  const d = soma4(agora) - soma4(antes);
  return d < 0 ? `<span class="tendencia tendencia--melhor">${ic('desce')}${-d} a menos</span>`
    : d > 0 ? `<span class="tendencia tendencia--pior">${ic('sobe')}${d} a mais</span>`
      : `<span class="tendencia tendencia--igual">${ic('traco')}igual</span>`;
}

export function telaVisaoGeral(c, { sistemas, lista, nomes }) {
  const admin = c.u.papel === 'admin';
  const linhas = sistemas.map(s => {
    const feitas = concluidas(lista, s.id); const ult = feitas.at(-1); const ant = feitas.at(-2);
    const ultimaQualquer = lista.filter(v => v.sistemaId === s.id).sort((a, b) => b.inicio.localeCompare(a.inicio))[0];
    return { s, feitas, ult, ant, n: ult ? contagem(abertos(ult)) : null, nAnt: ant ? contagem(abertos(ant)) : null, atrasadas: ult ? foraDoPrazo(ult) : 0, ultimaQualquer, rodando: lista.some(v => v.sistemaId === s.id && v.situacao === 'rodando') };
  });
  const comDados = linhas.filter(l => l.n);
  const rodando = lista.filter(v => v.situacao === 'rodando');
  const novaVarredura = `<a class="botao botao--primario" href="/varreduras">${ic('play')}Nova varredura</a>`;
  const exportar = `<details class="confirmar menu-acoes exportar-falhas"><summary class="botao botao--secundario">Planilha de falhas${ic('baixo', 'icone--14')}</summary>
<div class="confirmar-caixa menu-acoes-caixa"><form class="formulario formulario--compacto" method="get" action="/falhas.csv">
  <div class="campo"><label class="campo-rotulo" for="exp-sistema">Sistema</label><span class="selecao"><select class="entrada" id="exp-sistema" name="sistema"><option value="">Todos</option>${sistemas.map(s => `<option value="${s.id}">${esc(s.nome)}</option>`).join('')}</select>${ic('baixo')}</span></div>
  <div class="campo"><label class="campo-rotulo" for="exp-grav">Gravidade</label><span class="selecao"><select class="entrada" id="exp-grav" name="gravidade">${SEV4.map(k => `<option value="${k}"${k === 'baixa' ? ' selected' : ''}>${ROTULO[k]}${k === 'baixa' ? ' (todas)' : ' ou mais grave'}</option>`).join('')}</select>${ic('baixo')}</span></div>
  <label class="caixa-selecao"><input type="checkbox" name="situacao" value="todas"><span class="caixa-selecao-texto">Incluir falso positivo e risco aceito</span></label>
  <button class="botao botao--primario botao--bloco" type="submit">${ic('baixar')}Baixar planilha</button>
  <p class="minimo texto-3">Abre no Excel. Uma linha por tipo de falha, da última varredura de cada sistema.</p>
</form></div></details>`;
  const topo = cabecalho('Visão geral', { sub: 'Situação de cada sistema pela última varredura concluída.', acoes: `${exportar}<a class="botao botao--secundario" href="/executivo">${ic('imprimir')}Relatório executivo</a>${novaVarredura}` });
  if (!comDados.length) {
    return layout('Visão geral', `${topo}${avisos(c)}<div class="vazio"><span class="vazio-icone">${ic('painel')}</span>
<h2 class="vazio-titulo">${sistemas.length ? 'Nenhuma varredura concluída ainda' : 'Nenhum sistema cadastrado'}</h2>
<p class="vazio-texto">${sistemas.length ? 'A visão geral mostra a situação de cada sistema pela última varredura concluída. Rode a primeira para ver os números aqui.'
    : admin ? 'A Sonda só testa endereços cadastrados. Cadastre os sistemas da empresa para começar.' : 'Peça a um administrador para cadastrar os sistemas da empresa.'}</p>
<div class="acoes">${sistemas.length ? novaVarredura : admin ? `<a class="botao botao--primario" href="/sistemas/novo">${ic('mais')}Cadastrar sistema</a>` : ''}</div></div>
${rodando.length ? blocoRodando(rodando, nomes) : ''}`, c, { ativo: 'visao' });
  }
  // Totais: soma da última concluída de cada sistema
  const total = Object.fromEntries(SEV4.map(k => [k, comDados.reduce((t, l) => t + l.n[k], 0)]));
  const maxSev = Math.max(1, ...SEV4.map(k => total[k]));
  // Semanas: o que estava aberto no fim de cada uma das últimas 6 semanas
  const abertoEm = data => {
    const n = Object.fromEntries(SEV4.map(k => [k, 0])); let tem = false;
    for (const l of linhas) { const v = l.feitas.filter(x => (x.fim || x.inicio) <= data).at(-1); if (v) { tem = true; const m = contagem(abertos(v)); for (const k of SEV4) n[k] += m[k]; } }
    return { n, tem };
  };
  const semanas = [5, 4, 3, 2, 1, 0].map(i => { const d = new Date(Date.now() - i * 7 * 864e5).toISOString(); return { rotulo: i ? diaMes(d) : 'hoje', ...abertoEm(d) }; });
  const antes = semanas[4];
  const dTotal = soma4(total) - soma4(antes.n);
  const atrasadas = comDados.reduce((t, l) => t + l.atrasadas, 0);
  const tabelaSemanas = `<table class="tabela tabela--densa"><thead><tr><th scope="col">Semana</th>${SEV4.map(k => `<th scope="col" class="num">${ROTULO[k]}</th>`).join('')}<th scope="col" class="num">Total</th></tr></thead><tbody>${semanas.map(s => `<tr><th scope="row">${s.rotulo}</th>${SEV4.map(k => `<td class="num">${s.n[k]}</td>`).join('')}<td class="num forte">${soma4(s.n)}</td></tr>`).join('')}</tbody></table>`;

  const ordenadas = [...linhas].sort((a, b) => (b.n ? SEV4.reduce((t, k, i) => t + b.n[k] * 1000 ** (3 - i), 0) : -1) - (a.n ? SEV4.reduce((t, k, i) => t + a.n[k] * 1000 ** (3 - i), 0) : -1));
  const linhaSistema = l => {
    const { s, ult, ant, n, nAnt } = l;
    const dias = ult ? (Date.now() - new Date(ult.fim || ult.inicio)) / 864e5 : 0;
    const falhouDepois = l.ultimaQualquer && l.ultimaQualquer.situacao === 'falhou' && (!ult || l.ultimaQualquer.inicio > ult.inicio);
    const logado = ult && loginOk(ult);
    const criticas = n && nAnt && n['crítica'] !== nAnt['crítica'] ? `<span class="tendencia-sub${n['crítica'] > nAnt['crítica'] ? ' tendencia-sub--pior' : ''}">críticas: ${nAnt['crítica']} → ${n['crítica']}</span>` : '';
    return `<tr>
  <td class="celula-topo"><div class="celula-principal"><div class="celula-linha">${seloNota(notaDe(ult))}${ult ? `<a href="/varreduras/${ult.id}">${esc(s.nome)}</a>` : `<span class="nome">${esc(s.nome)}</span>`}${logado ? seloLogado : ''}</div><span class="endereco">${esc(semProtocolo(s.url))}</span>${l.rodando ? selo('rodando', 'Rodando agora', ' minimo') : ''}</div></td>
  <td data-rotulo="Última concluída"><div class="celula-principal">${ult ? quando(ult.fim || ult.inicio) : '<span class="texto-3">nenhuma ainda</span>'}${dias > 30 ? `<span class="atraso">${ic('aviso')}Sem teste há ${Math.floor(dias)} dias</span>` : ''}${l.atrasadas ? `<span class="atraso atraso--erro">${ic('relogio')}${plural(l.atrasadas, 'falha fora do prazo', 'falhas fora do prazo')}</span>` : ''}${falhouDepois ? `<span class="minimo texto-3">Última tentativa falhou em ${diaMes(l.ultimaQualquer.inicio)} · <a href="/varreduras/${l.ultimaQualquer.id}">ver motivo</a></span>` : ''}</div></td>
  ${celulasContagem(n || {}, !n)}
  <td data-rotulo="Tendência"><div class="celula-principal">${!n ? '' : ant ? `${tendencia(n, nAnt)}<span class="tendencia-sub">que em ${diaMes(ant.inicio)}</span>${criticas}` : `<span class="tendencia tendencia--igual">${ic('traco')}Primeira varredura</span>`}</div></td>
  <td data-rotulo="Últimas varreduras">${n ? `<a class="link-evolucao" href="/evolucao/${s.id}" title="Ver a evolução de ${esc(s.nome)}">${minigrafico(s.nome, l.feitas.slice(-5).map(v => soma4(contagem(abertos(v)))))}<span class="visualmente-oculto">Ver a evolução</span></a>` : ''}</td>
</tr>`;
  };
  // Críticas e altas: da última concluída de cada sistema e das que estão rodando
  const recentes = [];
  for (const v of [...rodando, ...comDados.map(l => l.ult)]) {
    for (const g of agrupar(abertos(v))) if (['crítica', 'alta'].includes(g.info.sev)) recentes.push({ v, g, em: v.situacao === 'rodando' ? new Date().toISOString() : (v.fim || v.inicio) });
  }
  recentes.sort((a, b) => NIVEL[b.g.info.sev] - NIVEL[a.g.info.sev] || b.em.localeCompare(a.em));
  const itemRecente = ({ v, g, em }) => {
    const l = lerLocal(g.itens[0].url); let caminho = l.url; try { caminho = new URL(l.url).pathname; } catch { /* fica a url */ }
    return `<li><a class="linha-item" href="/varreduras/${v.id}">${gravidade(g.info.sev)}<span class="linha-item-titulo">${esc(g.info.titulo)}</span><span class="linha-item-lado">${v.situacao === 'rodando' ? selo('rodando', 'ao vivo', ' minimo') : relativa(em)}</span><span class="linha-item-sub">${esc(v.sistema)} · <span class="mono">${esc(caminho)}${l.param ? ` · "${esc(l.param)}"` : ''}${g.itens.length > 1 ? ` e mais ${g.itens.length - 1}` : ''}</span></span></a></li>`;
  };

  return layout('Visão geral', `${topo}${avisos(c)}
<section class="resumo-geral" aria-labelledby="t-abertas">
  <div class="total-aberto">
    <h2 class="secao-titulo" id="t-abertas">Falhas abertas</h2>
    <p class="total-aberto-numero">${soma4(total)}<small>em ${plural(comDados.length, 'sistema', 'sistemas')}</small></p>
    <p>${!antes.tem ? '<span class="pequeno texto-3">Primeira semana com varreduras.</span>' : dTotal < 0 ? `<span class="tendencia tendencia--melhor">${ic('desce')}${-dTotal} a menos</span>` : dTotal > 0 ? `<span class="tendencia tendencia--pior">${ic('sobe')}${dTotal} a mais</span>` : `<span class="tendencia tendencia--igual">${ic('traco')}igual</span>`}${antes.tem ? ` <span class="pequeno texto-3">que em ${antes.rotulo}</span>` : ''}</p>
    <ul class="lista-gravidades" aria-label="Falhas abertas por gravidade">${SEV4.map(k => `<li>${gravidade(k)}<svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true" focusable="false"><rect class="m-vazio" x="0" y="0" width="100" height="8" rx="1"/><rect class="m-${CL[k]}" x="0" y="0" width="${(total[k] / maxSev * 100).toFixed(1)}" height="8" rx="1"/></svg><span class="valor">${total[k]}</span></li>`).join('')}</ul>
    ${atrasadas ? `<p class="atraso atraso--erro">${ic('relogio')}${plural(atrasadas, 'falha passou do prazo de correção', 'falhas passaram do prazo de correção')}</p>` : ''}
    <p class="minimo texto-3">Soma da última varredura concluída de cada sistema, contando cada tipo de falha uma vez. Falhas do tipo info, falsos positivos e riscos aceitos não entram na conta.</p>
  </div>
  <figure class="grafico-bloco">
    <div class="grafico-cabecalho"><h2 class="grafico-titulo" id="graf-evolucao">Falhas abertas por semana</h2><div class="legenda" aria-hidden="true">${SEV4.map(k => `<span class="legenda-item"><svg class="legenda-amostra" viewBox="0 0 8 8" aria-hidden="true"><rect class="m-${CL[k]}" width="8" height="8" rx="2"/></svg>${ROTULO[k]}</span>`).join('')}</div></div>
    ${graficoSemanas(semanas)}
    <details class="ver-tabela"><summary>${ic('direita', 'icone--14')}Ver em tabela</summary><div class="tabela-envoltorio">${tabelaSemanas}</div></details>
  </figure>
</section>
<section class="secao" aria-labelledby="t-sistemas">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-sistemas">Sistemas <span class="contagem">ordenados por risco</span></h2>${admin ? '<a class="secao-link" href="/sistemas">Gerenciar sistemas</a>' : ''}</div>
  <div class="tabela-envoltorio"><table class="tabela tabela--lista tabela-sistemas">
    <thead><tr><th scope="col">Sistema</th><th scope="col">Última varredura concluída</th>${thContagem}<th scope="col">Em relação à anterior</th><th scope="col">Últimas 5</th></tr></thead>
    <tbody>${ordenadas.map(linhaSistema).join('')}</tbody>
  </table></div>
</section>
<div class="grade-2 secao">
  <section aria-labelledby="t-recentes">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-recentes">Críticas e altas mais recentes</h2></div>
    ${recentes.length ? `<ul class="lista-linhas">${recentes.slice(0, 6).map(itemRecente).join('')}</ul>` : '<p class="pequeno texto-3">Nenhuma falha crítica ou alta nas últimas varreduras.</p>'}
  </section>
  ${blocoRodando(rodando, nomes)}
</div>`, c, { ativo: 'visao' });
}
// ---------- Evolução de um sistema ----------
export function telaEvolucao(c, s, lista) {
  const pontos = evolucaoDoSistema(s.id, lista);
  const topo = cabecalho(`Evolução: ${esc(s.nome)}`, { sobre: migalha('/', 'Visão geral', 'Evolução'), sub: 'Como as falhas abertas mudaram de uma varredura concluída para a outra.', acoes: `<a class="botao botao--secundario" href="/executivo">${ic('imprimir')}Relatório executivo</a>` });
  if (!pontos.length) return layout('Evolução', `${topo}<div class="vazio"><span class="vazio-icone">${ic('painel')}</span><h2 class="vazio-titulo">Nenhuma varredura concluída ainda</h2><p class="vazio-texto">A evolução aparece depois da primeira varredura concluída deste sistema.</p><div class="acoes"><a class="botao botao--primario" href="/varreduras?sistema=${encodeURIComponent(s.id)}">${ic('play')}Nova varredura</a></div></div>`, c, { ativo: 'visao' });
  const ult = pontos.at(-1); const prim = pontos[0];
  const corrigidas = pontos.flatMap(p => p.corrigidas.filter(x => SEV4.includes(x.sev))).reverse();
  const tempo = media(corrigidas.map(x => x.dias));
  const recentes = pontos.slice(-12);
  const barras = recentes.map((p, i) => ({ rotulo: i === recentes.length - 1 ? 'última' : diaMes(p.v.inicio), n: p.n, tem: true }));
  const d = soma4(ult.n) - soma4(prim.n);
  const kpi = (rotulo, valor, sub = '') => `<div class="kpi"><dt>${rotulo}</dt><dd><span class="kpi-valor">${valor}</span>${sub ? `<span class="kpi-sub">${sub}</span>` : ''}</dd></div>`;
  const linhas = [...pontos].reverse().map(p => `<tr><th scope="row"><a href="/varreduras/${p.v.id}">${dataCompleta(p.v.inicio)}</a></th>${SEV4.map(k => `<td class="num">${p.n[k]}</td>`).join('')}<td class="num forte">${soma4(p.n)}</td><td class="num">${p.v === prim.v ? '<span class="texto-3">—</span>' : p.novas}</td><td class="num">${p.v === prim.v ? '<span class="texto-3">—</span>' : p.corrigidas.length}</td><td class="num${p.atrasadas ? ' texto-erro' : ''}">${p.atrasadas}</td></tr>`).join('');
  return layout('Evolução', `${topo}
<dl class="kpis">
  ${(nt => kpi('Nota', seloNota(nt, true), esc(nt.motivo)))(notaDe(ult.v))}
  ${kpi('Abertas agora', soma4(ult.n), resumoContagem(ult.n))}
  ${kpi('Desde a primeira varredura', pontos.length > 1 ? (d < 0 ? `${-d} a menos` : d > 0 ? `${d} a mais` : 'igual') : '—', pontos.length > 1 ? `eram ${soma4(prim.n)} em ${diaMes(prim.v.inicio)}` : 'só uma varredura até agora')}
  ${kpi('Corrigidas', corrigidas.length, tempo != null ? `em média ${plural(tempo, 'dia', 'dias')} para corrigir` : 'nenhuma ainda')}
  ${kpi('Fora do prazo', foraDoPrazo(ult.v), 'na última varredura')}
</dl>
<figure class="grafico-bloco secao">
  <div class="grafico-cabecalho"><h2 class="grafico-titulo" id="graf-evolucao">Falhas abertas por varredura${recentes.length < pontos.length ? ' (últimas 12)' : ''}</h2><div class="legenda" aria-hidden="true">${SEV4.map(k => `<span class="legenda-item"><svg class="legenda-amostra" viewBox="0 0 8 8" aria-hidden="true"><rect class="m-${CL[k]}" width="8" height="8" rx="2"/></svg>${ROTULO[k]}</span>`).join('')}</div></div>
  ${graficoSemanas(barras)}
</figure>
<section class="secao" aria-labelledby="t-historico">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-historico">Varredura por varredura</h2></div>
  <div class="tabela-envoltorio"><table class="tabela tabela--densa"><thead><tr><th scope="col">Varredura</th>${SEV4.map(k => `<th scope="col" class="num">${ROTULO[k]}</th>`).join('')}<th scope="col" class="num">Abertas</th><th scope="col" class="num">Novas</th><th scope="col" class="num">Corrigidas</th><th scope="col" class="num">Fora do prazo</th></tr></thead><tbody>${linhas}</tbody></table></div>
  <p class="minimo texto-3">Cada tipo de falha conta uma vez. Corrigida é a falha que estava na varredura anterior e não apareceu mais. Falso positivo, risco aceito e info não entram na conta.</p>
</section>
${corrigidas.length ? `<section class="secao" aria-labelledby="t-corrigidas">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-corrigidas">Corrigidas <span class="contagem">${corrigidas.length}</span></h2></div>
  <ul class="lista-linhas">${corrigidas.slice(0, 20).map(x => `<li><div class="linha-item">${gravidade(x.sev)}<span class="linha-item-titulo">${esc(x.titulo)}</span><span class="linha-item-lado">${diaMes(x.em)}</span><span class="linha-item-sub">aberta em ${diaMes(x.desde)}, corrigida em ${plural(x.dias, 'dia', 'dias')}</span></div></li>`).join('')}</ul>
</section>` : ''}`, c, { ativo: 'visao' });
}

// ---------- Relatório executivo (para imprimir ou salvar em PDF) ----------
export const PERIODOS = [30, 90, 365];
export function telaExecutivo(c, r) {
  const dataCurta = iso => fmt(iso, { day: '2-digit', month: '2-digit', year: 'numeric' });
  const total = soma4(r.n); const antes = r.nBase && soma4(r.nBase);
  const rotuloPeriodo = d => d === 365 ? '12 meses' : `${d} dias`;
  const doc = `<div class="folha-cabecalho"><span class="marca">${MARCA}<span class="marca-nome">sonda</span></span><span>Relatório executivo · ${dataCurta(new Date().toISOString())}</span></div>`;
  const variacao = x => !x.nBase ? '<span class="doc-fraco">sem dado antes</span>' : (d => d < 0 ? `${-d} a menos` : d > 0 ? `<strong>${d} a mais</strong>` : 'igual')(soma4(x.n) - soma4(x.nBase));
  const ordenados = [...r.com].sort((a, b) => SEV4.reduce((t, k, i) => t + (b.n[k] - a.n[k]) * 1000 ** (3 - i), 0));
  const tabela = `<table class="doc-tabela"><thead><tr><th scope="col">Sistema</th><th scope="col" class="num">Nota</th>${SEV4.map(k => `<th scope="col" class="num">${ROTULO[k]}</th>`).join('')}<th scope="col" class="num">Em relação ao início</th><th scope="col" class="num">Corrigidas</th><th scope="col" class="num">Tempo médio</th><th scope="col" class="num">Fora do prazo</th><th scope="col" class="num">Última varredura</th></tr></thead>
<tbody>${ordenados.map(x => `<tr><th scope="row">${esc(x.s.nome)}</th><td class="num">${seloNota(notaDe(x.ult))}</td>${SEV4.map(k => `<td class="num">${x.n[k] || '<span class="doc-fraco">0</span>'}</td>`).join('')}<td class="num">${variacao(x)}</td><td class="num">${x.corrigidas.length}</td><td class="num">${x.t.media != null ? plural(x.t.media, 'dia', 'dias') : '<span class="doc-fraco">—</span>'}</td><td class="num">${x.atrasadas ? `<strong>${x.atrasadas}</strong>` : '0'}</td><td class="num">${dataCurta(x.ult.inicio)}${x.diasSemTeste > 30 ? ' <span class="doc-fraco">(antiga)</span>' : ''}</td></tr>`).join('')}</tbody></table>`;
  const semDados = r.itens.filter(x => x.semDados);
  const atencao = r.pontos.flatMap(p => p.itens.map(i => ({ ...i, sistema: p.sistema }))).sort((a, b) => b.dias - a.dias);
  return `${cabecaHtml('Relatório executivo')}
<body>
<div class="documento">
  <div class="documento-barra"><a class="botao botao--fantasma botao--pequeno" href="/">${ic('esquerda')}Voltar</a><span class="periodos">Período: ${PERIODOS.map(d => d === r.dias ? `<strong>${rotuloPeriodo(d)}</strong>` : `<a href="/executivo?dias=${d}">${rotuloPeriodo(d)}</a>`).join(' · ')}</span><span>Ctrl+P (ou ⌘P) e “Salvar como PDF”.</span></div>
  <section class="folha">
<table class="folha-moldura" role="presentation"><thead><tr><td>${doc}</td></tr></thead><tbody><tr><td>
<p class="doc-rotulo">Relatório executivo de segurança${preferencias.empresa ? ` · ${esc(preferencias.empresa)}` : ''}</p>
<h1 class="doc-titulo">Situação dos sistemas</h1>
<p class="doc-endereco">Últimos ${rotuloPeriodo(r.dias)} · ${dataCurta(r.inicio)} a ${dataCurta(new Date().toISOString())}</p>
<dl class="doc-meta">
  ${r.com.length ? (() => { const cont = {}; for (const x of r.com) { const l = notaDe(x.ult).letra; cont[l] = (cont[l] || 0) + 1; } return `<div><dt>Notas</dt><dd>${LETRAS.filter(l => cont[l]).map(l => `${cont[l]} ${l}`).join(' · ')}</dd></div>`; })() : ''}
  <div><dt>Sistemas acompanhados</dt><dd>${r.com.length}${semDados.length ? ` <span class="doc-fraco">(+${semDados.length} sem varredura)</span>` : ''}</dd></div>
  <div><dt>Varreduras no período</dt><dd>${r.varreduras}</dd></div>
  <div><dt>Falhas corrigidas</dt><dd>${r.corrigidas}</dd></div>
  <div><dt>Tempo médio de correção</dt><dd>${r.tempoMedio != null ? plural(r.tempoMedio, 'dia', 'dias') : '—'}${r.t.n ? ` <span class="doc-fraco">(${Math.round(r.t.noPrazo / r.t.n * 100)}% no prazo)</span>` : ''}</dd></div>
</dl>
${!r.com.length ? '<p class="doc-nota">Nenhum sistema tem varredura concluída ainda.</p>' : `
<h2 class="doc-secao-titulo">Falhas abertas hoje</h2>
<div class="doc-contagens doc-contagens--4">${SEV4.map(k => `<div class="doc-contagem doc-contagem--${CL[k]}"><span class="doc-contagem-rotulo">${nivel(k)}${PLURAL[k]}</span><span class="doc-contagem-num">${r.n[k]}</span></div>`).join('')}</div>
<p class="doc-risco${r.n['crítica'] + r.n['alta'] ? '' : ' doc-risco--ok'}"><strong>${plural(total, 'falha aberta', 'falhas abertas')}</strong>${r.nBase ? `, ${antes > total ? `${antes - total} a menos que` : antes < total ? `${total - antes} a mais que` : 'o mesmo número que'} no começo do período (${antes})` : ''}. ${r.n['crítica'] + r.n['alta'] ? `${plural(r.n['crítica'] + r.n['alta'], 'é crítica ou alta', 'são críticas ou altas')} e deve${r.n['crítica'] + r.n['alta'] > 1 ? 'm' : ''} ser corrigida${r.n['crítica'] + r.n['alta'] > 1 ? 's' : ''} primeiro.` : 'Nenhuma crítica ou alta.'} No período: ${plural(r.novas, 'falha nova', 'falhas novas')}, ${plural(r.corrigidas, 'corrigida', 'corrigidas')}, ${plural(r.atrasadas, 'fora do prazo', 'fora do prazo')} hoje.</p>
<h2 class="doc-secao-titulo">Por sistema</h2>
${tabela}
${r.t.n ? `<h2 class="doc-secao-titulo">Tempo de correção</h2>
<table class="doc-tabela"><thead><tr><th scope="col">Gravidade</th><th scope="col" class="num">Prazo</th><th scope="col" class="num">Tempo médio</th></tr></thead>
<tbody>${SEV4.filter(k => r.t.porSev[k] != null).map(k => `<tr><th scope="row">${gravidade(k)}</th><td class="num">${preferencias.prazos?.[k] ? plural(preferencias.prazos[k], 'dia', 'dias') : '—'}</td><td class="num">${r.t.porSev[k] > (preferencias.prazos?.[k] ?? Infinity) ? `<strong>${plural(r.t.porSev[k], 'dia', 'dias')}</strong>` : plural(r.t.porSev[k], 'dia', 'dias')}</td></tr>`).join('')}</tbody></table>
<h3 class="doc-subtitulo">Por responsável</h3>
<table class="doc-tabela"><thead><tr><th scope="col">Responsável</th><th scope="col" class="num">Corrigidas</th><th scope="col" class="num">Tempo médio</th><th scope="col" class="num">Mais lenta</th><th scope="col" class="num">No prazo</th><th scope="col" class="num">Fora do prazo hoje</th></tr></thead>
<tbody>${r.responsaveis.map(g => `<tr><th scope="row">${g.nome ? esc(g.nome) : '<span class="doc-fraco">Sem responsável</span>'}<span class="doc-fraco doc-sistemas">${g.sistemas.map(esc).join(', ')}</span></th><td class="num">${g.t.n}</td><td class="num">${g.t.media != null ? plural(g.t.media, 'dia', 'dias') : '<span class="doc-fraco">—</span>'}</td><td class="num">${g.t.maior != null ? plural(g.t.maior, 'dia', 'dias') : '<span class="doc-fraco">—</span>'}</td><td class="num">${g.t.n ? (p => p < 80 ? `<strong>${p}%</strong>` : p + '%')(Math.round(g.t.noPrazo / g.t.n * 100)) : '<span class="doc-fraco">—</span>'}</td><td class="num">${g.atrasadas ? `<strong>${g.atrasadas}</strong>` : '0'}</td></tr>`).join('')}</tbody></table>` : ''}
<h2 class="doc-secao-titulo">OWASP Top 10 em todos os sistemas</h2>
${(() => {
  const mapas = r.com.map(x => ({ x, m: mapaConformidade(x.ult) }));
  const linhas = Object.entries(OWASP).map(([k, o]) => {
    const afetados = mapas.filter(({ m }) => m.owasp.find(c => c.k === k).fal.length);
    const fal = afetados.flatMap(({ m }) => m.owasp.find(c => c.k === k).fal);
    return `<tr><th scope="row"><span class="doc-codigo">${k}</span> ${esc(o.nome)}</th><td class="num">${afetados.length ? `<strong>${afetados.length}</strong>` : '<span class="doc-fraco">0</span>'}</td><td>${afetados.length ? `${gravidade(piorDe(fal))} ${afetados.map(({ x }) => esc(x.s.nome)).join(', ')}` : `<span class="doc-fraco">${o.alcance === 'fora' ? 'fora do alcance da varredura' : 'nada encontrado'}</span>`}</td></tr>`;
  }).join('');
  const dados = mapas.filter(({ m }) => m.dados.length);
  return `<table class="doc-tabela doc-tabela--normas"><thead><tr><th scope="col">Categoria</th><th scope="col" class="num">Sistemas</th><th scope="col">Quais (pior gravidade)</th></tr></thead><tbody>${linhas}</tbody></table>
<p class="doc-nota"><strong>LGPD:</strong> ${dados.length ? `${plural(dados.length, 'sistema tem', 'sistemas têm')} falha aberta que pode expor dados pessoais (art. 46): ${dados.map(({ x, m }) => `${esc(x.s.nome)} (${m.dados.length})`).join(', ')}.` : 'nenhum sistema com falha aberta que exponha dados pessoais.'} O mapa de cada varredura, com PCI DSS, fica no relatório dela.</p>`;
})()}
${atencao.length ? `<h2 class="doc-secao-titulo">Pontos de atenção: fora do prazo de correção</h2>
<ol class="doc-top5">${atencao.slice(0, 10).map(i => `<li>${gravidade(i.sev.toLowerCase())}<p><strong>${esc(i.titulo)}</strong> em ${esc(i.sistema)}: atrasada há ${plural(i.dias, 'dia', 'dias')}.</p></li>`).join('')}</ol>${atencao.length > 10 ? `<p class="doc-nota">E mais ${atencao.length - 10}.</p>` : ''}` : ''}
${r.com.some(x => x.diasSemTeste > 30) ? `<p class="doc-nota"><strong>Sem teste há mais de 30 dias:</strong> ${r.com.filter(x => x.diasSemTeste > 30).map(x => esc(x.s.nome)).join(', ')}. Os números desses sistemas podem estar desatualizados.</p>` : ''}`}
<h2 class="doc-secao-titulo">Como ler</h2>
<p class="doc-nota">Números da última varredura concluída de cada sistema, contando cada tipo de falha uma vez. Corrigida é a falha que estava numa varredura e não apareceu mais na seguinte; o tempo de correção vai da primeira vez que ela apareceu até a varredura em que sumiu. Falso positivo, risco aceito e informativas não entram na conta. Nota: A sem falha aberta, B só baixas, C alguma média, D alguma alta, F alguma crítica; falha fora do prazo derruba uma letra (D vira E). Prazos de correção: ${SEV4.map(k => `${MINUSC[k][1]} ${plural(preferencias.prazos?.[k] || 0, 'dia', 'dias')}`).join(', ')}.</p>
</td></tr></tbody></table>
<div class="folha-tela-rodape"><span>Sonda · Relatório executivo de segurança</span><span></span></div>
</section>
</div>
</body>
</html>`;
}

function barraFase(v) {
  const f = lerFase(v.fase);
  return f.total ? `<div class="progresso mt-2" role="progressbar" aria-label="${esc(f.nome)}" aria-valuemin="0" aria-valuemax="${f.total}" aria-valuenow="${f.feito}"><span class="progresso-barra ${w5(f.feito / f.total * 100)}"></span></div>`
    : `<div class="progresso progresso--indeterminado mt-2" role="progressbar" aria-label="${esc(f.nome)}"><span class="progresso-barra"></span></div>`;
}
function blocoRodando(rodando, nomes) {
  return `<section aria-labelledby="t-rodando">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-rodando">Rodando agora <span class="contagem">${rodando.length} de ${config.maxSimultaneas}</span></h2><a class="secao-link" href="/varreduras">Ver varreduras</a></div>
    ${rodando.length ? `<ul class="lista-linhas">${rodando.map(v => `<li><a class="linha-item" href="/varreduras/${v.id}"><span class="pulso" aria-hidden="true"></span><span class="linha-item-titulo">${esc(v.sistema)}</span><span class="linha-item-lado">${relativa(v.inicio)}</span><span class="linha-item-sub">${esc(detalheSituacao(v))} · por ${esc(nomes[v.usuarioId] || '—')}${barraFase(v)}</span></a></li>`).join('')}</ul>`
    : '<p class="pequeno texto-3">Nenhuma varredura rodando.</p>'}
  </section>`;
}

// ---------- 05 Varreduras ----------
export function telaVarreduras(c, { lista, sistemas, nomes, filtro = {}, form = {} }) {
  const admin = c.u.papel === 'admin';
  const rodando = lista.filter(v => v.situacao === 'rodando');
  const doSistema = filtro.sistema ? lista.filter(v => v.sistemaId === filtro.sistema) : lista;
  const mostradas = filtro.situacao ? doSistema.filter(v => v.situacao === filtro.situacao) : doSistema;
  const link = (q) => { const p = new URLSearchParams(Object.entries({ ...filtro, ...q }).filter(([, x]) => x)); return '/varreduras' + (p.size ? '?' + p : ''); };
  const filtroLink = (href, texto, atual, n) => `<a class="filtro" href="${esc(href)}"${atual ? ' aria-current="true"' : ''}>${texto}${n != null ? ` <span class="contagem">${n}</span>` : ''}</a>`;
  const nomesSistemas = new Map(lista.map(v => [v.sistemaId, v.sistema]));
  for (const s of sistemas) nomesSistemas.set(s.id, s.nome);
  const sisComVarredura = [...nomesSistemas].filter(([id]) => lista.some(v => v.sistemaId === id));
  const filtros = lista.length ? `<nav class="filtros" aria-label="Filtrar histórico">
  <div class="filtro-grupo"><span class="filtro-grupo-rotulo">Sistema</span>${filtroLink(link({ sistema: '' }), 'Todos', !filtro.sistema, lista.length)}${sisComVarredura.map(([id, nome]) => filtroLink(link({ sistema: id }), esc(nome), filtro.sistema === id, lista.filter(v => v.sistemaId === id).length)).join('')}</div>
  <div class="filtro-grupo"><span class="filtro-grupo-rotulo">Situação</span>${filtroLink(link({ situacao: '' }), 'Todas', !filtro.situacao)}${Object.keys(SITUACOES).map(k => [k, doSistema.filter(v => v.situacao === k).length]).filter(([, n]) => n).map(([k, n]) => filtroLink(link({ situacao: k }), SITUACOES[k][0], filtro.situacao === k, n)).join('')}</div>
</nav>` : '';
  const linha = v => {
    const n = contagem(abertos(v)); const semNumeros = v.situacao === 'falhou';
    return `<tr>
  <td class="celula-topo"><div class="celula-principal"><div class="celula-linha"><a href="/varreduras/${v.id}">${esc(v.sistema || semProtocolo(v.alvo))}</a>${loginOk(v) ? seloLogado : ''}</div><span class="endereco">${esc(semProtocolo(v.alvo))}</span></div></td>
  <td data-rotulo="Por">${esc(nomes[v.usuarioId] || '—')}</td>
  <td data-rotulo="Início">${quando(v.inicio)}</td>
  <td data-rotulo="Situação">${comSituacao(v)}</td>
  ${celulasContagem(n, semNumeros)}
</tr>`;
  };
  const LIMITE = 200;
  const historico = lista.length ? `<section class="secao" aria-labelledby="t-hist">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-hist">Histórico <span class="contagem">${lista.length}</span></h2></div>
  ${filtros}
  ${mostradas.length ? `<div class="tabela-envoltorio"><table class="tabela tabela--lista">
    <caption class="visualmente-oculto">Histórico de varreduras, da mais recente para a mais antiga</caption>
    <thead><tr><th scope="col">Sistema</th><th scope="col">Por</th><th scope="col">Início</th><th scope="col">Situação</th>${thContagem}</tr></thead>
    <tbody>${mostradas.slice(0, LIMITE).map(linha).join('')}</tbody>
  </table></div>
  <div class="paginacao"><span>Mostrando ${Math.min(LIMITE, mostradas.length)} de ${mostradas.length}</span><span></span></div>` : '<p class="pequeno texto-3">Nenhuma varredura com esse filtro.</p>'}
</section>` : '';

  if (!sistemas.length) {
    return layout('Varreduras', `${cabecalho('Varreduras')}${avisos(c)}<div class="vazio"><span class="vazio-icone">${ic('sistemas')}</span>
<h2 class="vazio-titulo">${admin ? 'Cadastre os sistemas da empresa para começar' : 'Nenhum sistema liberado ainda'}</h2>
<p class="vazio-texto">A Sonda só testa endereços que um administrador cadastrou. Cada sistema define até onde a varredura pode ir, e se ela entra logada.</p>
${admin ? `<div class="acoes"><a class="botao botao--primario" href="/sistemas/novo">${ic('mais')}Cadastrar sistema</a></div>` : '<p class="vazio-texto">Peça a um administrador para cadastrar os sistemas que você vai testar.</p>'}</div>${historico}`, c, { ativo: 'varreduras' });
  }
  const escolhido = form.sistema || filtro.sistema;
  return layout('Varreduras', `${cabecalho('Varreduras')}${avisos(c)}
<section class="painel mb-6" aria-labelledby="t-nova">
  <form class="painel-corpo formulario formulario--compacto" method="post" action="/varreduras">${campoCsrf(c)}
    <h2 class="secao-titulo" id="t-nova">Nova varredura</h2>
    <div class="formulario-linha">
      <div class="campo"><label class="campo-rotulo" for="sistema">Sistema</label>
        <span class="selecao"><select class="entrada" id="sistema" name="sistema" required>${sistemas.map(s => `<option value="${s.id}"${s.id === escolhido ? ' selected' : ''}>${esc(s.nome)} — ${esc(semProtocolo(s.url))}${s.login ? ' — login automático' : ''}</option>`).join('')}</select>${ic('baixo')}</span></div>
      <div class="campo"><label class="campo-rotulo" for="caminho"><span>Começar em ${opcional}</span></label>
        <input class="entrada entrada--mono" id="caminho" name="caminho" type="text" maxlength="300" placeholder="/cadastro/clientes" spellcheck="false" autocapitalize="none" aria-describedby="caminho-dica" value="${esc(form.caminho)}"></div>
      <button class="botao botao--primario" type="submit">${ic('play')}Iniciar varredura</button>
    </div>
    <p class="campo-dica" id="caminho-dica">Caminho dentro do sistema escolhido. Vazio: começa pelo endereço cadastrado. A varredura nunca sai do endereço do sistema.</p>
    <fieldset class="perfis"><legend class="campo-rotulo">Perfil</legend>
      <div class="perfis-opcoes">${[['', 'Do sistema', 'O perfil escolhido no cadastro do sistema (Padrão, se nenhum).'], ...Object.entries(PERFIS).map(([k, p]) => [k, p.nome, p.descricao])].map(([k, nome, desc]) => `<label class="perfil-opcao"><input type="radio" name="perfil" value="${k}"${(form.perfil || '') === k ? ' checked' : ''}><span class="perfil-opcao-nome">${nome}</span><span class="perfil-opcao-desc">${desc}</span></label>`).join('')}</div>
    </fieldset>
    <details class="opcoes-avancadas"><summary>${ic('direita', 'icone--14')}Opções avançadas</summary>
      <div class="opcoes-avancadas-corpo">
        ${campo('cabecalhos', 'Cabeçalhos extras', '<textarea class="entrada entrada--mono" name="cabecalhos" rows="3" spellcheck="false" placeholder="Cookie: sessao=…&#10;Authorization: Bearer …" aria-describedby="cabecalhos-dica"></textarea>', { dica: 'Um por linha, em vez do login automático: cole o Cookie ou Authorization de uma sessão aberta. Não fica salvo.', opc: true })}
        ${campo('max-paginas', 'Máximo de páginas', '<input class="entrada num" name="max" type="number" min="1" max="500" value="80">', { dica: 'Vale para os perfis Padrão e Só configuração. Os outros têm o seu.' })}
        <div class="largura-total"><label class="caixa-selecao"><input type="checkbox" name="post" value="1" aria-describedby="post-aviso"><span class="caixa-selecao-texto">Testar formulários POST</span>
          <span class="aviso-campo" id="post-aviso">${ic('aviso')}Pode criar registros no sistema e pedir a recuperação de senha do usuário de teste: prefira homologação.</span></label></div>
        <div class="largura-total"><label class="caixa-selecao"><input type="checkbox" name="forca" value="1" aria-describedby="forca-aviso"><span class="caixa-selecao-texto">Testar limite de tentativas de login</span>
          <span class="aviso-campo" id="forca-aviso">${ic('aviso')}Erra a senha 6 vezes com um usuário inexistente (não bloqueia conta real). Só com login configurado.</span></label></div>
      </div>
    </details>
  </form>
  <div class="painel-rodape">Até ${config.maxSimultaneas} varreduras rodam ao mesmo tempo. Agora: <strong class="num">${rodando.length} rodando</strong>${rodando.length ? ` (${rodando.map(v => esc(v.sistema)).join(', ')})` : ''}.</div>
</section>
${historico || `<div class="vazio"><span class="vazio-icone">${ic('varredura')}</span><h2 class="vazio-titulo">Nenhuma varredura ainda</h2><p class="vazio-texto">Escolha um sistema acima e clique em Iniciar varredura. O relatório aparece aqui quando terminar.</p></div>`}`, c, { ativo: 'varreduras' });
}

// ---------- 06 Andamento ----------
const ETAPAS = ['Fazendo login', 'Verificando HTTPS', 'Rastreando páginas', 'Procurando arquivos expostos', 'Testando parâmetros', 'Rodando templates do Nuclei', 'Finalizando'];
function telaAndamento(c, v, quem) {
  const f = lerFase(v.fase);
  const atual = ETAPAS.indexOf(f.nome);
  const etapas = ETAPAS.filter(e => e !== 'Fazendo login' || v.logado).map(e => {
    const i = ETAPAS.indexOf(e);
    const estado = atual < 0 ? 'pendente' : i < atual ? 'feita' : i === atual ? 'atual' : 'pendente';
    const marcador = estado === 'feita' ? ic('check') : estado === 'atual'
      ? '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><g class="prumo-movel"><path class="prumo-fio" d="M12 0v9"/><path class="prumo-peso" d="M7.6 9.2h8.8a.6.6 0 0 1 .5.92l-4.4 7.1a.6.6 0 0 1-1 0l-4.4-7.1a.6.6 0 0 1 .5-.92z"/></g></svg>' : '';
    const detalhe = estado === 'atual' && f.detalhe ? `<span class="etapa-detalhe">${esc(f.nome === 'Rastreando páginas' ? plural(+f.detalhe || 0, 'página', 'páginas') : f.detalhe)}</span>` : '';
    return `<li class="etapa etapa--${estado}"${estado === 'atual' ? ' aria-current="step"' : ''}><span class="etapa-marcador">${marcador}</span><div class="etapa-texto"><span class="etapa-nome">${e}<span class="visualmente-oculto"> (${{ feita: 'concluída', atual: 'em andamento', pendente: 'a fazer' }[estado]})</span></span>${detalhe}${estado === 'atual' ? barraFase(v).replace(' mt-2', '') : ''}</div></li>`;
  }).join('');
  const grupos = agrupar(v.achados);
  const paginas = f.nome === 'Rastreando páginas' ? +f.detalhe || 0 : null;
  const contadores = [
    paginas != null && [paginas, 'Páginas encontradas'],
    f.total != null && [`${f.feito}<small> de ${f.total}</small>`, 'Parâmetros testados'],
    [grupos.length, 'Falhas até agora'],
  ].filter(Boolean);
  const recentes = [...v.achados].reverse(); const vistos = new Set();
  const lista = recentes.filter(a => !vistos.has(a.id) && vistos.add(a.id)).map((a, i) => {
    const info = infoDe(a); const qtd = v.achados.filter(x => x.id === a.id).length;
    return `<li class="falha-ao-vivo${i === 0 ? ' falha-ao-vivo--nova' : ''}">${gravidade(info.sev)}<span class="linha-item-titulo">${esc(info.titulo)}</span><span class="linha-item-sub mono">${esc(a.url)}${qtd > 1 ? ` e mais ${qtd - 1}` : ''}</span></li>`;
  }).join('');
  const podeCancelar = v.usuarioId === c.u.id || c.u.papel === 'admin';
  return layout(`Varredura ${v.sistema || v.alvo}`, `${cabecalho(`${esc(v.sistema || semProtocolo(v.alvo))} ${selo('rodando')}`, {
    sobre: migalha('/varreduras', 'Varreduras', 'Em andamento'), sub: `<span class="relatorio-endereco">${esc(v.alvo)}</span>`,
    acoes: podeCancelar ? confirmar(c, `/varreduras/${v.id}/cancelar`, `${ic('parar')}Cancelar varredura`, `<strong>Cancelar a varredura de ${esc(v.sistema || v.alvo)}?</strong> As falhas já encontradas ficam no relatório; o resto não será testado.`, 'Sim, cancelar', 'botao botao--perigo') : '',
  })}${avisos(c)}
<p class="atualizacao-viva mb-6" role="status">${ic('atualizar')}Iniciada ${relativa(v.inicio)} por ${esc(quem)} (${dataCompleta(v.inicio)}). Esta página se atualiza sozinha a cada 4 segundos.</p>
<div class="andamento">
  <section aria-labelledby="t-etapas"><h2 class="secao-titulo mb-4" id="t-etapas">Etapas</h2><ol class="etapas">${etapas}</ol></section>
  <section aria-labelledby="t-ao-vivo">
    <div class="contadores">${contadores.map(([n, r]) => `<div class="contador"><span class="contador-valor">${n}</span><span class="contador-rotulo">${r}</span></div>`).join('')}</div>
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-ao-vivo">Falhas encontradas até agora</h2><span class="minimo texto-3">mais recentes primeiro</span></div>
    ${lista ? `<ul class="lista-linhas ao-vivo-lista" aria-live="polite">${lista}</ul>` : '<p class="pequeno texto-3">Nenhuma ainda.</p>'}
    <p class="minimo texto-3 mt-4">O relatório completo, com risco, correção e evidência de cada falha, fica pronto quando a varredura terminar.</p>
  </section>
</div>`, c, { ativo: 'varreduras', refresh: 4 });
}

// ---------- 07 Relatório · 08 Impressão ----------
function localHtml(a, rotuloEvidencia = true) {
  if (a.apagado) return '<p class="minimo texto-3">Endereço e evidência apagados pelo prazo de guarda.</p>';
  const l = lerLocal(a.url);
  return `<div class="local-alvo">${l.metodo ? `<span class="metodo">${esc(l.metodo)}</span>` : ''}<span>${esc(l.url)}</span>${l.param ? `<span class="parametro">parâmetro <code>"${esc(l.param)}"</code></span>` : ''}</div>${a.evidencia ? `<pre class="evidencia">${rotuloEvidencia ? '<span class="evidencia-rotulo">Evidência</span>\n' : ''}${esc(a.evidencia)}</pre>` : ''}`;
}
const MOSTRAR = 3;
// x: { c, v, trat, nova, desde, prazo, aberta }: tudo da gestão de falhas (sem x, só o conteúdo).
// Testar de novo só esta falha, depois de corrigir.
function retesteHtml(g, x) {
  const r = x.reteste;
  const resultado = !r ? '' : r.erro ? `<p class="reteste reteste--erro">${ic('alerta', 'icone--14')}Teste de novo em ${dataCompleta(r.em)} não terminou: ${esc(r.erro)}</p>`
    : r.continua ? `<p class="reteste reteste--continua">${ic('aviso', 'icone--14')}Testada de novo em ${dataCompleta(r.em)} por ${esc(r.nome)}: <strong>continua</strong> (${plural(r.locais, 'local', 'locais')}).</p>`
    : `<p class="reteste reteste--ok">${ic('ok', 'icone--14')}Testada de novo em ${dataCompleta(r.em)} por ${esc(r.nome)}: <strong>não apareceu mais</strong>. A próxima varredura completa confirma.</p>`;
  const botao = x.retestar && x.aberta ? `<form class="nao-imprimir" method="post" action="/varreduras/${x.v.id}/retestar">${campoCsrf(x.c)}<input type="hidden" name="falha" value="${esc(g.id)}"><button class="botao botao--secundario botao--pequeno" type="submit">${ic('atualizar')}Testar de novo só esta falha</button></form>` : '';
  return resultado || botao ? `<div class="reteste-bloco">${resultado}${botao}</div>` : '';
}
// Chamado no Jira, GLPI ou Azure DevOps: o link do que já foi aberto, ou o botão para abrir.
export const NOMES_CHAMADO = { jira: 'Jira', glpi: 'GLPI', azure: 'Azure DevOps' };
function chamadoHtml(g, x) {
  const ch = x.trat?.chamado;
  if (ch) return `<p class="chamado-aberto">${ic('chamado', 'icone--14')}Chamado ${ch.url ? `<a href="${esc(ch.url)}" target="_blank" rel="noopener noreferrer">${esc(ch.chave)}</a>` : esc(ch.chave)} no ${NOMES_CHAMADO[ch.tipo] || 'sistema de chamados'}</p>`;
  const tipo = preferencias.chamados?.tipo;
  if (!tipo || !x.retestar || !x.aberta) return '';
  return `<form class="chamado-form nao-imprimir" method="post" action="/varreduras/${x.v.id}/chamado">${campoCsrf(x.c)}<input type="hidden" name="falha" value="${esc(g.id)}"><button class="botao botao--secundario botao--pequeno" type="submit">${ic('chamado')}Abrir chamado no ${NOMES_CHAMADO[tipo]}</button><span class="campo-dica">Leva o risco, a correção e os locais. A falha fica Em correção, com o número do chamado.</span></form>`;
}
function tratamentoHtml(g, x) {
  const { c, v, trat } = x; const admin = c.u.papel === 'admin';
  const atual = trat?.estado || 'aberta';
  const opcoes = Object.entries(ESTADOS).filter(([k]) => k !== 'risco_aceito' || admin || atual === k)
    .map(([k, t]) => `<option value="${k}"${k === atual ? ' selected' : ''}>${t}</option>`).join('');
  const linhaPrazo = x.desde ? `<p class="prazo${x.aberta && x.prazo && x.prazo.dias < 0 ? ' prazo--vencido' : ''}">Encontrada pela primeira vez em ${diaMes(x.desde)}${x.prazo && x.aberta ? ` · prazo para corrigir: ${fmt(x.prazo.vence, { day: '2-digit', month: '2-digit', year: 'numeric' })} (${textoPrazo(x.prazo)})` : ''}</p>` : '';
  const id = ancora(g.id);
  return `<div class="falha-secao falha-tratamento"><h4 class="falha-secao-titulo">Tratamento</h4>${linhaPrazo}
  ${trat ? `<p class="tratamento-atual">${seloEstado(trat)} por ${esc(trat.nome || trat.por)} em ${dataCompleta(trat.em)}${trat.nota ? ` · <span class="tratamento-nota">${esc(trat.nota)}</span>` : ''}</p>` : ''}
  ${chamadoHtml(g, x)}
  <form class="tratamento-form nao-imprimir" method="post" action="/varreduras/${v.id}/tratar">${campoCsrf(c)}<input type="hidden" name="falha" value="${esc(g.id)}">
    <span class="selecao"><select class="entrada" id="${id}-estado" name="estado" aria-label="Situação de ${esc(g.info.titulo)}">${opcoes}</select>${ic('baixo')}</span>
    <input class="entrada" name="nota" type="text" maxlength="300" placeholder="Motivo ou número do chamado" aria-label="Observação sobre ${esc(g.info.titulo)}" value="${esc(trat?.nota)}">
    <button class="botao botao--secundario botao--pequeno" type="submit">Salvar</button>
  </form>
  <p class="campo-dica nao-imprimir">Vale para este sistema nas próximas varreduras também. Falso positivo e risco aceito pedem o motivo e saem da contagem${admin ? '' : '; risco aceito só um administrador marca'}.</p>${retesteHtml(g, x)}</div>`;
}
// ---------- Mapa de conformidade ----------
const normasGrupo = g => normasDe(g.id, g.info);
const textoNormas = nm => nm ? [`OWASP ${nm.owasp} · ${OWASP[nm.owasp].nome}`, `PCI DSS ${nm.pci.join(', ')}`, ...(nm.dados ? ['LGPD art. 46'] : [])] : [];
const normasHtml = g => { const t = textoNormas(normasGrupo(g)); return t.length ? `<ul class="normas">${t.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="texto-3 pequeno">Sem classificação.</p>'; };
// ---------- CVE e CWE ----------
const linkNvd = id => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
const linkCwe = n => `https://cwe.mitre.org/data/definitions/${Number(n)}.html`;
const externo = 'target="_blank" rel="noopener noreferrer"';
const refsGrupo = g => referenciasDe(g.id, g.info, g.itens.map(a => a.evidencia));
const ORDEM_SEV = { 'crítica': 4, 'alta': 3, 'média': 2, 'baixa': 1, 'info': 0 };
const porGravidade = (a, b) => (ORDEM_SEV[b.sev] ?? -1) - (ORDEM_SEV[a.sev] ?? -1) || (b.cvss || 0) - (a.cvss || 0) || b.id.localeCompare(a.id);
function referenciasHtml(g) {
  const { cves, cwes } = refsGrupo(g);
  if (!cves.length && !cwes.length) return '';
  const lista = cves.length ? `<ul class="cves">${[...cves].sort(porGravidade).map(x => `<li class="cve"><a class="cve-id" href="${linkNvd(x.id)}" ${externo} title="Abrir ${esc(x.id)} na base oficial (NVD)">${esc(x.id)}</a>${x.sev && SEVERIDADES.includes(x.sev) ? gravidade(x.sev) : ''}${x.cvss ? `<span class="cve-cvss" title="Nota CVSS">CVSS ${esc(x.cvss)}</span>` : ''}${x.resumo ? `<span class="cve-resumo">${esc(x.resumo)}</span>` : ''}</li>`).join('')}</ul>` : '';
  const tipos = cwes.length ? `<p class="cwes">Tipo de falha: ${cwes.map(n => `<a href="${linkCwe(n)}" ${externo}><span class="mono">CWE-${n}</span>${CWE_NOMES[n] ? ` · ${esc(CWE_NOMES[n])}` : ''}</a>`).join(', ')}</p>` : '';
  return `<div class="falha-secao"><h4 class="falha-secao-titulo">Referências${cves.length ? ` <span class="contagem">${plural(cves.length, 'CVE', 'CVEs')}</span>` : ''}</h4>${lista}${tipos}</div>`;
}
// Todos os CVEs da varredura, um por linha, como a lista "por CVE" do Nessus.
function cvesDaVarredura(grupos) {
  const m = new Map();
  for (const g of grupos) for (const x of refsGrupo(g).cves) if (!m.has(x.id)) m.set(x.id, { ...x, sev: x.sev || g.info.sev, falha: g.info.titulo, ancora: ancora(g.id) });
  return [...m.values()].sort(porGravidade);
}
function falhaHtml(g, x = null) {
  const locais = g.itens.map(a => `<li class="local">${localHtml(a)}</li>`);
  const mais = locais.length > MOSTRAR ? `<li><details class="mais-locais"><summary>${ic('direita', 'icone--14')}Mostrar mais ${locais.length - MOSTRAR} locais</summary><ul class="locais">${locais.slice(MOSTRAR).join('')}</ul></details></li>` : '';
  const nCves = refsGrupo(g).cves.length;
  const selos = x ? [x.nova && '<span class="selo selo--aviso">nova</span>', seloEstado(x.trat), nCves && `<span class="selo selo--contorno selo-cve">${plural(nCves, 'CVE', 'CVEs')}</span>`,
    x.aberta && x.prazo && x.prazo.dias < 0 && `<span class="selo selo--erro">${ic('relogio')}atrasada</span>`].filter(Boolean).join('') : '';
  const abrir = ['crítica', 'alta'].includes(g.info.sev) && (!x || x.aberta);
  return `<details class="falha"${x ? ` id="${ancora(g.id)}"` : ''}${abrir ? ' open' : ''}>
  <summary>${ic('direita', 'chevron')}${gravidade(g.info.sev)}<span class="falha-titulo">${esc(g.info.titulo)}${selos ? `<span class="falha-selos">${selos}</span>` : ''}</span><span class="falha-locais">${plural(g.itens.length, 'local', 'locais')}</span></summary>
  <div class="falha-corpo">
    <div class="falha-secao"><h4 class="falha-secao-titulo">O risco</h4><p>${esc(g.info.risco)}</p></div>
    <div class="falha-secao"><h4 class="falha-secao-titulo">Como corrigir</h4><p>${esc(g.info.correcao)}</p></div>
    ${referenciasHtml(g)}
    <div class="falha-secao"><h4 class="falha-secao-titulo">Normas</h4>${normasHtml(g)}</div>
    <div class="falha-secao"><h4 class="falha-secao-titulo">Onde</h4><ul class="locais">${locais.slice(0, MOSTRAR).join('')}${mais}</ul></div>
    ${x ? tratamentoHtml(g, x) : ''}
  </div>
</details>`;
}
// Fecha a frase com ponto, para juntar duas mensagens sem embolar.
const frase = t => { const x = String(t || '').trim(); return !x || /[.!?]$/.test(x) ? x : x + '.'; };
function faixaLogin(v, sistema, admin) {
  if (v.sessao) {
    const comum = !v.sessao2 ? '' : v.sessao2.ok ? ` Controle de acesso testado também com o usuário comum: ${esc(frase(v.sessao2.detalhe))}` : ` <strong>O usuário comum não entrou</strong> (${esc(v.sessao2.detalhe)}), então o controle de acesso entre perfis não foi testado.`;
    return v.sessao.ok
      ? `<div class="faixa-login faixa-login--ok" role="status">${ic('ok')}<div><strong>Login automático:</strong> ${esc(frase(v.sessao.detalhe))}${comum}</div></div>`
      : `<div class="faixa-login faixa-login--erro" role="status">${ic('aviso')}<div><strong>Login automático:</strong> ${esc(frase(v.sessao.detalhe))} A varredura seguiu sem login, então a área logada não foi testada.${admin && sistema ? ` <a href="/sistemas#s-${sistema.id}">Testar o login de ${esc(sistema.nome)}</a>` : ''}</div></div>`;
  }
  if (v.logado) return `<div class="faixa-login faixa-login--ok" role="status">${ic('ok')}<div>Varredura feita com os cabeçalhos de sessão colados nas opções avançadas.</div></div>`;
  return `<div class="faixa-login faixa-login--sem">${ic('aviso')}<div>Sem login automático para esta varredura. Só as páginas públicas foram testadas.</div></div>`;
}
const descLogin = (v, sistema) => v.sessao ? (v.sessao.ok ? `Com login${sistema?.login ? ` (${esc(sistema.login.usuario)})` : ''}` : 'Login falhou') : v.logado ? 'Cabeçalhos colados' : 'Sem login';

export function telaRelatorio(c, v, quem, { anterior = null, sistema = null, links = [] } = {}) {
  if (v.situacao === 'rodando') return telaAndamento(c, v, quem);
  const admin = c.u.papel === 'admin';
  const grupos = agrupar(v.achados); const n = contagem(abertos(v)); const pior = piorSev(n);
  const nAnt = anterior && contagem(abertos(anterior));
  const titulo = esc(v.sistema || semProtocolo(v.alvo));
  // Gestão: o prazo só faz sentido na varredura mais recente do sistema (nas antigas, a falha pode já ter sido corrigida).
  const hist = v.sistemaId ? historicoAte(v) : [];
  const maisRecente = ![...todasVarreduras.values()].some(x => x.sistemaId === v.sistemaId && x.situacao === 'concluída' && x.inicio > v.inicio);
  const idsAnt = anterior && new Set(anterior.achados.map(a => a.id));
  const gestao = g => {
    const trat = v.sistemaId ? tratamentoDe(v.sistemaId, g.id) : null; const aberta = !desconsiderada(v.sistemaId, g.id);
    const desde = v.sistemaId ? abertaDesde(hist, v, g.id) : null;
    return { c, v, trat, aberta, nova: !!idsAnt && !idsAnt.has(g.id), desde, prazo: maisRecente && desde ? prazoDe(g.info.sev, desde) : null, retestar: maisRecente && !!v.sistemaId, reteste: v.retestes?.[g.id] };
  };
  const ativos = grupos.filter(g => !desconsiderada(v.sistemaId, g.id));
  const fora = grupos.filter(g => desconsiderada(v.sistemaId, g.id));
  const cves = cvesDaVarredura(ativos);
  const secaoFora =fora.length ? `<section class="grupo-gravidade" aria-labelledby="grupo-desconsideradas"><h3 class="grupo-gravidade-titulo" id="grupo-desconsideradas">Desconsideradas <span class="contagem">${fora.length}</span></h3><p class="secao-descricao mb-4">Marcadas como falso positivo ou risco aceito. Não entram na contagem nem no risco geral. Para voltar a contar, mude a situação para Aberta.</p>${fora.map(g => falhaHtml(g, gestao(g))).join('')}</section>` : '';
  const excluir = admin ? confirmar(c, `/varreduras/${v.id}/excluir`, `${ic('lixo')}Excluir`, '<strong>Excluir este relatório?</strong> Ele some do histórico e da visão geral. A exclusão fica registrada na auditoria e não pode ser desfeita.', 'Excluir relatório', 'botao botao--fantasma') : '';
  const meta = [['Executada por', esc(quem)], ['Início', `${dataCompleta(v.inicio)} <span class="texto-3">${relativa(v.inicio)}</span>`], ['Fim', v.fim ? dataCompleta(v.fim) : '—'],
    ['Duração', v.fim ? duracao(v.inicio, v.fim) : '—'], ['Login', descLogin(v, sistema)], ['Perfil', esc(PERFIS[v.perfil || 'padrao']?.nome || v.perfil)], ['Páginas visitadas', v.paginas ?? '—'], ['Parâmetros testados', v.parametros ?? '—'],
    ['Nuclei', v.usouNuclei === true ? 'Rodou' : v.usouNuclei === false ? 'Não instalado' : '—'],
    ...(v.api ? [['API (Swagger)', esc(v.api.detalhe)]] : []), ...(v.navegador ? [['Navegador', esc(v.navegador.detalhe)]] : [])];
  const deNovo = `<a class="botao botao--secundario botao--pequeno" href="/varreduras${v.sistemaId ? '?sistema=' + encodeURIComponent(v.sistemaId) : ''}">${ic('atualizar')}Iniciar de novo</a>`;
  const iniciarDeNovo = `<span class="alerta-acao">${deNovo}</span>`;
  let estado = '';
  if (v.situacao === 'cancelada') estado = alerta('info', v.motivo === 'horario' || v.motivo === 'manutencao'
    ? `<strong>Varredura parada sozinha</strong>${v.fim ? ` às ${hora(v.fim)}` : ''}: ${v.motivo === 'manutencao' ? 'começou a janela de manutenção do sistema' : 'entrou no horário proibido do sistema'}. O relatório mostra só o que foi testado até ali.`
    : `<strong>Varredura cancelada</strong>${v.fim ? ` às ${hora(v.fim)}` : ''}. O relatório mostra só o que foi testado até ali.`, iniciarDeNovo);
  if (v.situacao === 'interrompida') estado = alerta('aviso', '<strong>Varredura interrompida.</strong> A Sonda reiniciou durante a varredura (atualização ou desligamento do servidor). O relatório mostra o que foi testado até ali.', iniciarDeNovo);
  if (v.enxugada) estado = alerta('info', `<strong>Detalhes apagados em ${fmt(v.enxugada, { day: '2-digit', month: '2-digit', year: 'numeric' })}</strong>, pelo prazo de guarda das Configurações. Ficaram só os tipos de falha e as contagens, que a evolução e as notas usam.`) + estado;
  const cabeca = `<header class="relatorio-cabecalho">
  <div class="relatorio-topo">
    <div class="titulo-bloco"><p class="sobretitulo">${migalha('/varreduras', 'Varreduras', 'Relatório de varredura')}</p><h1 class="titulo-pagina">${titulo}</h1><p class="relatorio-endereco">${esc(v.alvo)}</p></div>
    <div class="acoes nao-imprimir"><a class="botao botao--secundario" href="/varreduras/${v.id}/imprimir">${ic('imprimir')}Versão para imprimir</a><a class="botao botao--secundario" href="/varreduras/${v.id}/conformidade">${ic('escudo')}Mapa de conformidade</a>${v.sistemaId ? `<a class="botao botao--secundario" href="/evolucao/${v.sistemaId}">${ic('sobe')}Evolução do sistema</a>` : ''}<a class="botao botao--secundario" href="/falhas.csv?varredura=${v.id}" download>${ic('baixar')}Planilha</a><a class="botao botao--secundario" href="/varreduras/${v.id}.json" download>${ic('json')}Baixar JSON</a>${excluir}</div>
  </div>
  <dl class="metadados">${meta.map(([k, x]) => `<div class="metadado"><dt>${k}</dt><dd>${x}</dd></div>`).join('')}</dl>
  ${faixaLogin(v, sistema, admin)}
</header>${avisos(c)}${estado}`;
  const vazio = (tipo, icone, t, texto, extra = '') => `<div class="vazio"><span class="vazio-icone vazio-icone--${tipo}">${ic(icone)}</span><h2 class="vazio-titulo">${t}</h2><p class="vazio-texto">${texto}</p>${extra}</div>`;
  let corpo;
  if (v.situacao === 'falhou') {
    corpo = vazio('erro', 'x', 'A varredura falhou', 'Nada, ou quase nada, foi testado. Este relatório não diz nada sobre a segurança do sistema.',
      `${v.erro ? `<pre class="evidencia mt-2"><span class="evidencia-rotulo">Mensagem</span>\n${esc(v.erro)}</pre>` : ''}<ul class="vazio-lista"><li>${ic('check')}Confira se o sistema estava no ar nesse horário.</li><li>${ic('check')}Confira se o servidor da Sonda alcança o endereço do sistema.</li></ul><div class="acoes">${deNovo}</div>`);
  } else if (v.paginas === 0) {
    corpo = vazio('aviso', 'globo', 'Nenhuma página respondeu', 'Confira se o endereço está acessível a partir do servidor da Sonda. Se o sistema usa um certificado da rede interna, marque “Aceitar certificado interno” no cadastro do sistema e rode de novo.');
  } else if (grupos.length && !ativos.length) {
    corpo = vazio('sucesso', 'ok', 'Nenhuma falha aberta', 'Tudo o que a varredura encontrou foi marcado como falso positivo ou risco aceito.') + secaoFora;
  } else if (!grupos.length) {
    corpo = vazio('sucesso', 'ok', 'Nenhuma falha encontrada', `${v.paginas != null ? `As ${plural(v.paginas, 'página', 'páginas')} e os ${plural(v.parametros || 0, 'parâmetro', 'parâmetros')} testados não mostraram falhas conhecidas. ` : ''}Isso vale para o que a varredura alcançou${loginOk(v) ? '.' : ': sem login, a área logada não foi testada.'}`);
  }
  if (corpo) return layout(`Relatório ${v.sistema || v.alvo}`, `${cabeca}${corpo}`, c, { ativo: 'varreduras' });

  const total = ativos.length; let x = 0;
  const distribuicao = SEVERIDADES.filter(k => n[k]).map(k => { const w = n[k] / total * 1000; const r = `<rect class="m-${CL[k]}" x="${x.toFixed(1)}" y="0" width="${Math.max(w - 6, 1).toFixed(1)}" height="8"/>`; x += w; return r; }).join('');
  const regua = `<section class="regua mb-6" aria-label="Resumo por gravidade"><div class="regua-item regua-item--risco"><div class="risco-geral"><span class="risco-rotulo">Risco geral</span><span class="risco-valor risco-valor--${CL[pior]}">${nivel(pior)}${ROTULO[pior]}</span><span class="risco-nota">Definido pela falha mais grave encontrada.</span></div><svg class="distribuicao" viewBox="0 0 1000 8" preserveAspectRatio="none" aria-hidden="true" focusable="false">${distribuicao}</svg></div>${SEVERIDADES.map(k => n[k]
    ? `<a class="regua-item regua-item--${CL[k]}" href="#grupo-${CL[k]}"><span class="regua-rotulo">${nivel(k)}${ROTULO[k]}</span><span class="regua-numero">${n[k]}</span></a>`
    : `<div class="regua-item regua-item--${CL[k]}"><span class="regua-rotulo">${nivel(k)}${ROTULO[k]}</span><span class="regua-numero">0</span></div>`).join('')}</section>`;
  const secoes = SEVERIDADES.filter(k => n[k]).map(k => `<section class="grupo-gravidade" aria-labelledby="grupo-${CL[k]}"><h3 class="grupo-gravidade-titulo" id="grupo-${CL[k]}">${PLURAL[k]} <span class="contagem">${n[k]}</span></h3>${ativos.filter(g => g.info.sev === k).map(g => falhaHtml(g, gestao(g))).join('')}</section>`).join('') + secaoFora;
  // Novas e corrigidas em relação à anterior. Só numa varredura concluída a ausência quer dizer "corrigida".
  const novas = idsAnt ? ativos.filter(g => !idsAnt.has(g.id)).length : 0;
  const idsAgora = new Set(v.achados.map(a => a.id));
  const corrigidas = anterior && v.situacao === 'concluída' ? agrupar(abertos(anterior)).filter(g => !idsAgora.has(g.id)) : [];
  const mudancas = anterior ? `<div><h2 class="lado-titulo">Desde ${diaMes(anterior.inicio)}</h2>
<p class="pequeno">${novas ? `<strong>${plural(novas, 'falha nova', 'falhas novas')}</strong>` : 'Nenhuma falha nova'} · ${corrigidas.length ? `<strong class="texto-sucesso">${plural(corrigidas.length, 'corrigida', 'corrigidas')}</strong>` : 'nenhuma corrigida'}</p>
${corrigidas.length ? `<ul class="lista-corrigidas" aria-label="Corrigidas desde a anterior">${corrigidas.map(g => `<li>${ic('check')}<span>${esc(g.info.titulo)}</span></li>`).join('')}</ul>` : ''}</div>` : '';
  const comparacao = nAnt ? `<div><h2 class="lado-titulo">Em relação à anterior</h2>
<table class="tabela tabela--densa"><thead><tr><th scope="col"></th><th scope="col" class="num">${diaMes(anterior.inicio)}</th><th scope="col" class="num">Agora</th><th scope="col" class="num">Dif.</th></tr></thead><tbody>${SEV4.map(k => {
    const d = n[k] - nAnt[k];
    return `<tr><th scope="row">${ROTULO[k]}</th><td class="num">${nAnt[k]}</td><td class="num">${n[k]}</td><td class="num">${d ? `<span class="tendencia tendencia--${d > 0 ? 'pior' : 'melhor'}">${d > 0 ? '+' : '−'}${Math.abs(d)}</span>` : '0'}</td></tr>`;
  }).join('')}</tbody></table></div>` : '';
  return layout(`Relatório ${v.sistema || v.alvo}`, `${cabeca}${regua}
<div class="relatorio-corpo">
  <section aria-labelledby="t-falhas">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-falhas">Falhas abertas${['cancelada', 'interrompida'].includes(v.situacao) ? ' até a parada' : ''} <span class="contagem">${total}</span></h2><span class="secao-descricao">Agrupadas por tipo, da mais grave para a mais leve. Críticas e altas já vêm abertas.</span></div>
    ${secoes}
    ${cves.length ? `<section class="secao-cves" aria-labelledby="t-cves">
      <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-cves">CVEs encontrados <span class="contagem">${cves.length}</span></h2><span class="secao-descricao">Falhas públicas e catalogadas dos softwares que o sistema usa. Cada código abre a ficha oficial na NVD.</span></div>
      <div class="tabela-envoltorio"><table class="tabela tabela--densa tabela-cves">
        <caption class="visualmente-oculto">CVEs desta varredura, do mais grave para o mais leve</caption>
        <thead><tr><th scope="col">CVE</th><th scope="col">Gravidade</th><th scope="col">Onde</th><th scope="col">O que permite</th></tr></thead>
        <tbody>${cves.map(x => `<tr><td class="sem-quebra"><a class="cve-id" href="${linkNvd(x.id)}" ${externo}>${esc(x.id)}</a></td><td class="sem-quebra">${SEVERIDADES.includes(x.sev) ? gravidade(x.sev) : '—'}${x.cvss ? ` <span class="cve-cvss">CVSS ${esc(x.cvss)}</span>` : ''}</td><td><a href="#${x.ancora}">${esc(x.falha)}</a></td><td class="quebra">${x.resumo ? esc(x.resumo) : '<span class="texto-3">—</span>'}</td></tr>`).join('')}</tbody>
      </table></div>
    </section>` : ''}
  </section>
  <aside class="relatorio-lado" aria-label="Navegação do relatório">
    <nav aria-labelledby="t-indice"><h2 class="lado-titulo" id="t-indice">Nesta página</h2><ul class="indice">${SEVERIDADES.filter(k => n[k]).map(k => `<li><a href="#grupo-${CL[k]}"><span>${PLURAL[k]}</span><span class="num">${n[k]}</span></a></li>`).join('')}${cves.length ? `<li><a href="#t-cves"><span>CVEs</span><span class="num">${cves.length}</span></a></li>` : ''}</ul></nav>
    ${mudancas}
    ${comparacao}
    ${admin && v.situacao === 'concluída' ? blocoCompartilhar(c, v, links) : ''}
  </aside>
</div>`, c, { ativo: 'varreduras' });
}
// Link só de leitura para quem não tem conta (fornecedor, auditoria). Aparece uma vez; depois só a lista para revogar.
function blocoCompartilhar(c, v, links) {
  const ativos = links.filter(x => new Date(x.expira) > new Date());
  return `<section class="compartilhar nao-imprimir" aria-labelledby="t-compartilhar">
  <h2 class="lado-titulo" id="t-compartilhar">Compartilhar com quem não tem conta</h2>
  ${c.linkNovo ? `<div class="chave-nova" role="status"><p class="chave-nova-topo">${ic('cadeado')}Link criado</p><pre class="evidencia chave-nova-valor" tabindex="0">${esc(c.linkNovo)}</pre><p class="minimo">Copie agora: ele <strong>não aparece de novo</strong>. Mande por um canal seguro.</p></div>` : ''}
  ${ativos.length ? `<ul class="links-ativos">${ativos.map(x => `<li><span>vale até ${diaHoraCurta(x.expira)}${x.semEvidencia ? '' : ' · com evidências'}<span class="minimo texto-3">${x.acessos ? `aberto ${plural(x.acessos, 'vez', 'vezes')}, a última ${relativa(x.ultimoAcesso)}` : 'ainda não foi aberto'}</span></span>${formBotao(c, `/varreduras/${v.id}/compartilhar/revogar?link=${x.id}`, 'Revogar', 'botao botao--link pequeno')}</li>`).join('')}</ul>` : ''}
  <form class="formulario formulario--compacto" method="post" action="/varreduras/${v.id}/compartilhar">${campoCsrf(c)}
    <div class="campo"><label class="campo-rotulo" for="link-validade">Vale por</label><span class="selecao"><select class="entrada" id="link-validade" name="dias">${[[1, '1 dia'], [3, '3 dias'], [7, '7 dias'], [30, '30 dias']].map(([d, t]) => `<option value="${d}"${d === 7 ? ' selected' : ''}>${t}</option>`).join('')}</select>${ic('baixo')}</span></div>
    <label class="caixa-selecao"><input type="checkbox" name="evidencia" value="1"><span class="caixa-selecao-texto">Incluir as evidências</span><span class="campo-dica">Sem elas, vão só o risco, a correção e onde está cada falha.</span></label>
    <button class="botao botao--secundario botao--bloco" type="submit">${ic('mais')}Criar link</button>
  </form>
  <p class="minimo texto-3">Mostra a versão para imprimir desta varredura, sem o nome de quem executou. Cada abertura fica na auditoria.</p>
</section>`;
}
const diaHoraCurta = iso => fmt(iso, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(',', '');

export function telaImpressao(c, v, quem, { anterior = null, sistema = null, compartilhado = null } = {}) {
  if (compartilhado && compartilhado.semEvidencia) v = { ...v, achados: v.achados.map(a => ({ ...a, evidencia: '' })) };
  if (compartilhado) quem = 'equipe de segurança';
  const todos = agrupar(v.achados); const n = contagem(abertos(v)); const pior = piorSev(n);
  const grupos = todos.filter(g => !desconsiderada(v.sistemaId, g.id));
  const fora = todos.filter(g => desconsiderada(v.sistemaId, g.id));
  const idsAnt = anterior && new Set(anterior.achados.map(a => a.id));
  const nome = esc(v.sistema || semProtocolo(v.alvo));
  const RISCO_TXT = { 'crítica': 'crítico', 'alta': 'alto', 'média': 'médio', 'baixa': 'baixo', 'info': 'baixo' };
  const urgentes = n['crítica'] + n['alta'];
  const doc = `<div class="folha-cabecalho"><span class="marca">${MARCA}<span class="marca-nome">sonda</span></span><span>${nome} · ${v.inicio ? fmt(v.inicio, { day: '2-digit', month: '2-digit', year: 'numeric' }) : ''}</span></div>`;
  const falhas = grupos.map(g => `<article class="doc-falha"><div class="doc-falha-topo">${gravidade(g.info.sev)}<span class="doc-falha-titulo">${esc(g.info.titulo)}${idsAnt && !idsAnt.has(g.id) ? ' (nova)' : ''}${tratamentoDe(v.sistemaId, g.id) ? ` · ${ESTADOS[tratamentoDe(v.sistemaId, g.id).estado].toLowerCase()}` : ''}</span><span class="doc-falha-locais">${plural(g.itens.length, 'local', 'locais')}</span></div>
<h4>O risco</h4><p>${esc(g.info.risco)}</p><h4>Como corrigir</h4><p>${esc(g.info.correcao)}</p>${(() => { const r = refsGrupo(g); return r.cves.length || r.cwes.length ? `<h4>Referências</h4><p>${[...[...r.cves].sort(porGravidade).map(x => `${x.id}${x.resumo ? ` (${x.resumo})` : ''}`), ...r.cwes.map(k => `CWE-${k}${CWE_NOMES[k] ? ` ${CWE_NOMES[k]}` : ''}`)].map(esc).join(' · ')}</p>` : ''; })()}${textoNormas(normasGrupo(g)).length ? `<h4>Normas</h4><p>${esc(textoNormas(normasGrupo(g)).join(' · '))}</p>` : ''}<h4>Onde</h4>${g.itens.slice(0, MOSTRAR).map(a => localHtml(a, false)).join('')}${g.itens.length > MOSTRAR ? `<p class="doc-nota">E mais ${plural(g.itens.length - MOSTRAR, 'local', 'locais')} (lista completa no JSON).</p>` : ''}</article>`).join('');
  const nAnt = anterior && contagem(abertos(anterior));
  return `${cabecaHtml(`Relatório ${v.sistema || v.alvo}`)}
<body>
<div class="documento">
  <div class="documento-barra">${compartilhado ? `<span>Link compartilhado pela ${esc(preferencias.empresa || 'empresa')}, só para leitura. Vale até ${diaHoraCurta(compartilhado.expira)}.</span>` : `<a class="botao botao--fantasma botao--pequeno" href="/varreduras/${v.id}">${ic('esquerda')}Voltar ao relatório</a>`}<span>Use Ctrl+P (ou ⌘P) e escolha “Salvar como PDF”. Papel A4, margens padrão.</span></div>
  <section class="folha">
<table class="folha-moldura" role="presentation"><thead><tr><td>${doc}</td></tr></thead><tbody><tr><td>
<p class="doc-rotulo">Relatório de varredura de segurança${preferencias.empresa ? ` · ${esc(preferencias.empresa)}` : ''}</p>
<h1 class="doc-titulo">${nome}</h1>
<p class="doc-endereco">${esc(v.alvo)}</p>
<dl class="doc-meta">
  <div><dt>Data</dt><dd>${dataCompleta(v.inicio)}${v.fim ? ` às ${hora(v.fim)}` : ''}</dd></div>
  <div><dt>Executada por</dt><dd>${esc(quem)}</dd></div>
  <div><dt>Login</dt><dd>${descLogin(v, sistema)}</dd></div>
  <div><dt>Alcance</dt><dd>${plural(v.paginas || 0, 'página', 'páginas')} · ${plural(v.parametros || 0, 'parâmetro', 'parâmetros')}${v.perfil && v.perfil !== 'padrao' ? ` · perfil ${esc(PERFIS[v.perfil]?.nome || v.perfil)}` : ''}</dd></div>
</dl>
${v.situacao !== 'concluída' ? `<p class="doc-nota"><strong>Atenção:</strong> varredura ${esc(v.situacao)}${v.erro ? ` (${esc(v.erro)})` : ''}. O relatório cobre só o que foi testado.</p>` : ''}
<h2 class="doc-secao-titulo">Resumo</h2>
<div class="doc-contagens">${SEVERIDADES.map(k => `<div class="doc-contagem doc-contagem--${CL[k]}"><span class="doc-contagem-rotulo">${nivel(k)}${ROTULO[k]}</span><span class="doc-contagem-num">${n[k]}</span></div>`).join('')}</div>
<p class="doc-risco">${pior ? `<strong>Risco geral: ${RISCO_TXT[pior]}.</strong> ${urgentes ? `Há ${plural(urgentes, 'falha crítica ou alta', 'falhas críticas ou altas')}: devem ser corrigidas antes das outras.` : 'Nenhuma falha crítica ou alta encontrada.'}` : '<strong>Nenhuma falha encontrada</strong> no que a varredura alcançou.'}</p>
${grupos.length ? `<h2 class="doc-secao-titulo">As ${Math.min(5, grupos.length)} falhas mais graves</h2>
<ol class="doc-top5">${grupos.slice(0, 5).map(g => `<li>${gravidade(g.info.sev)}<p><strong>${esc(g.info.titulo)}:</strong> ${esc(g.info.risco)}</p></li>`).join('')}</ol>` : ''}
${nAnt ? `<p class="doc-nota">Em relação à varredura anterior (${fmt(anterior.inicio, { day: '2-digit', month: '2-digit', year: 'numeric' })}): ${SEV4.map(k => `${PLURAL[k].toLowerCase()} ${nAnt[k]} → ${n[k]}`).join('; ')}.</p>` : ''}
${falhas ? `<h2 class="doc-secao-titulo">Todas as falhas abertas</h2>${falhas}` : ''}
${fora.length ? `<h2 class="doc-secao-titulo">Desconsideradas</h2><p class="doc-nota">Falhas marcadas como falso positivo ou risco aceito. Não entram no resumo acima.</p><ul class="doc-desconsideradas">${fora.map(g => { const t = tratamentoDe(v.sistemaId, g.id); return `<li><strong>${esc(g.info.titulo)}</strong>: ${ESTADOS[t.estado].toLowerCase()} por ${esc(t.nome || t.por)} em ${fmt(t.em, { day: '2-digit', month: '2-digit', year: 'numeric' })}${t.nota ? ` (${esc(t.nota)})` : ''}</li>`; }).join('')}</ul>` : ''}
<h2 class="doc-secao-titulo">Sobre este relatório</h2>
<p class="doc-nota">A Sonda navegou pelo sistema a partir do endereço cadastrado, sem sair dele${loginOk(v) ? ', entrou com o usuário de teste' : ''} e testou cada parâmetro encontrado. Uma falha “possível” foi indicada pela resposta do sistema, mas vale confirmar no código. Nenhum dado sensível encontrado foi copiado para este relatório.</p>
</td></tr></tbody></table>
<div class="folha-tela-rodape"><span>Sonda · Relatório de varredura de segurança</span><span></span></div>
</section>
</div>
</body>
</html>`;
}

// ---------- Mapa de conformidade de uma varredura (para imprimir) ----------
// Situação de cada categoria do OWASP Top 10, de cada requisito do PCI DSS e da LGPD, pelas falhas abertas.
export function mapaConformidade(v) {
  const grupos = agrupar(abertos(v)).filter(g => g.info.sev !== 'info');
  const com = grupos.map(g => ({ g, nm: normasGrupo(g) }));
  const owasp = Object.entries(OWASP).map(([k, o]) => {
    const fal = com.filter(x => x.nm?.owasp === k).map(x => x.g);
    const situacao = fal.length ? 'falha' : o.alcance === 'fora' ? 'fora' : o.alcance === 'nuclei' && v.usouNuclei !== true ? 'nao_testado'
      : k === 'A10' && !v.parametros && v.usouNuclei !== true ? 'nao_testado'
      : k === 'A07' && !loginOk(v) ? 'parcial' : o.alcance === 'parcial' ? 'parcial' : 'ok';
    return { k, ...o, fal, situacao };
  });
  const pci = Object.entries(PCI).map(([k, nome]) => ({ k, nome, fal: com.filter(x => x.nm?.pci.includes(k)).map(x => x.g) }));
  const dados = com.filter(x => x.nm?.dados).map(x => x.g);
  const semClasse = com.filter(x => !x.nm).map(x => x.g);
  return { owasp, pci, dados, semClasse };
}
const SITUACAO_NORMA = { falha: 'Falha encontrada', ok: 'Nada encontrado', parcial: 'Nada encontrado (cobertura parcial)', fora: 'Fora do alcance', nao_testado: 'Não testado' };
const piorDe = fal => fal.map(g => g.info.sev).sort((a, b) => NIVEL[b] - NIVEL[a])[0];
const listaFalhas = fal => fal.map(g => `${esc(g.info.titulo)} <span class="doc-fraco">(${ROTULO[g.info.sev].toLowerCase()})</span>`).join('; ');
export function telaConformidade(c, v, quem, { sistema = null } = {}) {
  const m = mapaConformidade(v);
  const nome = esc(v.sistema || semProtocolo(v.alvo));
  const dataCurta = iso => fmt(iso, { day: '2-digit', month: '2-digit', year: 'numeric' });
  const comFalha = m.owasp.filter(o => o.fal.length).length;
  const fora = agrupar(v.achados).filter(g => desconsiderada(v.sistemaId, g.id));
  const doc = `<div class="folha-cabecalho"><span class="marca">${MARCA}<span class="marca-nome">sonda</span></span><span>${nome} · ${dataCurta(v.inicio)}</span></div>`;
  const situacao = o => `<span class="doc-situacao doc-situacao--${o.situacao}">${o.fal.length ? `${gravidade(piorDe(o.fal))}${plural(o.fal.length, 'falha', 'falhas')}` : SITUACAO_NORMA[o.situacao]}</span>`;
  return `${cabecaHtml(`Conformidade ${v.sistema || v.alvo}`)}
<body>
<div class="documento">
  <div class="documento-barra"><a class="botao botao--fantasma botao--pequeno" href="/varreduras/${v.id}">${ic('esquerda')}Voltar ao relatório</a><span>Ctrl+P (ou ⌘P) e “Salvar como PDF”.</span></div>
  <section class="folha">
<table class="folha-moldura" role="presentation"><thead><tr><td>${doc}</td></tr></thead><tbody><tr><td>
<p class="doc-rotulo">Mapa de conformidade${preferencias.empresa ? ` · ${esc(preferencias.empresa)}` : ''}</p>
<h1 class="doc-titulo">${nome}</h1>
<p class="doc-endereco">${esc(v.alvo)}</p>
<dl class="doc-meta">
  <div><dt>Varredura</dt><dd>${dataCompleta(v.inicio)}</dd></div>
  <div><dt>Executada por</dt><dd>${esc(quem)}</dd></div>
  <div><dt>Login</dt><dd>${descLogin(v, sistema)}</dd></div>
  <div><dt>OWASP com falha</dt><dd>${comFalha} de 10</dd></div>
</dl>
${v.situacao !== 'concluída' ? `<p class="doc-nota"><strong>Atenção:</strong> varredura ${esc(v.situacao)}. O mapa cobre só o que foi testado.</p>` : ''}
<h2 class="doc-secao-titulo">OWASP Top 10 (2021)</h2>
<table class="doc-tabela doc-tabela--normas"><thead><tr><th scope="col">Categoria</th><th scope="col">Situação</th><th scope="col">Falhas abertas</th></tr></thead>
<tbody>${m.owasp.map(o => `<tr><th scope="row"><span class="doc-codigo">${o.k}</span> ${esc(o.nome)}</th><td>${situacao(o)}</td><td>${o.fal.length ? listaFalhas(o.fal) : o.nota && o.situacao !== 'ok' ? `<span class="doc-fraco">${esc(k07(o, v) || o.nota)}</span>` : '<span class="doc-fraco">—</span>'}</td></tr>`).join('')}</tbody></table>
<h2 class="doc-secao-titulo">PCI DSS 4.0</h2>
<table class="doc-tabela doc-tabela--normas"><thead><tr><th scope="col">Requisito</th><th scope="col">Situação</th><th scope="col">Falhas abertas</th></tr></thead>
<tbody>${m.pci.map(r => `<tr><th scope="row"><span class="doc-codigo">${r.k}</span> ${esc(r.nome)}</th><td><span class="doc-situacao doc-situacao--${r.fal.length ? 'falha' : 'ok'}">${r.fal.length ? `${gravidade(piorDe(r.fal))}${plural(r.fal.length, 'falha', 'falhas')}` : SITUACAO_NORMA.ok}</span></td><td>${r.fal.length ? listaFalhas(r.fal) : '<span class="doc-fraco">—</span>'}</td></tr>`).join('')}</tbody></table>
<p class="doc-nota">O PCI DSS tem muitos requisitos que não aparecem numa varredura web (rede, processos, registros, pessoas). Aqui estão só os que uma falha de aplicação web pode ferir.</p>
<h2 class="doc-secao-titulo">LGPD</h2>
${m.dados.length ? `<p class="doc-risco"><strong>${plural(m.dados.length, 'falha aberta pode', 'falhas abertas podem')} expor dados pessoais.</strong> ${esc(LGPD.art46)}. Se alguma for explorada, vale o ${esc(LGPD.art48.charAt(0).toLowerCase() + LGPD.art48.slice(1))}.</p>
<ul class="doc-desconsideradas">${m.dados.map(g => `<li>${listaFalhas([g])}</li>`).join('')}</ul>` : `<p class="doc-risco doc-risco--ok"><strong>Nenhuma falha aberta que exponha dados pessoais</strong> no que a varredura alcançou. ${esc(LGPD.art46)}.</p>`}
${m.semClasse.length ? `<p class="doc-nota"><strong>Sem classificação:</strong> ${listaFalhas(m.semClasse)}. Vieram de templates do Nuclei sem etiqueta conhecida.</p>` : ''}
${fora.length ? `<p class="doc-nota"><strong>Fora do mapa:</strong> ${plural(fora.length, 'falha marcada', 'falhas marcadas')} como falso positivo ou risco aceito (${fora.map(g => esc(g.info.titulo)).join('; ')}).</p>` : ''}
<h2 class="doc-secao-titulo">Como ler</h2>
<p class="doc-nota">“Nada encontrado” quer dizer que a varredura não achou falha daquele tipo no que ela alcançou, não que o sistema está certificado. O mapa ajuda a mostrar onde agir e serve de apoio para auditorias, mas não substitui a avaliação de um auditor (QSA no caso do PCI DSS) nem a análise do encarregado de dados (LGPD).</p>
</td></tr></tbody></table>
<div class="folha-tela-rodape"><span>Sonda · Mapa de conformidade</span><span></span></div>
</section>
</div>
</body>
</html>`;
}
// Nota do A07 sem login: explica por que a cobertura é parcial.
const k07 = (o, v) => o.k === 'A07' && !loginOk(v) ? 'Sem login automático: a sessão e o limite de tentativas não foram testados.' : '';

// ---------- 09 Sistemas ----------
export function telaSistemas(c, sistemas, nomes, lista) {
  const linha = s => {
    const daqui = lista.filter(v => v.sistemaId === s.id).sort((a, b) => b.inicio.localeCompare(a.inicio));
    const ultima = daqui[0]; const conc = daqui.find(v => v.situacao === 'concluída');
    const pior = conc && piorSev(contagem(abertos(conc)));
    return `<tr id="s-${s.id}">
  <td class="celula-topo"><div class="celula-principal"><span class="nome">${esc(s.nome)}${emManutencao(s) ? ` <span class="selo selo--aviso" title="${esc(s.manutencao.motivo || '')}">${ic('relogio', 'icone--14')}manutenção até ${fimManutencao(s.manutencao)}</span>` : manutencaoFutura(s) ? ` <span class="selo selo--contorno" title="${esc(s.manutencao.motivo || '')}">manutenção marcada para ${diaHora(s.manutencao.de)}</span>` : ''}</span><span class="endereco">${esc(semProtocolo(s.url))}</span>${s.obs ? `<span class="minimo texto-3">${esc(s.obs)}</span>` : ''}${s.responsavel ? `<span class="minimo texto-2 sistema-responsavel" title="${esc(s.responsavel.emails.join(', '))}">${ic('usuarios', 'icone--14')}${esc(s.responsavel.nome || s.responsavel.emails[0])}${s.responsavel.ultimo?.ok === false ? ' <span class="texto-erro">· aviso falhou</span>' : ''}</span>` : ''}</div></td>
  <td data-rotulo="Login">${s.login ? `<div class="celula-principal"><span>automático</span><span class="endereco">${esc(s.login.usuario)}</span>${formBotao(c, `/sistemas/${s.id}/testar`, `${ic('entrar')}Testar login`, 'botao botao--link pequeno')}</div>` : '<span class="texto-3">—</span>'}</td>
  <td data-rotulo="Certificado" class="sem-quebra">${s.inseguro ? '<span class="selo selo--contorno">interno aceito</span>' : 'exige válido'}</td>
  <td data-rotulo="Última varredura"><div class="celula-principal">${!ultima ? '<span class="texto-3">nunca</span>' : ultima.situacao === 'concluída' ? quando(ultima.inicio) : `<span>${selo(ultima.situacao)}<span class="situacao-detalhe">${ultima.situacao === 'rodando' ? relativa(ultima.inicio) : `${diaMes(ultima.inicio)} ${hora(ultima.inicio)}`}</span></span>`}${s.agenda ? (p => `<span class="agenda-proxima">${ic('relogio', 'icone--14')}<span>${descricaoAgenda(s.agenda)}<span class="texto-3"> · próxima ${diaMes(p)} ${hora(p)}</span></span></span>`)(proximaDoSistema(s).toISOString()) : ''}${s.bloqueio ? `<span class="agenda-proxima">${ic('proibido', 'icone--14')}<span>${textoBloqueio(s.bloqueio)}</span></span>` : ''}</div></td>
  <td data-rotulo="Nota"><div class="celula-linha">${conc ? seloNota(notaDe(conc)) : ''}${pior ? gravidade(pior) : `<span class="texto-3 pequeno">${conc ? 'nenhuma falha' : '—'}</span>`}</div></td>
  <td class="coluna-opcional" data-rotulo="Cadastrado"><div class="data"><span class="sem-quebra">${esc(nomes[s.criadoPor] || '—')}</span><span class="data-completa">${s.criadoEm ? fmt(s.criadoEm, { day: '2-digit', month: '2-digit', year: 'numeric' }) : ''}</span></div></td>
  <td class="acoes-linha"><div class="acoes"><a class="botao botao--secundario botao--pequeno" href="/sistemas/${s.id}">${ic('lapis')}Editar</a>${confirmar(c, `/sistemas/${s.id}/remover`, `${ic('lixo')}<span class="so-movel">Remover</span>`, `<strong>Remover ${esc(s.nome)}?</strong> Ninguém mais poderá iniciar varreduras nele. Os relatórios antigos continuam no histórico.`, 'Remover sistema', 'botao botao--fantasma botao--pequeno', `Remover ${s.nome}`)}</div></td>
</tr>`;
  };
  const novo = `<a class="botao botao--secundario" href="/sistemas/descobrir">${ic('globo')}Descobrir sistemas</a><a class="botao botao--primario" href="/sistemas/novo">${ic('mais')}Cadastrar sistema</a>`;
  return layout('Sistemas', `${cabecalho('Sistemas', { sub: 'Só estes endereços podem ser testados. A varredura nunca sai do caminho cadastrado.', acoes: novo })}${avisos(c)}
${sistemas.length ? `<div class="tabela-envoltorio"><table class="tabela tabela--lista">
  <caption class="visualmente-oculto">Sistemas cadastrados</caption>
  <thead><tr><th scope="col" class="coluna-larga">Sistema</th><th scope="col">Login</th><th scope="col">Certificado</th><th scope="col">Última varredura</th><th scope="col">Nota</th><th scope="col" class="coluna-opcional">Cadastrado por</th><th scope="col"><span class="visualmente-oculto">Ações</span></th></tr></thead>
  <tbody>${sistemas.map(linha).join('')}</tbody>
</table></div>` : `<div class="vazio"><span class="vazio-icone">${ic('sistemas')}</span><h2 class="vazio-titulo">Nenhum sistema cadastrado</h2><p class="vazio-texto">Cadastre o endereço de cada sistema da empresa, por exemplo https://homologacao.empresa.com.br/portal. A varredura fica presa a esse caminho.</p><div class="acoes">${novo}</div></div>`}`, c, { ativo: 'sistemas' });
}

function campoAgenda(a) {
  const sel = (id, nome, rotulo, opcoes, atual) => `<div class="campo"><label class="campo-rotulo" for="${id}">${rotulo}</label><span class="selecao"><select class="entrada" id="${id}" name="${nome}">${opcoes.map(([v, t]) => `<option value="${v}"${String(atual) === String(v) ? ' selected' : ''}>${t}</option>`).join('')}</select>${ic('baixo')}</span></div>`;
  return `<fieldset class="formulario-grupo" aria-describedby="agenda-nota">
    <legend class="visualmente-oculto">Varredura agendada</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Varredura agendada ${opcional}</p>
    <div class="duas-colunas">
      ${sel('agenda-freq', 'agendaFreq', 'Repetir', [['', 'Não agendar'], ['diaria', 'Todo dia'], ['semanal', 'Toda semana'], ['mensal', 'Todo mês']], a.freq || '')}
      <div class="so-agenda">${campo('agenda-hora', 'Horário', `<input class="entrada num" name="agendaHora" type="time" value="${esc(a.hora || '02:00')}">`)}</div>
    </div>
    <div class="so-agenda so-semanal">${sel('agenda-dia-semana', 'agendaDiaSemana', 'Dia da semana', DIAS_SEMANA.map((d, i) => [i, d[0].toUpperCase() + d.slice(1)]), a.freq === 'semanal' ? a.dia : 1)}</div>
    <div class="so-agenda so-mensal">${campo('agenda-dia-mes', 'Dia do mês', `<input class="entrada num" name="agendaDiaMes" type="number" min="1" max="28" value="${esc(a.freq === 'mensal' ? a.dia : 1)}">`, { dica: 'De 1 a 28, para existir em todos os meses.' })}</div>
    <div class="so-agenda"><div class="duas-colunas">
      ${campo('agenda-max', 'Páginas, no máximo', `<input class="entrada num" name="agendaMax" type="number" min="1" max="500" value="${esc(a.max || 80)}">`)}
      <label class="caixa-selecao"><input type="checkbox" name="agendaPost" value="1"${a.post ? ' checked' : ''}><span class="caixa-selecao-texto">Testar formulários (POST)</span><span class="campo-dica">Pode gravar dados de teste no sistema.</span></label>
    </div></div>
    <p class="campo-dica" id="agenda-nota">Na hora do servidor da Sonda (agora são ${hora(new Date().toISOString())}). Usa o login automático, se houver. Falhas novas e erros são avisados pelos canais da tela Avisos.</p>
  </fieldset>`;
}

// Quem cuida do sistema: recebe por e-mail os avisos e resumos só dele.
function campoResponsavel(r = {}) {
  const email = preferencias.avisos?.email;
  const situacao = !email?.ativo
    ? alerta('aviso', 'O e-mail está desligado na tela <a href="/avisos#canal-email">Avisos</a>. O responsável fica registrado, mas só recebe depois que o e-mail for ligado lá.')
    : r.ultimo ? (r.ultimo.ok ? `<p class="minimo texto-sucesso">${ic('check', 'icone--14')}Último aviso entregue ${relativa(r.ultimo.em)}.</p>`
      : alerta('erro', `<strong>O último aviso ao responsável falhou</strong> (${relativa(r.ultimo.em)}): ${esc(r.ultimo.detalhe)}`)) : '';
  return `<fieldset class="formulario-grupo" aria-describedby="responsavel-nota">
    <legend class="visualmente-oculto">Responsável</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Responsável ${opcional}</p>
    <div class="duas-colunas">
      ${campo('campo-resp-nome', 'Nome', `<input class="entrada" name="responsavelNome" type="text" maxlength="80" autocomplete="off" placeholder="Ex.: Equipe do Portal" value="${esc(r.nome)}">`)}
      ${campo('campo-resp-emails', 'E-mail', `<input class="entrada" name="responsavelEmails" type="text" maxlength="500" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="portal@empresa.com.br" value="${esc((r.emails || []).join(', '))}">`)}
    </div>
    <p class="campo-dica" id="responsavel-nota">Recebe por e-mail só o que é deste sistema: falhas novas, varredura agendada que falhou, certificado perto de vencer, falhas atrasadas (toda segunda) e o resumo do mês. Segue as escolhas da tela Avisos. Até 5 e-mails, separados por vírgula. Apague para parar de enviar.</p>
    ${situacao}
  </fieldset>`;
}

export function telaSistemaForm(c, s = {}) {
  const editar = !!s.id;
  return layout(editar ? 'Editar sistema' : 'Cadastrar sistema', `${cabecalho(editar ? esc(s.nome) : 'Cadastrar sistema', { sobre: migalha('/sistemas', 'Sistemas', editar ? 'Editar' : 'Novo') })}${avisos(c)}
<div class="grade-lateral grade-lateral--larga">
<form class="formulario form-sistema" method="post" action="${editar ? `/sistemas/${s.id}` : '/sistemas'}">${campoCsrf(c)}
  ${campo('campo-nome', 'Nome', `<input class="entrada" name="nome" type="text" maxlength="80" placeholder="Ex.: Portal do Cliente (homologação)" required value="${esc(s.nome)}">`)}
  ${campo('campo-url', 'Endereço do sistema', `<input class="entrada entrada--mono" name="url" type="url" maxlength="300" placeholder="https://homologacao.empresa.com.br/sistema" required spellcheck="false" autocapitalize="none" inputmode="url" value="${esc(s.url)}">`, { dica: 'A varredura não sai deste caminho.' })}
  <label class="caixa-selecao"><input type="checkbox" name="inseguro" value="1" aria-describedby="cert-dica"${s.inseguro ? ' checked' : ''}><span class="caixa-selecao-texto">Aceitar certificado interno</span><span class="campo-dica" id="cert-dica">Marque se o sistema usa certificado emitido pela CA da própria empresa ou autoassinado. Sem isso, a varredura para em erro de certificado.</span></label>
  ${campo('obs', 'Observação', `<textarea class="entrada" name="obs" rows="2" maxlength="120" placeholder="Ex.: Evitar entre 18h e 20h">${esc(s.obs)}</textarea>`, { opc: true })}
  ${campoResponsavel(s.responsavel || {})}
  <fieldset class="formulario-grupo" aria-describedby="login-nota">
    <legend class="visualmente-oculto">Login automático</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Login automático ${opcional}</p>
    ${campo('campo-login-pagina', 'Página de login', `<input class="entrada entrada--mono" name="loginUrl" type="url" maxlength="300" placeholder="https://…/sistema/login" spellcheck="false" autocapitalize="none" inputmode="url" value="${esc(s.login?.url)}">`, { dica: 'Apague para desligar o login automático.' })}
    <div class="duas-colunas">
      ${campo('campo-login-usuario', 'Usuário', `<input class="entrada" name="loginUsuario" type="text" maxlength="120" autocomplete="off" autocapitalize="none" spellcheck="false" value="${esc(s.login?.usuario)}">`)}
      ${campo('campo-login-senha', 'Senha', '<input class="entrada" name="loginSenha" type="password" maxlength="200" autocomplete="new-password">', s.login?.senha ? { dica: 'Salva. Deixe em branco para manter.' } : {})}
    </div>
    ${campo('campo-login-totp', 'Código de verificação (2 fatores)', `<input class="entrada entrada--mono" name="loginTotp" type="password" maxlength="400" autocomplete="off" spellcheck="false"${s.login?.totp ? ' placeholder="••••••••  (salvo)"' : ' placeholder="Chave do app autenticador ou otpauth://…"'}>`, { opc: true, dica: s.login?.totp ? `Salvo: a Sonda gera o código de 6 dígitos sozinha. Deixe em branco para manter. <label class="caixa-selecao caixa-selecao--inline"><input type="checkbox" name="loginTotpTirar" value="1"><span class="caixa-selecao-texto">Apagar</span></label>` : 'Se o login pede o código de um app autenticador: ao cadastrar o usuário de teste no app, copie a chave que aparece ao lado do QR code e cole aqui. A Sonda gera o código sozinha. Fica cifrada.' })}
    <label class="caixa-selecao"><input type="checkbox" name="loginNavegador" value="1"${s.login?.navegador ? ' checked' : ''}><span class="caixa-selecao-texto">Entrar pelo navegador (SSO)</span><span class="campo-dica">Para login pela Microsoft (Entra ID), Keycloak, ADFS, Okta ou tela montada por JavaScript. A Sonda abre a página de login num navegador sem janela, preenche cada etapa (usuário, senha, código, "continuar conectado") e volta ao sistema. Precisa do Edge ou do Chrome no servidor. O Google costuma bloquear navegador automático.</span></label>
    <p class="formulario-grupo-titulo mt-2">Segundo usuário, sem privilégios ${opcional}</p>
    <div class="duas-colunas">
      ${campo('campo-login2-usuario', 'Usuário comum', `<input class="entrada" name="login2Usuario" type="text" maxlength="120" autocomplete="off" autocapitalize="none" spellcheck="false" value="${esc(s.login2?.usuario)}">`)}
      ${campo('campo-login2-senha', 'Senha', '<input class="entrada" name="login2Senha" type="password" maxlength="200" autocomplete="new-password">', s.login2?.senha ? { dica: 'Salva. Deixe em branco para manter.' } : {})}
    </div>
    <p class="campo-dica">Com um usuário de perfil menor, a Sonda confere se ele abre, digitando o endereço, as páginas que só aparecem para o usuário principal. Apague o usuário para desligar.</p>
    <p class="alerta alerta--info alerta--sem-margem" id="login-nota">${ic('info')}<span>Use usuários criados só para testes. As senhas ficam cifradas no servidor e nunca voltam para a tela.</span></p>
  </fieldset>
  <fieldset class="formulario-grupo">
    <legend class="visualmente-oculto">API e sistemas modernos</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">API e sistemas modernos ${opcional}</p>
    ${campo('campo-openapi', 'Especificação da API (Swagger/OpenAPI)', `<input class="entrada entrada--mono" name="openapi" type="url" maxlength="300" placeholder="https://…/swagger/v1/swagger.json" spellcheck="false" autocapitalize="none" inputmode="url" value="${esc(s.openapi)}">`, { dica: 'Em JSON, no mesmo endereço do sistema. Em branco, a Sonda procura nos endereços mais comuns. Cada rota vira um teste, inclusive os campos do corpo JSON.' })}
    <label class="caixa-selecao"><input type="checkbox" name="navegador" value="1"${s.navegador ? ' checked' : ''}><span class="caixa-selecao-texto">Abrir as páginas num navegador</span><span class="campo-dica">Para sistemas em React, Angular ou Vue: a Sonda abre as telas num navegador sem janela e testa as chamadas de API que elas fazem. Sem marcar, ela faz isso sozinha quando percebe uma tela assim. ${c.navegadorServidor ? `Navegador neste servidor: <span class="mono">${esc(c.navegadorServidor)}</span>.` : '<strong>Nenhum navegador (Edge ou Chrome) encontrado neste servidor</strong>: veja o tutorial de instalação.'}</span></label>
  </fieldset>
  <fieldset class="formulario-grupo">
    <legend class="visualmente-oculto">Perfil de varredura</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Perfil de varredura</p>
    <div class="campo"><label class="campo-rotulo" for="campo-perfil">Perfil</label><span class="selecao"><select class="entrada" id="campo-perfil" name="perfil">${Object.entries(PERFIS).map(([k, p]) => `<option value="${k}"${(s.perfil || 'padrao') === k ? ' selected' : ''}>${p.nome}</option>`).join('')}</select>${ic('baixo')}</span>
      <p class="campo-dica">Vale para as varreduras agendadas e para quem escolhe "Do sistema". Para sistema em produção, <strong>Só configuração</strong> não manda nada nos parâmetros.</p></div>
  </fieldset>
  <fieldset class="formulario-grupo" aria-describedby="bloqueio-nota">
    <legend class="visualmente-oculto">Horário proibido</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Horário proibido ${opcional}</p>
    <div class="duas-colunas horario-proibido">
      ${campo('bloqueio-de', 'Não testar das', `<input class="entrada num" name="bloqueioDe" type="time" value="${esc(s.bloqueio?.de)}">`)}
      ${campo('bloqueio-ate', 'Até', `<input class="entrada num" name="bloqueioAte" type="time" value="${esc(s.bloqueio?.ate)}">`)}
    </div>
    <p class="campo-dica" id="bloqueio-nota">Por exemplo, das 08:00 às 18:00, para não atrapalhar quem usa o sistema. Nesse horário ninguém inicia varredura nele, a agendada espera, e a que estiver rodando para sozinha. Deixe em branco para liberar o dia todo.</p>
  </fieldset>
  ${(mt => `<fieldset class="formulario-grupo" aria-describedby="manutencao-nota">
    <legend class="visualmente-oculto">Janela de manutenção</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Janela de manutenção ${opcional}</p>
    <div class="duas-colunas">
      ${campo('manutencao-de', 'Começa', `<input class="entrada num" name="manutencaoDe" type="datetime-local" value="${esc(paraCampoData(mt?.de))}">`, { dica: 'Em branco: agora.' })}
      ${campo('manutencao-ate', 'Termina', `<input class="entrada num" name="manutencaoAte" type="datetime-local" value="${esc(paraCampoData(mt?.ate))}">`)}
    </div>
    ${campo('manutencao-motivo', 'Motivo', `<input class="entrada" name="manutencaoMotivo" type="text" maxlength="120" autocomplete="off" placeholder="Ex.: troca de servidor, versão nova em implantação" value="${esc(mt?.motivo)}">`, { opc: true })}
    <p class="campo-dica" id="manutencao-nota">Para uma parada planejada, de até 30 dias. Durante a janela, ninguém inicia varredura no sistema, a que estiver rodando para e nenhum aviso dele é enviado (falhas novas, atrasadas, certificado). A agenda continua como está: a varredura que cair na janela roda uma vez quando ela acabar. Apague o fim para encerrar antes.</p>
  </fieldset>`)(s.manutencao && !(new Date(s.manutencao.ate) <= new Date()) ? s.manutencao : null)}
  ${campoAgenda(s.agenda || {})}
  <div class="formulario-acoes">
    <button class="botao botao--primario" type="submit">${editar ? 'Salvar alterações' : 'Cadastrar sistema'}</button>
    <a class="botao botao--fantasma" href="/sistemas">Cancelar</a>
  </div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como o endereço limita a varredura</h2>
  <p>Com <span class="mono">…/portal</span> cadastrado, a Sonda visita <span class="mono">…/portal/busca</span> e <span class="mono">…/portal/cadastro/clientes</span>, mas nunca <span class="mono">…/financeiro</span> nem outro domínio, mesmo que haja links para eles.</p>
  <p>Tentativas de começar fora desse caminho são recusadas e ficam registradas na auditoria.</p>
</aside>
</div>`, c, { ativo: 'sistemas' });
}

// ---------- 10 Usuários ----------
const DIAS_PARADO = 60; // conta ativa sem entrar há mais que isso merece revisão
const DIAS_SENHA_PROVISORIA = 7;
const diasDesde = iso => iso ? Math.floor((Date.now() - new Date(iso).getTime()) / 86400000) : null;
export function telaUsuarios(c, lista, senhaNova) {
  const ativos = lista.filter(u => u.ativo);
  const inativos = lista.filter(u => !u.ativo);
  const parado = u => u.ativo && !u.trocarSenha && u.id !== c.u.id && diasDesde(u.ultimoAcesso || u.criadoEm) >= DIAS_PARADO;
  const senhaVelha = u => u.ativo && u.trocarSenha && diasDesde(u.senhaProvisoriaEm || u.criadoEm) >= DIAS_SENHA_PROVISORIA;
  const parados = ativos.filter(parado);
  const senhasVelhas = ativos.filter(senhaVelha);
  const resumo = [
    [ativos.length, ativos.length === 1 ? 'pessoa com acesso' : 'pessoas com acesso'],
    [ativos.filter(u => u.papel === 'admin').length, 'administradores'],
    [ativos.filter(u => u.trocarSenha).length, 'aguardando 1º acesso'],
    [parados.length, `sem entrar há ${DIAS_PARADO}+ dias`, parados.length > 0],
    [ativos.filter(u => !u.duasEtapas?.ativo).length, 'sem duas etapas', preferencias.exigirDuasEtapas ? false : ativos.some(u => u.papel === 'admin' && !u.duasEtapas?.ativo)],
  ];
  // Você no topo; depois administradores e analistas por nome.
  const ordenar = l => [...l].sort((a, b) => (b.id === c.u.id) - (a.id === c.u.id) || (a.papel === 'admin' ? 0 : 1) - (b.papel === 'admin' ? 0 : 1) || a.nome.localeCompare(b.nome, 'pt-BR'));
  const linha = u => {
    const eu = u.id === c.u.id;
    const dias = diasDesde(u.ultimoAcesso || u.criadoEm);
    const situacao = !u.ativo ? '<span class="selo">desativado</span>'
      : u.trocarSenha ? `<span class="selo selo--aviso">${ic('relogio')}aguardando 1º acesso</span>${senhaVelha(u) ? `<span class="minimo texto-aviso">senha provisória há ${plural(diasDesde(u.senhaProvisoriaEm || u.criadoEm), 'dia', 'dias')}</span>` : ''}`
      : parado(u) ? `<span class="selo selo--aviso">${ic('aviso')}parado há ${plural(dias, 'dia', 'dias')}</span>`
      : '<span class="selo selo--sucesso">ativo</span>';
    // Ações num menu: a tabela não estoura na largura e "Desativar" fica separado, com o aviso junto.
    const itemMenu = (acao, texto, classe = 'botao botao--fantasma botao--pequeno') => formBotao(c, acao, texto, classe);
    const formEmail = u => `<form class="menu-acoes-email" method="post" action="/usuarios/${u.id}/email">${campoCsrf(c)}<label class="campo-rotulo" for="email-${u.id}">E-mail da conta da empresa</label><span class="menu-acoes-email-linha"><input class="entrada" id="email-${u.id}" name="email" type="email" maxlength="200" value="${esc(u.email)}" placeholder="nome@empresa.com.br"><button class="botao botao--secundario botao--pequeno" type="submit">Salvar</button></span></form>`;
    const acoes = eu ? `<a class="botao botao--secundario botao--pequeno" href="/conta">${ic('cadeado')}Minha senha</a><details class="confirmar menu-acoes"><summary class="botao botao--fantasma botao--pequeno" aria-label="E-mail de ${esc(u.nome)}">E-mail${ic('baixo', 'icone--14')}</summary><div class="confirmar-caixa menu-acoes-caixa">${formEmail(u)}</div></details>`
      : !u.ativo ? formBotao(c, `/usuarios/${u.id}/ativo`, 'Reativar')
        : `<details class="confirmar menu-acoes"><summary class="botao botao--secundario botao--pequeno" aria-label="Ações para ${esc(u.nome)}">Ações${ic('baixo', 'icone--14')}</summary>
<div class="confirmar-caixa menu-acoes-caixa" role="menu">
  ${itemMenu(`/usuarios/${u.id}/papel`, `${ic('usuarios')}${u.papel === 'admin' ? 'Tornar analista' : 'Tornar administrador'}`)}
  ${itemMenu(`/usuarios/${u.id}/senha`, `${ic('cadeado')}Redefinir senha`)}
  ${u.duasEtapas?.ativo ? itemMenu(`/usuarios/${u.id}/duasetapas`, `${ic('cadeado')}Desligar duas etapas (perdeu o celular)`) : ''}
  ${formEmail(u)}
  <hr>
  <p><strong>Desativar ${esc(u.nome)}?</strong> A pessoa sai na hora e não consegue mais entrar. O histórico continua na auditoria.</p>
  ${itemMenu(`/usuarios/${u.id}/ativo`, 'Desativar', 'botao botao--perigo-cheio botao--pequeno')}
</div></details>`;
    return `<tr${eu ? ' class="linha-propria"' : u.ativo ? '' : ' class="linha-inativa"'}>
  <td class="celula-topo"><div class="celula-linha"><span class="avatar" aria-hidden="true">${esc(iniciais(u.nome))}</span><div class="celula-principal"><div class="celula-linha"><span class="nome sem-quebra">${esc(u.nome)}</span>${eu ? '<span class="selo selo--marca">você</span>' : ''}</div><span class="endereco">${esc(u.login)}${u.email ? ` · ${esc(u.email)}` : ''}</span></div></div></td>
  <td data-rotulo="Papel">${u.papel === 'admin' ? `<span class="papel papel--admin">${ic('cadeado', 'icone--14')}Administrador</span>` : '<span class="papel">Analista</span>'}</td>
  <td data-rotulo="Situação"><div class="usuario-situacao">${situacao}${u.ativo && u.duasEtapas?.ativo ? `<span class="minimo texto-sucesso">${ic('cadeado', 'icone--14')}duas etapas</span>` : ''}<span class="minimo texto-3">${u.ultimoAcesso ? `entrou <time datetime="${esc(u.ultimoAcesso)}" title="${esc(dataCompleta(u.ultimoAcesso))}">${relativa(u.ultimoAcesso)}</time>` : 'nunca entrou'}</span></div></td>
  <td class="acoes-linha"><div class="acoes">${acoes}</div></td>
</tr>`;
  };
  const tabela = (l, rotulo) => `<div class="tabela-envoltorio"><table class="tabela tabela--lista tabela-usuarios">
      <caption class="visualmente-oculto">${rotulo}</caption>
      <thead><tr><th scope="col">Nome</th><th scope="col">Papel</th><th scope="col">Situação</th><th scope="col"><span class="visualmente-oculto">Ações</span></th></tr></thead>
      <tbody>${ordenar(l).map(linha).join('')}</tbody>
    </table></div>`;
  const nomes = l => l.slice(0, 3).map(u => esc(u.nome)).join(', ') + (l.length > 3 ? ` e mais ${l.length - 3}` : '');
  const alertas = [
    parados.length ? alerta('aviso', `<strong>${plural(parados.length, 'conta ativa está parada', 'contas ativas estão paradas')}</strong> há mais de ${DIAS_PARADO} dias: ${nomes(parados)}.<span class="alerta-detalhe">Conta que ninguém usa é porta de entrada. Se a pessoa saiu da equipe, desative em Ações.</span>`) : '',
    senhasVelhas.length ? alerta('aviso', `<strong>${plural(senhasVelhas.length, 'senha provisória', 'senhas provisórias')} sem uso há mais de ${DIAS_SENHA_PROVISORIA} dias</strong>: ${nomes(senhasVelhas)}.<span class="alerta-detalhe">Ela pode ter ficado em uma conversa ou e-mail. Redefina a senha e passe a nova direto para a pessoa.</span>`) : '',
  ].join('');
  const contaEmpresa = `<a class="botao botao--secundario" href="/usuarios/conta-empresa">${ic('entrar')}Conta da empresa${preferencias.sso?.ativo ? ' (ligado)' : ''}</a>`;
  return layout('Usuários', `${cabecalho('Usuários', { sub: 'Quem pode entrar na Sonda e o que cada pessoa pode fazer.', acoes: contaEmpresa })}${avisos(c)}
${senhaNova ? `<section class="senha-provisoria" role="status" aria-labelledby="t-senha">
  <p class="senha-provisoria-topo" id="t-senha">${ic('cadeado')}Senha provisória de ${esc(senhaNova.login)}</p>
  <div class="senha-valor-linha"><code class="senha-valor" tabindex="0" aria-label="Senha provisória: ${esc(senhaNova.senha)}">${esc(senhaNova.senha)}</code><span class="pequeno texto-2">Um clique seleciona tudo. Copie com Ctrl+C.</span></div>
  <p>Passe para a pessoa por um canal seguro. Esta senha <strong>não aparece de novo</strong> e será trocada no primeiro acesso.</p>
</section>` : ''}
<div class="usuarios">
  <section class="usuarios-lista" aria-labelledby="t-lista">
    <h2 class="visualmente-oculto" id="t-lista">Pessoas</h2>
    <dl class="usuarios-resumo">${resumo.map(([n, r, atencao]) => `<div class="usuarios-resumo-item${n ? '' : ' usuarios-resumo-item--zero'}${atencao ? ' usuarios-resumo-item--atencao' : ''}"><dt>${r}</dt><dd>${n}</dd></div>`).join('')}</dl>
    ${alertas}
    ${tabela(ativos, 'Pessoas com acesso')}
    ${inativos.length ? `<details class="usuarios-desativados"><summary>${ic('direita', 'icone--14')}Desativados <span class="contagem">${inativos.length}</span><span class="texto-3"> · não conseguem entrar; o histórico continua na auditoria</span></summary>${tabela(inativos, 'Pessoas desativadas')}</details>` : ''}
    ${lista.length === 1 ? `<p class="usuarios-sozinho">${ic('usuarios')}<span>Só você tem acesso por enquanto. Crie contas para quem vai rodar varreduras: cada pessoa entra com o próprio usuário, e tudo fica registrado na auditoria.</span></p>` : ''}
  </section>
  <aside class="usuarios-lado">
    <section class="painel usuarios-novo" aria-labelledby="t-criar">
      <form class="painel-corpo formulario formulario--compacto" method="post" action="/usuarios">${campoCsrf(c)}
        <h2 class="secao-titulo" id="t-criar">Novo usuário</h2>
        ${campo('campo-nome', 'Nome', `<input class="entrada" name="nome" type="text" maxlength="80" autocomplete="off" placeholder="Ex.: Rafael Lima" required value="${esc(c.nome)}">`)}
        ${campo('campo-usuario', 'Usuário', `<input class="entrada entrada--mono" name="login" type="text" pattern="[a-zA-Z0-9._-]{3,40}" autocomplete="off" placeholder="rafael.lima" required autocapitalize="none" spellcheck="false" value="${esc(c.login)}">`, { dica: 'Letras, números, ponto, hífen ou sublinhado.' })}
        ${campo('campo-email', 'E-mail', `<input class="entrada" name="email" type="email" maxlength="200" autocomplete="off" placeholder="rafael.lima@empresa.com.br" value="${esc(c.email)}">`, { opc: true, dica: preferencias.sso?.ativo ? 'Com ele, a pessoa entra com a conta da empresa.' : 'Serve para entrar com a conta da empresa, se for ligado.' })}
        <fieldset class="campo">
          <legend class="campo-rotulo">Papel</legend>
          <div class="papel-opcoes">
            <label class="papel-opcao"><input type="radio" name="papel" value="analista"${c.papel === 'admin' ? '' : ' checked'}><span class="papel-opcao-nome">Analista</span><span class="papel-opcao-texto">Roda varreduras e lê os relatórios.</span></label>
            <label class="papel-opcao"><input type="radio" name="papel" value="admin"${c.papel === 'admin' ? ' checked' : ''}><span class="papel-opcao-nome">Administrador</span><span class="papel-opcao-texto">Também cadastra sistemas e usuários, vê a auditoria e atualiza.</span></label>
          </div>
        </fieldset>
        <button class="botao botao--primario botao--bloco" type="submit">${ic('mais')}Criar usuário</button>
      </form>
      <div class="painel-rodape usuarios-novo-nota">${ic('info', 'icone--14')}<span>A Sonda gera uma senha provisória, mostrada uma única vez. A pessoa troca no primeiro acesso. Para tirar o acesso, desative: o histórico continua na auditoria.</span></div>
    </section>
  </aside>
</div>`, c, { ativo: 'usuarios' });
}

// ---------- 11 Auditoria ----------
const PERIODOS_AUD = { '24h': ['Últimas 24 horas', 1], '7d': ['Últimos 7 dias', 7], '30d': ['Últimos 30 dias', 30], '90d': ['Últimos 90 dias', 90] };
const DIA_MS = 86400000;
const AUD_POR_PAGINA = 100;
const gruposDe = acao => acao === 'risco' ? RISCO : GRUPOS_AUDITORIA[acao]?.[1];

// Mesmo filtro na tela e na planilha baixada.
export function filtrarAuditoria(registros, filtro = {}, usuarios = [], agora = Date.now()) {
  const nomePor = Object.fromEntries(usuarios.map(u => [u.login, u.nome]));
  const dias = PERIODOS_AUD[filtro.periodo]?.[1];
  const desde = dias ? agora - dias * DIA_MS : 0;
  const acoes = gruposDe(filtro.acao);
  const busca = String(filtro.busca || '').trim().toLowerCase();
  return registros.filter(r =>
    (!filtro.pessoa || r.usuario === filtro.pessoa) &&
    (!acoes || acoes.includes(r.acao)) &&
    (!desde || new Date(r.em).getTime() >= desde) &&
    (!busca || [r.detalhe, r.usuario, nomePor[r.usuario], r.ip, ACOES[r.acao]].some(t => String(t || '').toLowerCase().includes(busca))));
}

// Texto curto do filtro, para a própria auditoria registrar o que foi baixado.
export function resumoFiltroAuditoria(filtro = {}, usuarios = []) {
  const partes = [];
  if (filtro.busca) partes.push(`procura "${filtro.busca}"`);
  if (filtro.pessoa) partes.push(`pessoa ${usuarios.find(u => u.login === filtro.pessoa)?.nome || filtro.pessoa}`);
  if (gruposDe(filtro.acao)) partes.push(filtro.acao === 'risco' ? 'eventos de risco' : GRUPOS_AUDITORIA[filtro.acao][0].toLowerCase());
  if (PERIODOS_AUD[filtro.periodo]) partes.push(PERIODOS_AUD[filtro.periodo][0].toLowerCase());
  return partes.join(', ');
}

// Planilha para o Excel em português: separador ";", BOM para acentos e nada que vire fórmula.
// Planilha das falhas (CSV com ; e BOM, abre direto no Excel em português). Uma linha por tipo de falha, da última
// varredura concluída de cada sistema (ou de uma varredura só). Fórmulas são neutralizadas (CSV injection).
const celCsv = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
export function falhasCsv({ sistemas, lista, base = '', varredura = null, filtro = {} }) {
  const data = iso => iso ? fmt(iso, { day: '2-digit', month: '2-digit', year: 'numeric' }) : '';
  const linhas = [['Sistema', 'Endereço', 'Responsável', 'Nota do sistema', 'Gravidade', 'Falha', 'Código', 'Situação', 'Observação do tratamento', 'Chamado', 'Aberta desde', 'Prazo', 'Dias de atraso', 'Locais', 'Exemplo de local', 'CWE', 'OWASP', 'Varredura', 'Link']];
  const minimo = NIVEL[filtro.gravidade] ?? NIVEL.baixa;
  const alvos = varredura ? [varredura] : sistemas.filter(s => !filtro.sistema || s.id === filtro.sistema).map(s => concluidas(lista, s.id).at(-1)).filter(Boolean);
  for (const v of alvos) {
    const s = sistemas.find(x => x.id === v.sistemaId) || {};
    const hist = historicoAte(v); const nt = v.situacao === 'concluída' ? notaDe(v) : null;
    for (const g of agrupar(v.achados)) {
      if (!SEV4.includes(g.info.sev) || NIVEL[g.info.sev] < minimo) continue;
      const t = tratamentoDe(v.sistemaId, g.id); const estado = t?.estado || 'aberta';
      if (filtro.situacao !== 'todas' && ['risco_aceito', 'falso_positivo'].includes(estado)) continue;
      const desde = abertaDesde(hist, v, g.id); const p = prazoDe(g.info.sev, desde);
      const l = lerLocal(g.itens[0].url);
      linhas.push([v.sistema, s.url || v.alvo, s.responsavel ? s.responsavel.nome || s.responsavel.emails.join(', ') : '', nt?.letra || '', ROTULO[g.info.sev], g.info.titulo, g.id, ESTADOS[estado] || estado, t?.nota || '', t?.chamado ? `${t.chamado.chave}${t.chamado.url ? ' ' + t.chamado.url : ''}` : '',
        data(desde), p ? data(p.vence) : '', p && p.dias < 0 && !['risco_aceito', 'falso_positivo'].includes(estado) ? -p.dias : '', g.itens.length,
        `${l.metodo ? l.metodo + ' ' : ''}${l.url}${l.param ? ` (parâmetro ${l.param})` : ''}`, refsGrupo(g).cwes.map(k => 'CWE-' + k).join(' '), normasGrupo(g).owasp || '', data(v.inicio), base ? `${base}/varreduras/${v.id}` : '']);
    }
  }
  return '\ufeff' + linhas.map(l => l.map(celCsv).join(';')).join('\r\n') + '\r\n';
}

export function auditoriaCsv(registros, usuarios = []) {
  const nomePor = Object.fromEntries(usuarios.map(u => [u.login, u.nome]));
  const cel = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const dataHora = iso => fmt(iso, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }).replace(',', '');
  const linhas = [['Data e hora', 'Login', 'Nome', 'Ação', 'Detalhe', 'IP', 'Evento de risco'],
    ...registros.map(r => [dataHora(r.em), r.usuario, nomePor[r.usuario] || '', ACOES[r.acao] || r.acao, r.detalhe, r.ip, RISCO.includes(r.acao) ? 'sim' : 'não'])];
  return '﻿' + linhas.map(l => l.map(cel).join(';')).join('\r\n') + '\r\n';
}

export function telaAuditoria(c, registros, { filtro = {}, usuarios = [], integridade = null } = {}) {
  const agora = Date.now();
  const nomePor = Object.fromEntries(usuarios.map(u => [u.login, u.nome]));
  const mostrados = filtrarAuditoria(registros, filtro, usuarios, agora);
  const temFiltro = Boolean(filtro.busca || filtro.pessoa || gruposDe(filtro.acao) || PERIODOS_AUD[filtro.periodo]);
  const consulta = q => { const p = new URLSearchParams(Object.entries({ ...filtro, ...q }).filter(([, x]) => x)); return p.size ? '?' + p : ''; };
  const link = q => '/auditoria' + consulta({ pagina: '', ...q });

  // Números do topo: sempre sobre tudo, sem filtro, para o alerta não sumir.
  const recentes = dias => registros.filter(r => agora - new Date(r.em).getTime() < dias * DIA_MS);
  const recusados = recentes(1).filter(r => r.acao === 'login_falhou');
  const ipsRecusa = new Set(recusados.map(r => r.ip)).size;
  const riscos7 = recentes(7).filter(r => RISCO.includes(r.acao)).length;
  // IP novo: a pessoa entrou nos últimos 7 dias de um IP de onde nunca tinha entrado (a primeira entrada de cada um não conta).
  const ipsDe = new Map(); const novos = [];
  for (const r of [...registros].reverse()) {
    if (r.acao !== 'login') continue;
    const ips = ipsDe.get(r.usuario) || new Set(); ipsDe.set(r.usuario, ips);
    if (ips.size && !ips.has(r.ip) && agora - new Date(r.em).getTime() < 7 * DIA_MS) novos.push(r);
    ips.add(r.ip);
  }
  const kpi = (rotulo, valor, sub, href, alerta = true) => `<div class="kpi"><dt>${rotulo}</dt><dd><a class="kpi-valor kpi-link${valor && alerta ? ' kpi-valor--alerta' : ''}" href="${esc(href)}">${valor}</a><span class="kpi-sub">${sub}</span></dd></div>`;
  const quemNovo = novos.slice(-2).reverse().map(r => `${esc(nomePor[r.usuario] || r.usuario)} de <span class="mono">${esc(r.ip)}</span>`).join('; ');

  // Formulário de filtro (GET, funciona sem JavaScript).
  const sel = (id, nome, rotulo, opcoes, atual) => `<div class="campo"><label class="campo-rotulo" for="${id}">${rotulo}</label><span class="selecao"><select class="entrada" id="${id}" name="${nome}">${opcoes.map(([v, t]) => `<option value="${esc(v)}"${String(atual || '') === v ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select>${ic('baixo')}</span></div>`;
  const pessoas = [['', 'Todas'], ...usuarios.map(u => [u.login, u.nome])];
  if (filtro.pessoa && !nomePor[filtro.pessoa]) pessoas.push([filtro.pessoa, `${filtro.pessoa} (não é usuário)`]);
  const formulario = `<form class="filtros-auditoria" method="get" action="/auditoria" role="search" aria-label="Filtrar auditoria">
  <div class="campo filtros-auditoria-busca"><label class="campo-rotulo" for="aud-busca">Procurar</label><input class="entrada" type="search" id="aud-busca" name="busca" value="${esc(filtro.busca)}" maxlength="80" placeholder="Nome, IP, sistema, endereço"></div>
  ${sel('aud-pessoa', 'pessoa', 'Pessoa', pessoas, filtro.pessoa)}
  ${sel('aud-acao', 'acao', 'Ação', [['', 'Todas'], ...Object.entries(GRUPOS_AUDITORIA).map(([k, [t]]) => [k, t]), ['risco', 'Só eventos de risco']], filtro.acao)}
  ${sel('aud-periodo', 'periodo', 'Período', [['', 'Tudo'], ...Object.entries(PERIODOS_AUD).map(([k, [t]]) => [k, t])], filtro.periodo)}
  <div class="filtros-auditoria-botoes"><button class="botao botao--secundario" type="submit">Filtrar</button>${temFiltro ? '<a class="botao botao--fantasma" href="/auditoria">Limpar</a>' : ''}</div>
</form>`;

  // Tabela separada por dia, 100 registros por página.
  const paginas = Math.max(1, Math.ceil(mostrados.length / AUD_POR_PAGINA));
  const pagina = Math.min(Math.max(1, parseInt(filtro.pagina, 10) || 1), paginas);
  const inicio = (pagina - 1) * AUD_POR_PAGINA;
  const trecho = mostrados.slice(inicio, inicio + AUD_POR_PAGINA);
  const dia = iso => fmt(iso, { day: '2-digit', month: '2-digit', year: 'numeric' });
  const hoje = dia(agora), ontem = dia(agora - DIA_MS);
  const porDia = new Map(); for (const r of mostrados) { const d = dia(r.em); porDia.set(d, (porDia.get(d) || 0) + 1); }
  const nomeDia = iso => { const d = dia(iso); if (d === hoje) return `Hoje, ${d}`; if (d === ontem) return `Ontem, ${d}`; const s = fmt(iso, { weekday: 'long' }); return `${s[0].toUpperCase()}${s.slice(1)}, ${d}`; };
  let diaAtual = '';
  const linhas = trecho.map(r => {
    const d = dia(r.em); let cab = '';
    if (d !== diaAtual) { diaAtual = d; cab = `<tr class="linha-dia"><th colspan="5" scope="colgroup">${nomeDia(r.em)} <span class="contagem">· ${plural(porDia.get(d), 'registro', 'registros')}</span></th></tr>`; }
    const risco = RISCO.includes(r.acao); const quem = nomePor[r.usuario];
    const quemHtml = r.usuario ? `<a class="aud-link${quem ? '' : ' texto-3'}" href="${esc(link({ pessoa: r.usuario }))}" title="Ver só ${esc(quem || r.usuario)}">${esc(quem || r.usuario)}</a>` : '<span class="texto-3">sem usuário</span>';
    const oque = risco ? `<span class="situacao situacao--falhou">${ic('aviso')} ${esc(ACOES[r.acao])}</span>` : `<span class="medio">${esc(ACOES[r.acao] || r.acao)}</span>`;
    const ipHtml = r.ip ? `<a class="aud-link mono" href="${esc(link({ busca: r.ip }))}" title="Ver tudo deste IP">${esc(r.ip)}</a>` : '<span class="texto-3">—</span>';
    return `${cab}<tr${risco ? ' class="linha-risco"' : ''}><td class="sem-quebra"><time datetime="${esc(r.em)}" title="${esc(dataCompleta(r.em))}">${fmt(r.em, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</time></td><td class="sem-quebra">${quemHtml}</td><td class="sem-quebra">${oque}</td><td class="quebra">${r.detalhe ? esc(r.detalhe) : '<span class="texto-3">—</span>'}</td><td class="sem-quebra">${ipHtml}</td></tr>`;
  }).join('');
  const navegar = `<nav class="paginacao" aria-label="Páginas da auditoria"><span>${mostrados.length > AUD_POR_PAGINA ? `Registros ${inicio + 1} a ${inicio + trecho.length} de ${mostrados.length}` : plural(mostrados.length, 'registro', 'registros')}${temFiltro ? ' com esses filtros' : ''}</span><span class="acoes">${pagina > 1 ? `<a class="botao botao--secundario botao--pequeno" href="${esc('/auditoria' + consulta({ pagina: pagina - 1 > 1 ? String(pagina - 1) : '' }))}">${ic('esquerda')}Mais recentes</a>` : ''}${pagina < paginas ? `<a class="botao botao--secundario botao--pequeno" href="${esc('/auditoria' + consulta({ pagina: String(pagina + 1) }))}">Mais antigos${ic('direita')}</a>` : ''}</span></nav>`;
  const baixar = mostrados.length ? `<a class="botao botao--secundario" href="${esc('/auditoria/exportar' + consulta({ pagina: '' }))}">${ic('baixar')}Baixar planilha</a>` : '';

  // Corrente da auditoria: confere se algum registro foi mudado, inserido ou apagado direto no arquivo.
  const ig = integridade;
  const selo = !ig ? '' : !ig.ok
    ? alerta('erro', `<strong>A auditoria foi mexida fora da Sonda.</strong> ${esc(ig.problema)}${ig.em ? ` Registro de ${esc(dataCompleta(ig.em))}.` : ''} Os registros a partir daí não são confiáveis. Compare com um backup anterior e veja quem tem acesso à pasta de dados do servidor.`)
    : ig.total ? `<p class="integridade-auditoria">${ic('escudo')}<span><strong>Registros conferidos:</strong> os ${ig.total.toLocaleString('pt-BR')} registros desde ${esc(diaMes(ig.desde))} estão encadeados e nenhum foi alterado, inserido ou apagado.${ig.antigos ? ` Os ${ig.antigos.toLocaleString('pt-BR')} anteriores são de versões sem essa proteção.` : ''} Selo atual: <span class="mono" title="Anote para comparar depois">nº ${ig.ultimo.n} · ${esc(ig.ultimo.h.slice(0, 12))}</span></span></p>` : '';

  return layout('Auditoria', `${cabecalho('Auditoria', { sub: 'Tudo o que foi feito na Sonda, por quem e de onde. Os registros não podem ser apagados pela tela.', acoes: baixar })}${avisos(c)}
${selo}
<dl class="kpis">
  ${kpi('Logins recusados', recusados.length, recusados.length ? `nas últimas 24 horas, de ${plural(ipsRecusa, 'IP', 'IPs')}` : 'nas últimas 24 horas', link({ busca: 'Login recusado', periodo: '24h', acao: '', pessoa: '' }))}
  ${kpi('Eventos de risco', riscos7, 'nos últimos 7 dias', link({ acao: 'risco', periodo: '7d', busca: '', pessoa: '' }))}
  ${kpi('Entradas de IP novo', novos.length, novos.length ? quemNovo : 'ninguém entrou de um IP diferente do costume nos últimos 7 dias', link({ acao: 'acessos', periodo: '7d', busca: '', pessoa: '' }), false)}
</dl>
${formulario}
${trecho.length ? `<div class="tabela-envoltorio" tabindex="0" role="region" aria-label="Registros de auditoria (role para o lado no celular)">
<table class="tabela tabela--densa tabela--rolagem tabela-auditoria">
  <caption class="visualmente-oculto">Registros de auditoria, do mais recente para o mais antigo, separados por dia</caption>
  <thead><tr><th scope="col">Hora</th><th scope="col">Quem</th><th scope="col">O quê</th><th scope="col">Detalhe</th><th scope="col">IP</th></tr></thead>
  <tbody>${linhas}</tbody>
</table></div>
${navegar}` : `<div class="vazio-auditoria"><p>${registros.length ? 'Nenhum registro com esses filtros.' : 'Nenhum registro ainda.'}</p>${temFiltro ? '<a class="botao botao--secundario botao--pequeno" href="/auditoria">Limpar filtros</a>' : ''}</div>`}
<p class="minimo texto-3">Clique em uma pessoa ou em um IP para ver só os registros dela. O arquivo completo fica em <span class="mono">auditoria.jsonl</span>, na pasta de dados.</p>`, c, { ativo: 'auditoria' });
}

// ---------- Configurações ----------
export function telaConfiguracoes(c, resumo = {}) {
  // Com erro, a tela volta com o que a pessoa digitou, não com o que estava salvo.
  const f = c.form || null;
  const empresa = f ? f.empresa ?? '' : preferencias.empresa;
  const fusoAtual = f ? f.fuso ?? '' : preferencias.fuso ?? '';
  const prazo = k => f ? f[`prazo-${CL[k]}`] ?? '' : preferencias.prazos[k];
  const opcoesFuso = [['', `Automático: ${FUSOS[fusoPadrao()] || fusoPadrao()}`], ...Object.entries(FUSOS), ...(FUSOS[FUSO_SERVIDOR] ? [] : [[FUSO_SERVIDOR, `O do servidor (${FUSO_SERVIDOR})`]])];
  const agora = new Date().toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(',', '');
  const ehPadrao = SEV4.every(k => Number(preferencias.prazos[k]) === PRAZOS_SUGERIDOS[k]);
  const bloco = (id, titulo, texto, corpo) => `<section class="ajuste" aria-labelledby="${id}"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="${id}">${titulo}</h2><p>${texto}</p></div><div class="ajuste-campos">${corpo}</div></section>`;

  // Atalhos para os outros ajustes, com o estado de cada um.
  const atalho = (href, icone, titulo, estado, ok) => `<a class="atalho-ajuste" href="${href}">${ic(icone)}<span class="atalho-ajuste-texto"><span class="atalho-ajuste-titulo">${titulo}</span><span class="atalho-ajuste-estado${ok === false ? ' atalho-ajuste-estado--pendente' : ''}">${estado}</span></span>${ic('direita', 'icone--14')}</a>`;
  const canais = resumo.avisos || [];
  const atalhos = [
    atalho('/usuarios', 'usuarios', 'Usuários', resumo.usuarios != null ? plural(resumo.usuarios, 'pessoa com acesso', 'pessoas com acesso') : 'Quem pode entrar'),
    atalho('/endereco', 'globo', 'Endereço e HTTPS', resumo.https ? `HTTPS ligado${resumo.porta ? `, porta ${esc(resumo.porta)}` : ''}` : 'Sem HTTPS: configure antes de usar em rede', !!resumo.https),
    atalho('/avisos', 'sino', 'Avisos', canais.length ? `Ligado: ${esc(canais.join(', '))}` : 'Nenhum canal ligado', canais.length > 0),
    atalho('/chamados', 'chamado', 'Chamados', resumo.chamados ? `Ligado ao ${esc(NOMES_CHAMADO[resumo.chamados] || resumo.chamados)}` : 'Não configurado'),
    atalho('/integracoes', 'terminal', 'Integrações', preferencias.integracoes?.length ? plural(preferencias.integracoes.length, 'chave de pipeline', 'chaves de pipeline') : 'Varredura no pipeline (CI/CD)'),
    atalho('/backup', 'caixa', 'Backup', preferencias.backup?.ativo ? (preferencias.backup.ultimo?.ok === false ? 'O último automático falhou' : `Automático todo dia às ${esc(preferencias.backup.hora)}`) : 'Automático desligado', !!preferencias.backup?.ativo && preferencias.backup.ultimo?.ok !== false),
    atalho('/atualizacoes', 'atualizar', 'Atualizações', `Versão ${esc(versaoAtual.numero || 'de desenvolvimento')}${temNovidade() ? ', há uma nova' : ''}`, !temNovidade()),
  ].join('');

  return layout('Configurações', `${cabecalho('Configurações', { sub: 'Ajustes que valem para todos que usam esta Sonda. Cada mudança fica registrada na auditoria.' })}${avisos(c)}
<form class="ajustes" method="post" action="/configuracoes">${campoCsrf(c)}
  ${bloco('t-empresa', 'Nome da empresa', 'Aparece no menu lateral, nas telas de entrada e no topo do relatório impresso ou salvo em PDF.',
    campo('campo-empresa', 'Nome', `<input class="entrada" name="empresa" type="text" maxlength="60" autocomplete="organization" placeholder="Ex.: Minha Empresa Ltda" value="${esc(empresa)}">`, { opc: true, dica: 'Deixe em branco para não mostrar nome nenhum.' }))}
  ${bloco('t-fuso', 'Fuso horário', 'Vale para as horas das telas, dos relatórios, da auditoria e da agenda das varreduras.',
    `<div class="campo"><label class="campo-rotulo" for="campo-fuso">Fuso</label><span class="selecao"><select class="entrada" id="campo-fuso" name="fuso" aria-describedby="campo-fuso-dica">${opcoesFuso.map(([v, t]) => `<option value="${esc(v)}"${v === fusoAtual ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select>${ic('baixo')}</span><p class="campo-dica" id="campo-fuso-dica">Agora são ${agora} neste fuso.</p></div>`)}
  ${bloco('t-duas-etapas', 'Verificação em duas etapas', 'Além da senha, pede o código de 6 dígitos de um app autenticador no celular. Quem descobrir a senha de alguém não entra sem o celular da pessoa.',
    `<label class="caixa-selecao"><input type="checkbox" name="exigirDuasEtapas" value="1"${(f ? f.exigirDuasEtapas === '1' : preferencias.exigirDuasEtapas) ? ' checked' : ''}><span class="caixa-selecao-texto">Exigir de todos</span><span class="campo-dica">Quem ainda não ligou fica preso na tela de ligar até ligar. Para exigir, ligue primeiro na sua conta. ${c.u.duasEtapas?.ativo ? 'A sua já está ligada.' : '<a href="/conta/duas-etapas">Ligar na minha conta</a>.'}</span></label>`)}
  ${bloco('t-retencao', 'Guardar os detalhes das varreduras', 'Evidências e endereços testados podem ter dados pessoais (LGPD). Passado o prazo, eles são apagados; ficam o tipo de cada falha e as contagens, então a evolução, o tempo de correção e as notas continuam certos. A última varredura de cada sistema fica sempre inteira.',
    `<div class="campo"><label class="campo-rotulo" for="campo-retencao">Guardar por</label><span class="selecao"><select class="entrada" id="campo-retencao" name="retencao" aria-describedby="campo-retencao-dica">${[[0, 'Para sempre'], [6, '6 meses'], [12, '12 meses'], [24, '24 meses'], [36, '36 meses']].map(([m, t]) => `<option value="${m}"${String(m) === String(f ? f.retencao || 0 : preferencias.retencao?.meses || 0) ? ' selected' : ''}>${t}</option>`).join('')}</select>${ic('baixo')}</span><p class="campo-dica" id="campo-retencao-dica">${preferencias.retencao?.ultima ? `Conferido pela última vez em ${fmt(preferencias.retencao.ultima, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(',', '')}.` : 'Conferido uma vez por dia.'}</p></div>`)}
  ${bloco('t-prazos', 'Prazo para corrigir', 'Contado da primeira varredura que encontrou a falha. Passou do prazo, ela aparece como atrasada no relatório e na visão geral. Falha em correção continua contando; falso positivo e risco aceito não têm prazo.',
    `<fieldset class="formulario-grupo"><legend class="visualmente-oculto">Prazo para corrigir, em dias</legend>
      <div class="prazos-linha">${SEV4.map(k => `<div class="campo"><label class="campo-rotulo" for="prazo-${CL[k]}">${gravidade(k)}</label><span class="entrada-sufixo"><input class="entrada num" id="prazo-${CL[k]}" name="prazo-${CL[k]}" type="number" inputmode="numeric" min="1" max="3650" required value="${esc(prazo(k))}"><span class="entrada-sufixo-texto" aria-hidden="true">dias</span></span></div>`).join('')}</div>
    </fieldset>
    <p class="campo-dica prazos-padrao">${ehPadrao ? 'Usando os prazos sugeridos.' : `Sugeridos: ${SEV4.map(k => `${MINUSC[k][0]} ${PRAZOS_SUGERIDOS[k]}`).join(', ')} dias.`}${ehPadrao ? '' : ' <button class="botao-link" type="submit" form="form-prazos-padrao">Voltar aos sugeridos</button>'}</p>`)}
  <div class="ajustes-rodape"><button class="botao botao--primario" type="submit">Salvar ajustes</button></div>
</form>
<form id="form-prazos-padrao" method="post" action="/configuracoes/prazos-sugeridos" hidden>${campoCsrf(c)}</form>
<section class="secao" aria-labelledby="t-outros">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-outros">Outros ajustes</h2></div>
  <nav class="atalhos-ajuste" aria-labelledby="t-outros">${atalhos}</nav>
</section>`, c, { ativo: 'configuracoes' });
}

// ---------- Backup ----------
const tamanhoArq = n => n < 1048576 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1048576).toFixed(1).replace('.', ',')} MB`;
export function telaBackup(c, { b = {}, guardados = [], pasta = '', antes = '', inicializador = true, rodando = 0, minimo = 12 }) {
  const f = c.alvo === 'automatico' ? c.form || null : null;
  const erroEm = alvo => c.alvo === alvo && c.erro ? alerta('erro', esc(c.erro)) : '';
  const bloco = (id, titulo, texto, corpo, extra = '') => `<section class="ajuste${extra}" aria-labelledby="${id}"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="${id}">${titulo}</h2>${texto}</div><div class="ajuste-campos">${corpo}</div></section>`;
  const senhas = (rotulo, dica, salva = false) => `<div class="duas-colunas">
      ${campo(`${rotulo}-1`, 'Senha do backup', `<input class="entrada" id="${rotulo}-1" name="senhaBackup" type="password" maxlength="200" autocomplete="new-password"${salva ? ' placeholder="••••••••  (salva)"' : ` required minlength="${minimo}"`}>`)}
      ${campo(`${rotulo}-2`, 'Repita a senha', `<input class="entrada" id="${rotulo}-2" name="senhaBackup2" type="password" maxlength="200" autocomplete="new-password"${salva ? '' : ` required minlength="${minimo}"`}>`)}
    </div>
    <p class="campo-dica senha-backup-dica">${dica}</p>`;
  const minhaSenha = id => campo(id, 'Sua senha da Sonda', `<input class="entrada" id="${id}" name="minhaSenha" type="password" autocomplete="current-password" required>`, { dica: 'Para confirmar que é você.' });

  // Situação no topo: o que acontece se o servidor parar hoje.
  const u = b.ultimo;
  const proximo = b.ativo && b.hora ? proximaExecucao({ freq: 'diaria', hora: b.hora }, new Date(b.ultimaTentativa || b.desde || Date.now())) : null;
  const situacao = !b.ativo
    ? alerta('aviso', `<strong>Backup automático desligado.</strong> Se o disco do servidor falhar, as varreduras, os usuários e o histórico se perdem. Ligue abaixo, ou baixe um backup de vez em quando.`)
    : u && !u.ok ? alerta('erro', `<strong>O último backup automático falhou</strong> (${relativa(u.em)}): ${esc(u.detalhe)}`)
      : u ? alerta('sucesso', `<strong>Último backup automático ${relativa(u.em)}</strong> (${tamanhoArq(u.tamanho)}). Próximo: ${diaMes(proximo.toISOString())} às ${esc(b.hora)}.`)
        : alerta('info', `Backup automático ligado. O primeiro sai ${diaMes(proximo.toISOString())} às ${esc(b.hora)}.`);

  const lista = guardados.length ? `<div class="backups-lista"><p class="formulario-grupo-titulo">Guardados no servidor</p><ul class="lista-simples">${guardados.map(g => `<li class="backup-item"><span class="backup-item-nome"><span class="mono">${esc(g.nome)}</span><span class="minimo texto-3">${tamanhoArq(g.tamanho)} · ${relativa(g.em)}</span></span><form method="post" action="/backup/arquivo">${campoCsrf(c)}<input type="hidden" name="nome" value="${esc(g.nome)}"><button class="botao botao--secundario botao--pequeno" type="submit">${ic('baixar')}Baixar</button></form></li>`).join('')}</ul></div>` : '';

  return layout('Backup', `${cabecalho('Backup', { sub: 'Uma cópia de tudo o que a Sonda guarda, num arquivo protegido por senha. Serve para voltar atrás ou para mudar de servidor.' })}${avisos({ ...c, erro: c.alvo ? '' : c.erro })}
${situacao}
<div class="ajustes">
  ${bloco('t-automatico', 'Backup automático', `<p>Todo dia no horário escolhido, a Sonda gera um backup e guarda os mais recentes no próprio servidor, em <span class="mono">${esc(pasta)}</span>.</p><p>Se o servidor se perder, esses backups vão junto: de vez em quando baixe um e guarde em outro lugar.</p>`, `
    <form class="formulario" method="post" action="/backup/automatico">${campoCsrf(c)}
      ${erroEm('automatico')}
      <label class="caixa-selecao"><input type="checkbox" name="ativo" value="1"${(f ? f.ativo === '1' : b.ativo) ? ' checked' : ''}><span class="caixa-selecao-texto">Fazer backup todo dia</span></label>
      <div class="duas-colunas">
        ${campo('backup-hora', 'Horário', `<input class="entrada num" id="backup-hora" name="hora" type="time" value="${esc(f ? f.hora : b.hora || '03:00')}">`, { dica: 'Escolha um horário sem varredura agendada.' })}
        ${campo('backup-manter', 'Guardar os últimos', `<span class="entrada-sufixo"><input class="entrada num" id="backup-manter" name="manter" type="number" min="1" max="90" value="${esc(f ? f.manter : b.manter || 7)}"><span class="entrada-sufixo-texto" aria-hidden="true">backups</span></span>`, { dica: 'Os mais antigos são apagados.' })}
      </div>
      ${senhas('backup-auto', b.senha ? 'Salva. Preencha só para trocar (vale para os próximos).' : `Mínimo de ${minimo} caracteres. Guarde num cofre de senhas: sem ela, ninguém restaura.`, !!b.senha)}
      <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar</button>${b.senha ? `<button class="botao botao--secundario" type="submit" name="agora" value="1">${ic('play')}Salvar e fazer um agora</button>` : ''}</div>
      ${lista}
    </form>`)}
  ${bloco('t-baixar', 'Baixar um backup agora', `<p>Gera o arquivo na hora, com uma senha só dele. Bom antes de uma mudança grande ou para guardar fora do servidor.</p><p>Leva usuários, sistemas (com as senhas de teste, cifradas), varreduras, tratamentos das falhas, ajustes, avisos, auditoria e o certificado HTTPS gerado pela Sonda. Porta e HTTPS do instalador não vão: são desta máquina.</p>`, `
    <form class="formulario" method="post" action="/backup/baixar">${campoCsrf(c)}
      ${erroEm('baixar')}
      ${senhas('backup-baixar', `Mínimo de ${minimo} caracteres. Quem tiver o arquivo e a senha entra na Sonda como qualquer usuário do backup.`)}
      ${minhaSenha('backup-baixar-minha')}
      <div class="formulario-acoes"><button class="botao botao--primario" type="submit">${ic('baixar')}Gerar e baixar</button></div>
    </form>`)}
  ${bloco('t-restaurar', 'Restaurar', `<p>Troca <strong>todos</strong> os dados desta Sonda pelos do backup. Todo mundo sai e entra de novo com os usuários e senhas do backup.</p><p>Os dados de agora não são apagados: ficam guardados em <span class="mono">${esc(antes)}</span>.</p>`, `
    <form class="formulario" method="post" action="/backup/restaurar" enctype="multipart/form-data">${campoCsrf(c)}
      ${erroEm('restaurar')}
      ${!inicializador ? alerta('aviso', 'A Sonda não está rodando como serviço, e a restauração precisa reiniciá-la. Inicie pelo serviço para restaurar.') : rodando ? alerta('aviso', `${plural(rodando, 'varredura rodando', 'varreduras rodando')} agora. Espere terminar para restaurar.`) : ''}
      ${campo('backup-arquivo', 'Arquivo do backup', '<input class="entrada" id="backup-arquivo" name="arquivo" type="file" accept=".sonda-backup" required>')}
      ${campo('backup-restaurar-senha', 'Senha do backup', '<input class="entrada" id="backup-restaurar-senha" name="senhaBackup" type="password" maxlength="200" autocomplete="off" required>')}
      ${minhaSenha('backup-restaurar-minha')}
      <label class="caixa-selecao"><input type="checkbox" name="confirmo" value="1" required><span class="caixa-selecao-texto">Entendo que os dados de agora serão substituídos pelos do backup</span></label>
      <div class="formulario-acoes"><button class="botao botao--perigo-cheio" type="submit">Restaurar e reiniciar</button></div>
    </form>`, ' ajuste--perigo')}
</div>`, c, { ativo: 'backup' });
}
// Depois de mandar restaurar: a Sonda reinicia; a página volta sozinha para a entrada.
export const telaRestaurando = r => acesso('Restaurando', `${marcaAcesso}
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Restaurando o backup</h1>
  <p class="acesso-texto">Backup de ${esc(dataCompleta(r.criadoEm))}${r.empresa ? `, de ${esc(r.empresa)}` : ''}: ${plural(r.usuarios, 'usuário', 'usuários')} e ${plural(r.varreduras, 'varredura', 'varreduras')}.</p>
  <p class="acesso-texto">A Sonda está reiniciando com esses dados. Em alguns segundos esta página vai para a entrada: use um usuário e senha do backup.</p>
  <a class="botao botao--primario botao--bloco" href="/login?ok=restaurado">Ir para a entrada</a>
</div>`, { refresh: '6; url=/login?ok=restaurado' });

// ---------- Avisos ----------
export function telaAvisos(c, { av = {}, sugestao = '', responsaveis = 0 }) {
  const f = c.form || null;
  const val = (campoForm, salvo) => esc(f ? f[campoForm] ?? '' : salvo ?? '');
  const marcado = (campoForm, salvo) => (f ? f[campoForm] === '1' : !!salvo) ? ' checked' : '';
  const e = av.email || {}; const t = av.teams || {}; const g = av.telegram || {}; const sk = av.slack || {}; const w = av.webhook || {};
  const sel = (id, nome, rotulo, opcoes, atual) => `<div class="campo"><label class="campo-rotulo" for="${id}">${rotulo}</label><span class="selecao"><select class="entrada" id="${id}" name="${nome}">${opcoes.map(([v, x]) => `<option value="${v}"${atual === v ? ' selected' : ''}>${x}</option>`).join('')}</select>${ic('baixo')}</span></div>`;
  const salvo = '••••••••  (salvo)';
  const CANAIS = [['email', 'E-mail', e, 'emailAtivo'], ['teams', 'Microsoft Teams', t, 'teamsAtivo'], ['telegram', 'Telegram', g, 'telegramAtivo'], ['slack', 'Slack', sk, 'slackAtivo'], ['webhook', 'Webhook', w, 'webhookAtivo']];
  const ligado = (campoAtivo, x) => f ? f[campoAtivo] === '1' : !!x.ativo;

  // Situação de cada canal, em uma linha: ligado ou não e como foi o último envio.
  const situacao = (canal, x) => {
    const est = av.estado?.[canal];
    if (!x.ativo) return { selo: '<span class="selo selo--contorno">Desligado</span>', linha: 'Não envia nada.' };
    if (!est) return { selo: '<span class="selo selo--marca">Ligado</span>', linha: 'Ainda não enviou nenhum aviso. Mande um teste.' };
    return est.ok ? { selo: `<span class="selo selo--sucesso">${ic('check')}Funcionando</span>`, linha: `Último envio deu certo ${relativa(est.em)}.` }
      : { selo: `<span class="selo selo--erro">${ic('aviso')}Com erro</span>`, linha: `O último envio falhou ${relativa(est.em)}.`, erro: est.detalhe };
  };
  const cartoes = CANAIS.map(([canal, nome, x]) => {
    const s = situacao(canal, x);
    return `<a class="canal-cartao${s.erro ? ' canal-cartao--erro' : ''}" href="#canal-${canal}"><span class="canal-cartao-topo"><span class="canal-cartao-nome">${nome}</span>${s.selo}</span><span class="canal-cartao-linha">${s.linha}</span></a>`;
  }).join('');
  const nenhum = CANAIS.every(([, , x]) => !x.ativo);

  const bloco = (id, titulo, texto, corpo, extra = '') => `<section class="ajuste${extra}" aria-labelledby="${id}"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="${id}">${titulo}</h2>${texto}</div><div class="ajuste-campos">${corpo}</div></section>`;
  // Canal desligado mostra só a caixa de ligar; os campos aparecem ao marcar (CSS :has, sem JavaScript).
  const canal = (canalId, nome, x, campoAtivo, rotuloLigar, ajuda, campos) => {
    const s = situacao(canalId, x);
    return `<section class="ajuste canal" id="canal-${canalId}" aria-labelledby="t-${canalId}"><div class="ajuste-texto"><h2 class="ajuste-titulo canal-titulo" id="t-${canalId}">${nome} ${s.selo}</h2>${ajuda}</div><div class="ajuste-campos">
    <label class="caixa-selecao canal-ligar"><input type="checkbox" name="${campoAtivo}" value="1"${ligado(campoAtivo, x) ? ' checked' : ''}><span class="caixa-selecao-texto">${rotuloLigar}</span></label>
    <div class="canal-campos">${campos}
      ${s.erro ? alerta('erro', `<strong>O último envio falhou</strong> (${relativa(av.estado[canalId].em)}): ${esc(s.erro)}`) : x.ativo ? `<p class="pequeno texto-3 estado-aviso">${s.linha}</p>` : ''}
      <div class="formulario-acoes"><button class="botao botao--secundario botao--pequeno" type="submit" name="testar" value="${canalId}">${ic('sino')}Salvar e enviar teste</button></div>
    </div></div></section>`;
  };

  return layout('Avisos', `${cabecalho('Avisos', { sub: 'Quem fica sabendo quando a Sonda encontra falha nova, quando uma varredura agendada falha e quando um prazo vence.' })}${avisos(c)}
<nav class="canais-resumo" aria-label="Situação dos canais">${cartoes}</nav>
${nenhum ? alerta('aviso', '<strong>Nenhum canal ligado.</strong> A Sonda não avisa ninguém, nem quando uma varredura agendada falha. Ligue pelo menos um canal abaixo.') : ''}
<form class="ajustes form-avisos" method="post" action="/avisos">${campoCsrf(c)}
  <button class="visualmente-oculto" type="submit" tabindex="-1" aria-hidden="true">Salvar</button>
  ${bloco('t-quando', 'Quando avisar', `<p>Falha nova é a que não estava na varredura anterior do mesmo sistema. Falso positivo e risco aceito não avisam. Varredura agendada que falha sempre avisa.</p>`, `
  ${sel('avisos-minimo', 'minimo', 'Avisar falhas novas a partir de', SEV4.map(k => [k, `${ROTULO[k]}${k === 'baixa' ? ' (todas)' : ' ou mais grave'}`]), f ? f.minimo : av.minimo || 'alta')}
  <label class="caixa-selecao"><input type="checkbox" name="manuais" value="1"${marcado('manuais', av.manuais)}><span class="caixa-selecao-texto">Avisar também nas varreduras iniciadas à mão</span><span class="campo-dica">Sem isso, só as agendadas avisam.</span></label>
  <label class="caixa-selecao"><input type="checkbox" name="atrasadas" value="1"${marcado('atrasadas', av.atrasadas ?? true)}><span class="caixa-selecao-texto">Resumo semanal das falhas atrasadas</span><span class="campo-dica">Toda segunda às 8h, se alguma falha passou do prazo.</span></label>
  <label class="caixa-selecao"><input type="checkbox" name="certificados" value="1"${marcado('certificados', av.certificados ?? true)}><span class="caixa-selecao-texto">Certificado HTTPS perto de vencer</span><span class="campo-dica">Todo dia às 8h confere o certificado de cada sistema cadastrado e o da própria Sonda. Avisa com 30, 15, 7 e 1 dia de antecedência, e se já venceu.</span></label>
  <label class="caixa-selecao"><input type="checkbox" name="executivo" value="1"${marcado('executivo', av.executivo)}><span class="caixa-selecao-texto">Resumo executivo todo mês</span><span class="campo-dica">Dia 1 às 8h: falhas abertas, corrigidas e atrasadas dos últimos 30 dias, com o link do relatório executivo para imprimir.</span></label>`)}
  ${bloco('t-link', 'Link nos avisos', `<p>Cada aviso traz o link do relatório. Use o endereço que a equipe abre no navegador.</p>`,
    campo('avisos-endereco', 'Endereço da Sonda', `<input class="entrada entrada--mono" name="endereco" type="url" maxlength="200" spellcheck="false" autocapitalize="none" placeholder="https://sonda.empresa.com.br" value="${val('endereco', av.endereco || sugestao)}">`))}

  ${canal('email', 'E-mail', e, 'emailAtivo', 'Enviar por e-mail', `<p>Funciona com Microsoft 365, Gmail (com senha de app) ou o servidor de e-mail da empresa.</p><p>${responsaveis ? `${plural(responsaveis, 'sistema tem', 'sistemas têm')} responsável cadastrado: ${responsaveis === 1 ? 'ele recebe' : 'cada um recebe'} por aqui só o que é do seu sistema.` : 'Em <a href="/sistemas">Sistemas</a>, cada sistema pode ter um responsável, que recebe por aqui só o que é dele.'}</p>`, `
  <div class="duas-colunas">
    ${campo('smtp-servidor', 'Servidor SMTP', `<input class="entrada entrada--mono" name="smtpServidor" type="text" maxlength="200" spellcheck="false" autocapitalize="none" placeholder="smtp.office365.com" value="${val('smtpServidor', e.servidor)}">`)}
    ${campo('smtp-porta', 'Porta', `<input class="entrada num" name="smtpPorta" type="number" min="1" max="65535" value="${val('smtpPorta', e.porta || 587)}">`)}
  </div>
  ${sel('smtp-seguranca', 'smtpSeguranca', 'Criptografia', [['starttls', 'STARTTLS (normalmente porta 587)'], ['tls', 'TLS direto (normalmente porta 465)'], ['nenhuma', 'Nenhuma (só servidor interno, sem senha)']], f ? f.smtpSeguranca : e.seguranca || 'starttls')}
  <div class="duas-colunas">
    ${campo('smtp-usuario', 'Usuário', `<input class="entrada" name="smtpUsuario" type="text" maxlength="200" autocomplete="off" autocapitalize="none" spellcheck="false" value="${val('smtpUsuario', e.usuario)}">`, { opc: true })}
    ${campo('smtp-senha', 'Senha', `<input class="entrada" name="smtpSenha" type="password" maxlength="200" autocomplete="new-password"${e.senha ? ` placeholder="${salvo}"` : ''}>`, { opc: true })}
  </div>
  ${campo('smtp-de', 'Remetente', `<input class="entrada" name="smtpDe" type="email" maxlength="200" placeholder="sonda@empresa.com.br" value="${val('smtpDe', e.de)}">`)}
  ${campo('smtp-para', 'Destinatários', `<input class="entrada" name="smtpPara" type="text" maxlength="1000" placeholder="ti@empresa.com.br, seguranca@empresa.com.br" value="${val('smtpPara', e.para)}">`, { opc: true, dica: 'Recebem os avisos de todos os sistemas. Separados por vírgula, até 20. Em branco, só os responsáveis de cada sistema recebem.' })}
  <label class="caixa-selecao"><input type="checkbox" name="smtpInseguro" value="1"${marcado('smtpInseguro', e.inseguro)}><span class="caixa-selecao-texto">Aceitar certificado interno</span><span class="campo-dica">Se o servidor de e-mail usa certificado da própria empresa.</span></label>`)}

  ${canal('teams', 'Microsoft Teams', t, 'teamsAtivo', 'Enviar para um canal do Teams', `<p>No canal do Teams: <strong>···</strong> → <strong>Fluxos de trabalho</strong> → "Enviar alertas de webhook para um canal". Copie o endereço que o fluxo gera e cole ao lado.</p>`,
    campo('teams-url', 'Endereço do webhook', `<input class="entrada entrada--mono" name="teamsUrl" type="password" maxlength="1000" autocomplete="off"${t.url ? ` placeholder="${salvo}"` : ''}>`))}

  ${canal('telegram', 'Telegram', g, 'telegramAtivo', 'Enviar pelo Telegram', `<p>Crie o bot com o <span class="mono">@BotFather</span>, coloque-o no grupo e mande uma mensagem lá. O número do chat aparece em <span class="mono">api.telegram.org/bot&lt;token&gt;/getUpdates</span> (o de grupo começa com <span class="mono">-</span>). Em canal, use <span class="mono">@nome_do_canal</span> e deixe o bot como administrador.</p>`, `
  <div class="duas-colunas">
    ${campo('telegram-token', 'Token do bot', `<input class="entrada entrada--mono" name="telegramToken" type="password" maxlength="100" autocomplete="off"${g.token ? ` placeholder="${salvo}"` : ''}>`)}
    ${campo('telegram-chat', 'Chat', `<input class="entrada entrada--mono" name="telegramChat" type="text" maxlength="40" spellcheck="false" placeholder="-1001234567890" value="${val('telegramChat', g.chat)}">`)}
  </div>`)}

  ${canal('slack', 'Slack', sk, 'slackAtivo', 'Enviar para um canal do Slack', `<p>No Slack, crie um app em <span class="mono">api.slack.com/apps</span>, ligue <strong>Incoming Webhooks</strong> e escolha o canal. Copie o endereço gerado (<span class="mono">hooks.slack.com/services/…</span>) e cole ao lado.</p>`,
    campo('slack-url', 'Endereço do webhook', `<input class="entrada entrada--mono" name="slackUrl" type="password" maxlength="1000" autocomplete="off"${sk.url ? ` placeholder="${salvo}"` : ''}>`))}

  ${canal('webhook', 'Webhook', w, 'webhookAtivo', 'Enviar para outro sistema (webhook)', `<p>Para ligar a Sonda a qualquer ferramenta: Google Chat, Discord, n8n, Power Automate, Zabbix ou um sistema da empresa. Cada aviso vai num POST com JSON, com os campos <span class="mono">titulo</span>, <span class="mono">linhas</span>, <span class="mono">texto</span> (tudo junto), <span class="mono">link</span> e <span class="mono">enviadoEm</span>.</p>
<p>Com segredo, vai também o cabeçalho <span class="mono">X-Sonda-Assinatura: sha256=…</span> (HMAC-SHA256 do corpo) para o destino conferir que veio da Sonda.</p>`, `
  ${campo('webhook-url', 'Endereço', `<input class="entrada entrada--mono" name="webhookUrl" type="password" maxlength="1000" autocomplete="off"${w.url ? ` placeholder="${salvo}"` : ' placeholder="https://automacao.empresa.com.br/sonda"'}>`, { dica: 'Fica cifrado, porque muitos endereços de webhook já levam uma chave.' })}
  ${campo('webhook-segredo', 'Segredo para assinar', `<input class="entrada entrada--mono" name="webhookSegredo" type="password" maxlength="200" autocomplete="new-password"${w.segredo ? ` placeholder="${salvo}"` : ''}>`, { opc: true })}
  ${w.segredo ? `<label class="caixa-selecao"><input type="checkbox" name="webhookSemSegredo" value="1"><span class="caixa-selecao-texto">Parar de assinar (apagar o segredo)</span></label>` : ''}`)}

  <div class="ajustes-rodape"><div class="ajustes-rodape-botao"><button class="botao botao--primario" type="submit">Salvar avisos</button><p class="minimo texto-3">Senha do e-mail, webhook e token do bot ficam cifrados no servidor e nunca voltam para a tela: com "(salvo)" no campo, deixe em branco para manter. Os avisos levam só o título das falhas, sem detalhes técnicos. A agenda das varreduras fica em <a href="/sistemas">Sistemas</a>.</p></div></div>
</form>`, c, { ativo: 'avisos' });
}

// ---------- Chamados ----------
export function telaChamados(c, { ch = {} }) {
  const f = c.form || null;
  const val = (k, salvo) => esc(f ? f[k] ?? '' : salvo ?? '');
  const tipo = f ? f.tipo : ch.tipo || '';
  const salvo = '••••••••  (salvo)';
  const opcao = (v, t) => `<label class="opcao-chamado"><input type="radio" name="tipo" value="${v}"${tipo === v ? ' checked' : ''}><span>${t}</span></label>`;
  return layout('Chamados', `${cabecalho('Chamados', { sub: 'Abra um chamado no Jira, no GLPI ou no Azure DevOps direto da falha, com o risco, a correção e os locais.' })}${avisos(c)}
<div class="grade-lateral grade-lateral--larga">
<form class="formulario form-chamados" method="post" action="/chamados">${campoCsrf(c)}
  <button class="visualmente-oculto" type="submit" tabindex="-1" aria-hidden="true">Salvar</button>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Sistema de chamados</legend>
    <div class="opcoes-chamado">${opcao('', 'Nenhum')}${opcao('jira', 'Jira')}${opcao('glpi', 'GLPI')}${opcao('azure', 'Azure DevOps')}</div>
  </fieldset>
  <fieldset class="formulario-grupo so-chamado"><legend class="formulario-grupo-titulo">Onde abrir</legend>
    ${campo('ch-url', 'Endereço', `<input class="entrada entrada--mono" name="url" type="url" maxlength="300" spellcheck="false" autocapitalize="none" inputmode="url" placeholder="https://empresa.atlassian.net" value="${val('url', ch.url)}">`, { dica: 'Jira: https://empresa.atlassian.net (ou o endereço do Jira da empresa). GLPI: o endereço da API, terminado em /apirest.php. Azure DevOps: https://dev.azure.com/organizacao.' })}
    <div class="duas-colunas">
      ${campo('ch-projeto', 'Projeto', `<input class="entrada" name="projeto" type="text" maxlength="64" spellcheck="false" placeholder="SEG" value="${val('projeto', ch.projeto)}">`, { dica: 'Jira: a chave (SEG). Azure DevOps: o nome. GLPI: deixe em branco.' })}
      ${campo('ch-tipo-item', 'Tipo de item', `<input class="entrada" name="tipoItem" type="text" maxlength="40" spellcheck="false" placeholder="Bug" value="${val('tipoItem', ch.tipoItem)}">`, { opc: true, dica: 'Como aparece no projeto: Bug, Tarefa, Task... Em branco: Bug. No GLPI vira incidente.' })}
    </div>
  </fieldset>
  <fieldset class="formulario-grupo so-chamado"><legend class="formulario-grupo-titulo">Acesso</legend>
    <div class="duas-colunas">
      ${campo('ch-usuario', 'E-mail ou usuário (só Jira)', `<input class="entrada" name="usuario" type="text" maxlength="200" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="sonda@empresa.com.br" value="${val('usuario', ch.usuario)}">`, { opc: true, dica: 'Jira Cloud: o e-mail da conta do token. Jira da empresa com token pessoal: deixe em branco.' })}
      ${campo('ch-token', 'Token', `<input class="entrada entrada--mono" name="token" type="password" maxlength="1000" autocomplete="new-password"${ch.token ? ` placeholder="${salvo}"` : ''}>`, { dica: 'Jira: token de API. GLPI: user token (Preferências → Chaves de acesso remoto). Azure DevOps: Personal Access Token com permissão Work Items: Read &amp; Write.' })}
    </div>
    ${campo('ch-app-token', 'App token (só GLPI)', `<input class="entrada entrada--mono" name="appToken" type="password" maxlength="200" autocomplete="off"${ch.appToken ? ` placeholder="${salvo}"` : ''}>`, { opc: true, dica: 'Se o cliente da API no GLPI exige um.' })}
    <label class="caixa-selecao"><input type="checkbox" name="inseguro" value="1"${(f ? f.inseguro === '1' : ch.inseguro) ? ' checked' : ''}><span class="caixa-selecao-texto">Aceitar certificado interno</span><span class="campo-dica">Se o servidor de chamados usa certificado da própria empresa.</span></label>
  </fieldset>
  <fieldset class="formulario-grupo so-chamado"><legend class="formulario-grupo-titulo">Automático</legend>
    <label class="caixa-selecao"><input type="checkbox" name="autoAtivo" value="1"${(f ? f.autoAtivo === '1' : ch.auto?.ativo) ? ' checked' : ''}><span class="caixa-selecao-texto">Abrir chamado sozinho para falha nova</span><span class="campo-dica">Ao fim de cada varredura, para cada falha que não estava na anterior e ainda não tem chamado. No máximo ${10} por varredura.</span></label>
    <div class="campo"><label class="campo-rotulo" for="auto-minimo">A partir da gravidade</label><span class="selecao"><select class="entrada" id="auto-minimo" name="autoMinimo">${SEV4.map(k => `<option value="${k}"${(f ? f.autoMinimo : ch.auto?.minimo || 'alta') === k ? ' selected' : ''}>${ROTULO[k]}${k === 'baixa' ? ' (todas)' : ' ou mais grave'}</option>`).join('')}</select>${ic('baixo')}</span></div>
    <label class="caixa-selecao"><input type="checkbox" name="autoComentar" value="1"${(f ? f.autoComentar === '1' : ch.auto?.comentar) ? ' checked' : ''}><span class="caixa-selecao-texto">Comentar no chamado quando a falha sumir</span><span class="campo-dica">Quando a varredura seguinte (ou o "Testar de novo") não encontra mais a falha, a Sonda escreve no chamado para a equipe conferir e fechar.</span></label>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar</button><button class="botao botao--secundario so-chamado" type="submit" name="testar" value="1">${ic('check')}Salvar e testar a conexão</button></div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>No relatório, cada falha aberta ganha o botão <strong>Abrir chamado</strong>. O chamado leva o título, a gravidade, o risco, como corrigir, os locais e o link do relatório. A falha passa para <strong>Em correção</strong> com o número do chamado, e o link fica na falha.</p>
  <p>O teste da conexão só confere o acesso ao projeto: não cria nada.</p>
  <h2 class="lado-titulo mt-4">Segurança</h2>
  <p>Os tokens ficam cifrados no servidor e nunca voltam para a tela. Se o sistema ou o endereço mudar, o token precisa ser digitado de novo, para não ir para outro lugar. Use uma conta só para a Sonda, que só cria itens no projeto.</p>
  <p>O chamado não leva as evidências das falhas, só onde elas estão.</p>
</aside>
</div>`, c, { ativo: 'chamados' });
}

// ---------- Descobrir sistemas (nomes do domínio nos certificados públicos) ----------
export function telaDescoberta(c, { d = {}, rodando = null, sugerido = '', cadastrado = () => false }) {
  const f = c.form || null;
  const dominio = f ? f.dominio : d.dominio || sugerido;
  const nomes = d.nomes || [];
  const ativos = nomes.filter(x => x.ip); const fora = nomes.filter(x => !x.ip);
  const pendentes = ativos.filter(x => !cadastrado(x.nome));
  const tomaveis = nomes.filter(x => x.tomada);
  const ordem = (a, b) => Number(!!b.tomada) - Number(!!a.tomada) || Number(!!b.novo) - Number(!!a.novo) || Number(!!b.atencao) - Number(!!a.atencao) || a.nome.localeCompare(b.nome);
  const linha = x => {
    const ja = cadastrado(x.nome);
    return `<tr><td><div class="celula-linha"><span class="mono">${esc(x.nome)}</span>${x.novo ? '<span class="selo selo--marca">novo</span>' : ''}${x.atencao ? `<span class="selo selo--aviso" title="O nome parece de ambiente de teste, antigo ou de administração">${ic('aviso')}atenção</span>` : ''}${x.tomada ? `<span class="selo selo--erro">${ic('aviso')}pode ser tomado</span>` : ''}</div>${x.tomada ? `<span class="minimo texto-erro">${esc(x.tomada.motivo)}</span>` : ''}</td>
<td class="mono texto-2">${x.ip ? esc(x.ip) : '<span class="texto-3">não responde</span>'}</td>
<td class="texto-2 sem-quebra">${x.primeiro ? esc(x.primeiro.split('-').reverse().join('/')) : '—'}</td>
<td>${ja ? `<span class="selo selo--sucesso">${ic('check')}Cadastrado</span>` : x.ip ? `<a class="botao botao--secundario botao--pequeno" href="/sistemas/novo?url=${encodeURIComponent('https://' + x.nome)}&amp;nome=${encodeURIComponent(x.nome)}">${ic('mais')}Cadastrar</a>` : ''}</td></tr>`;
  };
  const tabela = lista => `<div class="tabela-envoltorio" tabindex="0" role="region" aria-label="Nomes encontrados"><table class="tabela tabela--densa"><thead><tr><th scope="col">Nome</th><th scope="col">Endereço no DNS</th><th scope="col">Primeiro certificado</th><th scope="col"><span class="visualmente-oculto">Ação</span></th></tr></thead><tbody>${[...lista].sort(ordem).map(linha).join('')}</tbody></table></div>`;
  const resultado = rodando ? `<div class="alerta alerta--info" role="status">${ic('relogio')}<div><strong>Procurando nomes de ${esc(rodando.dominio)}…</strong> Pode levar alguns minutos num domínio grande. Esta página recarrega sozinha.</div></div>`
    : d.erro ? alerta('erro', `<strong>A busca falhou</strong> (${relativa(d.erroEm)}): ${esc(d.erro)}`)
    : !nomes.length ? (d.em ? '<p class="texto-3">Nenhum nome encontrado nos certificados públicos deste domínio.</p>' : '')
    : `<section class="secao" aria-labelledby="t-achados">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-achados">${plural(ativos.length, 'nome responde', 'nomes respondem')} no DNS${pendentes.length ? ` · ${plural(pendentes.length, 'não está cadastrado', 'não estão cadastrados')}` : ''}</h2><span class="minimo texto-3">${esc(d.dominio)} · ${relativa(d.em)}</span></div>
  ${tomaveis.length ? alerta('erro', `<strong>${plural(tomaveis.length, 'nome pode ser tomado', 'nomes podem ser tomados')} por qualquer pessoa</strong>: ${tomaveis.slice(0, 5).map(x => `<span class="mono">${esc(x.nome)}</span>`).join(', ')}${tomaveis.length > 5 ? ' e outros' : ''}.<span class="alerta-detalhe">O nome aponta para um serviço de nuvem que não existe mais. Quem criar o serviço com esse nome passa a responder pela empresa. Apague o registro CNAME no DNS.</span>`) : ''}
  ${pendentes.some(x => x.atencao) ? alerta('aviso', `<strong>${plural(pendentes.filter(x => x.atencao).length, 'nome parece', 'nomes parecem')} de homologação, teste, sistema antigo ou administração</strong> e não ${pendentes.filter(x => x.atencao).length === 1 ? 'está cadastrado' : 'estão cadastrados'}. Esses costumam ser esquecidos, sem atualização e com senha fraca.`) : ''}
  ${ativos.length ? tabela(ativos) : ''}
  ${fora.length ? `<details class="mt-4"${fora.some(x => x.tomada) ? ' open' : ''}><summary>${plural(fora.length, 'nome não responde mais', 'nomes não respondem mais')} no DNS</summary>${tabela(fora)}</details>` : ''}
</section>`;
  return layout('Descobrir sistemas', `${cabecalho('Descobrir sistemas', { sobre: migalha('/sistemas', 'Sistemas', 'Descobrir'), sub: 'Todo site com HTTPS público ganha um registro nos certificados públicos. A Sonda procura os nomes do domínio da empresa e mostra os que ainda não estão cadastrados.' })}${avisos(c)}
<div class="grade-lateral grade-lateral--larga">
<div>
<form class="formulario mb-6" method="post" action="/sistemas/descobrir">${campoCsrf(c)}
  <div class="formulario-linha formulario-linha--botao">
    ${campo('desc-dominio', 'Domínio', `<input class="entrada entrada--mono" id="desc-dominio" name="dominio" type="text" maxlength="253" required spellcheck="false" autocapitalize="none" placeholder="empresa.com.br" value="${esc(dominio)}">`)}
    <button class="botao botao--primario" type="submit"${rodando ? ' disabled' : ''}>${ic('globo')}Procurar</button>
  </div>
  <label class="caixa-selecao"><input type="checkbox" name="avisar" value="1"${(f ? f.avisar === '1' : d.avisar) ? ' checked' : ''}><span class="caixa-selecao-texto">Procurar toda semana e avisar quando aparecer nome novo</span><span class="campo-dica">O aviso vai pelos canais da tela Avisos. <button class="botao-link" type="submit" name="salvar" value="1">Só salvar esta opção</button></span></label>
</form>
${resultado}
</div>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>A Sonda consulta o <a href="https://crt.sh" rel="noopener noreferrer" target="_blank">crt.sh</a>, que guarda todos os certificados HTTPS públicos, e pergunta ao DNS se cada nome ainda existe. Ela <strong>não testa</strong> esses sites: só o que for cadastrado.</p>
  <p>Também confere se algum nome aponta para um serviço de nuvem (Azure, AWS, GitHub Pages, Heroku e outros) que não existe mais. Para isso, abre só a página inicial dos nomes que apontam para esses serviços.</p>
  <p>Nomes como <span class="mono">homologacao.</span>, <span class="mono">teste.</span>, <span class="mono">antigo.</span> e <span class="mono">admin.</span> aparecem marcados: costumam ficar esquecidos e sem atualização.</p>
  <h2 class="lado-titulo mt-4">O que não aparece</h2>
  <p>Sistemas só com HTTP, só na rede interna ou com certificado da CA da própria empresa não entram nos certificados públicos.</p>
</aside>
</div>`, c, { ativo: 'sistemas', refresh: rodando ? 5 : 0 });
}

// ---------- Integrações (CI/CD) ----------
// Resultado de uma varredura para o pipeline: contagem das falhas abertas e se passou no corte pedido.
export function resultadoApi(v, falharEm = '', base = '') {
  const grupos = agrupar(abertos(v));
  const abertas = Object.fromEntries(SEVERIDADES.map(s => [s, grupos.filter(g => g.info.sev === s).length]));
  const corte = NIVEL[falharEm];
  const r = { id: v.id, sistema: v.sistema, sistemaId: v.sistemaId, alvo: v.alvo, situacao: v.situacao, fase: v.fase || null, inicio: v.inicio, fim: v.fim || null, erro: v.erro || null,
    abertas, nota: v.situacao === 'concluída' ? notaDe(v).letra : null, relatorio: `${base}/varreduras/${v.id}`, sarif: `${base}/api/varreduras/${v.id}/sarif` };
  if (corte != null && v.situacao !== 'rodando') {
    const acima = grupos.filter(g => NIVEL[g.info.sev] >= corte);
    Object.assign(r, { falharEm, aprovada: v.situacao === 'concluída' && !acima.length, motivo: v.situacao !== 'concluída' ? `A varredura terminou como ${v.situacao}.` : acima.length ? `${acima.length} ${acima.length === 1 ? 'falha aberta' : 'falhas abertas'} de gravidade ${falharEm} ou maior.` : '' });
  }
  return r;
}
// SARIF 2.1.0: o formato que o GitHub, o Azure DevOps e o GitLab leem para mostrar falhas de segurança.
const SARIF_NIVEL = { 'crítica': 'error', 'alta': 'error', 'média': 'warning', 'baixa': 'note', 'info': 'note' };
const SARIF_NOTA = { 'crítica': '9.5', 'alta': '8.0', 'média': '5.5', 'baixa': '3.0', 'info': '0.0' };
export function sarifDe(v, base = '') {
  const grupos = agrupar(v.achados);
  const rules = grupos.map(g => {
    const { cves, cwes } = referenciasDe(g.id, g.info, g.itens.map(i => i.evidencia));
    const owasp = normasDe(g.id, g.info)?.owasp;
    return { id: g.id, name: String(g.id).replace(/[^A-Za-z0-9]+/g, '_'), shortDescription: { text: g.info.titulo }, fullDescription: { text: g.info.risco || g.info.titulo },
      help: { text: g.info.correcao || 'Veja o relatório da Sonda.' }, defaultConfiguration: { level: SARIF_NIVEL[g.info.sev] || 'note' },
      properties: { 'security-severity': SARIF_NOTA[g.info.sev] || '0.0', tags: ['security', ...cwes.map(n => `external/cwe/cwe-${n}`), ...(owasp ? [`owasp-${String(owasp).toLowerCase()}`] : []), ...cves.map(x => x.id)] } };
  });
  const results = grupos.flatMap(g => {
    const t = tratamentoDe(v.sistemaId, g.id);
    const supressao = t && ['risco_aceito', 'falso_positivo'].includes(t.estado) ? { suppressions: [{ kind: 'external', status: 'accepted', justification: `${ESTADOS[t.estado]}${t.nota ? ': ' + t.nota : ''}` }] } : {};
    return g.itens.map(a => {
      const l = lerLocal(a.url);
      return { ruleId: g.id, level: SARIF_NIVEL[g.info.sev] || 'note',
        message: { text: `${g.info.titulo} em ${l.url}${l.param ? ` (parâmetro "${l.param}")` : ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: l.url } }, ...(l.param ? { logicalLocations: [{ name: l.param, kind: 'parameter' }] } : {}) }],
        partialFingerprints: { 'sonda/v1': createHash('sha256').update(`${g.id}|${l.metodo || ''}|${l.url}|${l.param || ''}`).digest('hex').slice(0, 32) },
        properties: { gravidade: g.info.sev, ...(t ? { tratamento: ESTADOS[t.estado] } : {}) }, ...supressao };
    });
  });
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{
    tool: { driver: { name: 'Sonda', semanticVersion: versaoAtual.numero || undefined, informationUri: 'https://github.com/icekinggs/sonda', rules } },
    automationDetails: { id: `sonda/${v.sistemaId || 'sem-sistema'}/${v.id}` },
    invocations: [{ executionSuccessful: v.situacao === 'concluída', startTimeUtc: v.inicio, ...(v.fim ? { endTimeUtc: v.fim } : {}) }],
    properties: { sistema: v.sistema, alvo: v.alvo, relatorio: `${base}/varreduras/${v.id}` }, results }] };
}

export function telaIntegracoes(c, { tokens = [], sistemas = [], novo = null, base = '' }) {
  const f = c.form || null;
  const nomeSis = id => sistemas.find(x => x.id === id)?.nome || 'sistema removido';
  const lista = tokens.length ? `<ul class="lista-simples">${tokens.map(t => `<li class="backup-item"><span class="backup-item-nome"><strong>${esc(t.nome)}</strong><span class="minimo texto-3">${t.sistemaId ? esc(nomeSis(t.sistemaId)) : 'Todos os sistemas'} · criada ${relativa(t.criadoEm)} por ${esc(t.por)} · ${t.ultimoUso ? `usada ${relativa(t.ultimoUso)}` : 'nunca usada'}</span></span><form method="post" action="/integracoes/revogar">${campoCsrf(c)}<input type="hidden" name="id" value="${esc(t.id)}"><button class="botao botao--perigo botao--pequeno" type="submit">Revogar</button></form></li>`).join('')}</ul>` : '<p class="texto-3">Nenhuma chave criada.</p>';
  const exemplo = `# GitHub Actions: varre e manda o resultado para a aba Security
- name: Varredura da Sonda
  env:
    SONDA: ${base || 'https://sonda.empresa.com.br'}
    SONDA_CHAVE: \${{ secrets.SONDA_CHAVE }}
  run: |
    ID=$(curl -fsS -X POST "$SONDA/api/varreduras" -H "Authorization: Bearer $SONDA_CHAVE" \\
         -H "Content-Type: application/json" -d '{"sistema":"Portal do cliente"}' | jq -r .id)
    while [ "$(curl -fsS "$SONDA/api/varreduras/$ID" -H "Authorization: Bearer $SONDA_CHAVE" | jq -r .situacao)" = rodando ]; do sleep 20; done
    curl -fsS "$SONDA/api/varreduras/$ID/sarif" -H "Authorization: Bearer $SONDA_CHAVE" -o sonda.sarif
    curl -fsS "$SONDA/api/varreduras/$ID?falharEm=alta" -H "Authorization: Bearer $SONDA_CHAVE" | jq -e .aprovada
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: sonda.sarif }`;
  return layout('Integrações', `${cabecalho('Integrações', { sub: 'Chaves para o pipeline (GitHub Actions, Azure DevOps, GitLab, Jenkins) varrer o sistema antes de publicar e barrar a versão com falha grave.' })}${avisos(c)}
${novo ? `<div class="alerta alerta--sucesso chave-nova" role="status">${ic('check')}<div><p><strong>Chave "${esc(novo.nome)}" criada.</strong> Copie agora: ela não aparece de novo.</p><pre class="evidencia chave-nova-valor">${esc(novo.chave)}</pre><p class="minimo">Guarde como segredo do pipeline (no GitHub: Settings → Secrets → <span class="mono">SONDA_CHAVE</span>).</p></div></div>` : ''}
<div class="grade-lateral grade-lateral--larga">
<div>
  <section class="secao" aria-labelledby="t-chaves">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-chaves">Chaves</h2></div>
    ${lista}
  </section>
  <form class="formulario mt-4" method="post" action="/integracoes">${campoCsrf(c)}
    <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Nova chave</legend>
      <div class="duas-colunas">
        ${campo('int-nome', 'Nome', `<input class="entrada" id="int-nome" name="nome" type="text" maxlength="60" required placeholder="Pipeline do portal" value="${esc(f?.nome || '')}">`, { dica: 'Para saber de onde vem cada varredura na auditoria.' })}
        <div class="campo"><label class="campo-rotulo" for="int-sistema">Pode varrer</label><span class="selecao"><select class="entrada" id="int-sistema" name="sistema"><option value="">Todos os sistemas</option>${sistemas.map(x => `<option value="${esc(x.id)}"${f?.sistema === x.id ? ' selected' : ''}>${esc(x.nome)}</option>`).join('')}</select>${ic('baixo')}</span><p class="campo-dica">Prefira um sistema só: se a chave vazar, o estrago fica menor.</p></div>
      </div>
    </fieldset>
    <div class="formulario-acoes"><button class="botao botao--primario" type="submit">${ic('cadeado')}Criar chave</button></div>
  </form>
  <section class="secao mt-6" aria-labelledby="t-exemplo">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-exemplo">Exemplo para o GitHub Actions</h2></div>
    <pre class="evidencia exemplo-ci">${esc(exemplo)}</pre>
    <p class="minimo texto-3 mt-2">No Azure DevOps e no GitLab, os mesmos comandos <span class="mono">curl</span> funcionam num passo de script.</p>
  </section>
</div>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como usar</h2>
  <p><span class="mono">POST /api/varreduras</span> com <span class="mono">{"sistema": "nome ou id"}</span> começa a varredura. <span class="mono">GET /api/varreduras/&lt;id&gt;</span> diz a situação e quantas falhas abertas há; com <span class="mono">?falharEm=alta</span>, diz se passou (<span class="mono">aprovada</span>). <span class="mono">/sarif</span> baixa o resultado no formato SARIF, que o GitHub, o Azure DevOps e o GitLab mostram na aba de segurança.</p>
  <p>Falso positivo e risco aceito não barram o pipeline e vão no SARIF como suprimidos.</p>
  <h2 class="lado-titulo mt-4">Segurança</h2>
  <p>A chave só começa varreduras e lê resultados do que ela pode varrer. Não entra nas telas nem muda nada. Fica guardada só como impressão digital (hash): nem quem tem acesso ao servidor consegue lê-la. Horário proibido e limite de varreduras valem igual.</p>
</aside>
</div>`, c, { ativo: 'integracoes' });
}

// ---------- 12 Atualizações · 13 Atualizando ----------
// Uma nota de versão: título, se é novidade ou correção, e os itens que os usuários veem depois de atualizar.
function blocoNota(n, repo) {
  const correcao = /^corre[çc][ãa]o/i.test(n.mensagem || n.titulo || '');
  const resto = String(n.mensagem || n.titulo || '').replace(/^Correção:\s*/i, '');
  const titulo = resto.charAt(0).toUpperCase() + resto.slice(1);
  const id = n.sha ? `<a class="nota-versao-id" href="https://github.com/${esc(repo)}/commit/${esc(n.sha)}" rel="noopener noreferrer" target="_blank" title="Ver esta mudança no GitHub">${curto(n.sha)}</a>` : '';
  return `<li class="nota-versao"><div class="nota-versao-cabeca"><span class="selo ${correcao ? 'selo--aviso' : 'selo--marca'}">${correcao ? 'Correção' : 'Novidade'}</span><h3 class="nota-versao-titulo">${esc(titulo)}</h3>${n.data ? `<time class="nota-versao-data" datetime="${esc(n.data)}">${dataCompleta(n.data)}</time>` : ''}${id}</div>${n.itens?.length ? `<ul class="nota-versao-itens">${n.itens.map(i => `<li>${esc(i)}</li>`).join('')}</ul>` : ''}</li>`;
}

// Cartão da base de falhas conhecidas (CVEs e fim de suporte), baixada todo dia.
// Sonda 2 (Go): a troca muda o serviço do sistema, então é feita uma vez pelo administrador do servidor,
// com o instalador novo. Depois dela, a Sonda volta a se atualizar sozinha por esta tela.
function cartaoSonda2(g, { repo, pastaDados, linux = process.platform !== 'win32' }) {
  const pagina = g.pagina || `https://github.com/${repo}/releases/latest`;
  const shell = s => /^[\w./-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
  const scriptLinux = g.linux || `https://github.com/${repo}/releases/latest/download/instalar-linux.sh`;
  const deOutraPasta = linux && pastaDados && pastaDados !== '/var/lib/sonda' ? ` --dados-de ${shell(pastaDados)}` : '';
  const comando = t => `<div class="caminho-arquivo" tabindex="0">${ic('terminal')}${esc(t)}</div>`;
  const passos = linux ? `<li><div>No servidor, baixe o instalador:${comando(`curl -fsSL -o instalar-linux.sh ${scriptLinux}`)}</div></li>
    <li><div>Rode como administrador. Ele baixa a Sonda nova, confere a assinatura e troca o serviço${deOutraPasta ? ', trazendo os dados desta pasta' : ''}:${comando(`sudo bash instalar-linux.sh${deOutraPasta}`)}</div></li>`
    : `<li><div>No servidor, baixe ${g.windows ? `o <a href="${esc(g.windows)}">Sonda-Setup-${esc(g.numero)}.exe</a>` : `o Sonda-Setup da <a href="${esc(pagina)}">página da versão</a>`}.</div></li>
    <li><div>Rode o instalador como administrador. Ele para a Sonda, troca o programa e o serviço e sobe de novo na mesma porta.</div></li>`;
  return `<section class="painel secao atualizacao-nova" aria-labelledby="t-sonda2">
  <div class="painel-corpo">
    <p class="sobretitulo">Versão nova</p>
    <h2 class="atualizacao-nova-titulo" id="t-sonda2">Sonda ${esc(g.numero || '2')}</h2>
    <p class="pequeno texto-2 mb-4">A Sonda agora é um programa só: não precisa mais do Node.js e é mais simples de instalar. Como a troca muda o serviço do sistema, ela é feita uma vez pelo administrador do servidor. Usuários, sistemas, histórico, certificado e configurações continuam os mesmos. Depois da troca, as próximas versões voltam a chegar por esta tela.</p>
    <ol class="passos-instalacao">${passos}
      <li><div>Abra a Sonda no mesmo endereço de sempre. Quem estava conectado entra de novo.</div></li>
    </ol>
  </div>
  <div class="painel-rodape"><div class="formulario-acoes">${!linux && g.windows ? `<a class="botao botao--primario" href="${esc(g.windows)}">${ic('baixar')}Baixar o instalador</a>` : ''}<a class="botao botao--secundario" href="${esc(pagina)}">Ver a versão no GitHub</a></div></div>
</section>`;
}

function cartaoBase(c, b, automatica) {
  const situacao = b.rodando ? '<span class="selo selo--contorno">Atualizando agora…</span>'
    : b.erro ? '<span class="selo selo--erro">Falhou a última tentativa</span>'
    : !b.geradaEm ? '<span class="selo selo--contorno">Ainda não baixada</span>'
    : !automatica ? '<span class="selo selo--aviso">Atualização automática desligada</span>'
    : b.falhou.length ? `<span class="selo selo--aviso">Em dia, menos ${esc(b.falhou.join(', '))}</span>` : `<span class="selo selo--sucesso">${ic('check')}Em dia</span>`;
  const quando = b.geradaEm ? `Baixada <time datetime="${esc(b.geradaEm)}">${relativa(b.geradaEm)}</time>. ` : '';
  return `<section class="versao-cartao secao" aria-labelledby="t-base">
  <div class="versao-cartao-texto">
    <p class="sobretitulo" id="t-base">Base de falhas conhecidas</p>
    <p class="versao-cartao-numero">${b.geradaEm ? `${b.total.toLocaleString('pt-BR')} ${b.total === 1 ? 'CVE' : 'CVEs'} <span class="mono texto-3">${plural(b.componentes, 'componente', 'componentes')}</span>` : 'Lista embutida'}</p>
    <p class="pequeno texto-2">${b.geradaEm ? 'Falhas publicadas e fim de suporte de jQuery, PHP, Apache, nginx, OpenSSL e outros. Vale na próxima varredura.' : 'Por enquanto a Sonda usa a lista que vem com a versão. Baixe a base completa para conhecer as falhas publicadas depois dela.'}</p>
    ${b.erro ? `<p class="pequeno base-erro">Erro: ${esc(b.erro)}. A Sonda segue com a base que já tinha.</p>` : ''}
    <p class="minimo texto-3">Fontes: OSV (bibliotecas JavaScript), NVD (servidores, com a lista de falhas exploradas da CISA) e endoflife.date (fim de suporte). Só o nome do componente sai do servidor, nunca dados dos sistemas.</p>
  </div>
  <div class="versao-cartao-estado">${situacao}<span class="minimo texto-3">${quando}${automatica ? 'Atualiza sozinha uma vez por dia.' : 'Só atualiza quando alguém pede.'}</span>
    ${b.rodando ? '' : formBotao(c, '/atualizacoes/base', `${ic('atualizar')}Atualizar agora`, 'botao botao--secundario botao--pequeno')}
    ${formBotao(c, '/atualizacoes/base-automatica', automatica ? 'Desligar automática' : 'Ligar automática', 'botao botao--fantasma botao--pequeno')}</div>
</section>`;
}

export function telaAtualizacoes(c, { estado, config: cfg, rodando, inicializador, historico = [], usuarios = [], base, baseAutomatica = true, pastaDados = '' }) {
  const novo = temNovidade();
  const verificar = formBotao(c, '/atualizacoes/verificar', `${ic('atualizar')}Verificar agora`, 'botao botao--secundario botao--pequeno');
  const numeroAtual = versaoAtual.numero ? `Sonda ${esc(versaoAtual.numero)}` : 'Sonda';
  const situacao = estado.erro ? '<span class="selo selo--erro">Sem resposta do GitHub</span>'
    : novo ? '<span class="selo selo--marca">Versão nova disponível</span>'
    : estado.ultimo ? `<span class="selo selo--sucesso">${ic('check')}Em dia</span>` : '<span class="selo selo--contorno">Ainda não verificado</span>';
  // Novidades antes das correções; dentro de cada tipo, da mais nova para a mais antiga.
  const ordenadas = [...(estado.novidades || [])].sort((a, b) => /^corre/i.test(a.mensagem) - /^corre/i.test(b.mensagem));
  const nomePor = Object.fromEntries(usuarios.map(u => [u.login, u.nome]));
  const notasAtuais = notasAtualizacao?.length ? notasAtualizacao : null;

  return layout('Atualizações', `${cabecalho('Atualizações', { sub: 'A Sonda procura versões novas no GitHub e se atualiza por aqui, sem precisar abrir o servidor.' })}${avisos(c)}
${estado.falhou ? alerta('aviso', `A versão <span class="mono">${curto(estado.falhou.commit)}</span> não conseguiu subir em ${dataCompleta(estado.falhou.em)} e o sistema voltou sozinho para a anterior.<span class="alerta-detalhe">Nada foi perdido.</span>`) : ''}
${estado.erro ? alerta('erro', `Não foi possível consultar o GitHub: ${esc(estado.erro)}<span class="alerta-detalhe">A Sonda continua funcionando normalmente. Confira o repositório e o token em "Repositório e token", mais abaixo.</span>`) : ''}
<section class="versao-cartao secao" aria-labelledby="t-uso">
  <div class="versao-cartao-texto">
    <p class="sobretitulo" id="t-uso">Versão em uso</p>
    <p class="versao-cartao-numero">${numeroAtual} <span class="mono texto-3">${curto(versaoAtual.commit)}</span></p>
    <p class="pequeno texto-2">${versaoAtual.data ? `Publicada em ${dataCompleta(versaoAtual.data)}` : 'Versão de desenvolvimento'}</p>
  </div>
  <div class="versao-cartao-estado">${situacao}<span class="minimo texto-3">${estado.verificadoEm ? `Verificado <time datetime="${esc(estado.verificadoEm)}">${relativa(estado.verificadoEm)}</time>. ` : ''}Confere sozinho a cada 30 minutos.</span>${verificar}</div>
</section>
${novo ? `<section class="painel secao atualizacao-nova" aria-labelledby="t-nova">
  <div class="painel-corpo">
    <p class="sobretitulo">Versão nova</p>
    <h2 class="atualizacao-nova-titulo" id="t-nova">${estado.ultimo.numero ? `Sonda ${esc(estado.ultimo.numero)}` : `Versão <span class="mono">${curto(estado.ultimo.sha)}</span>`}</h2>
    <p class="pequeno texto-2 mb-4">${plural(estado.novidades.length, 'mudança', 'mudanças')} desde a sua versão${estado.ultimo.data ? `, a mais recente publicada ${relativa(estado.ultimo.data)}` : ''}. É isto que vai mudar:</p>
    <ol class="notas-versao">${ordenadas.map(n => blocoNota(n, cfg.repo)).join('')}</ol>
  </div>
  <div class="painel-rodape"><div class="formulario-acoes">${rodando
    ? `<span>${ic('relogio', 'icone--14')} Há ${plural(rodando, 'varredura rodando', 'varreduras rodando')}. Espere terminar para atualizar.</span>`
    : `${formBotao(c, '/atualizacoes/aplicar', `${ic('baixar')}Atualizar agora`, 'botao botao--primario')}<span>${inicializador ? 'Leva poucos segundos e ninguém precisa entrar de novo. Se a versão nova não subir, ela volta sozinha para a atual.' : 'Rodando sem o inicializador: depois de atualizar, reinicie com <span class="mono">node iniciar.js</span>.'}</span>`}</div></div>
</section>` : notasAtuais ? `<section class="secao" aria-labelledby="t-mudou">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-mudou">O que mudou na última atualização</h2></div>
  <ol class="notas-versao">${notasAtuais.map(n => blocoNota(n, cfg.repo)).join('')}</ol>
</section>` : ''}
${estado.go || estado.ultimo?.go ? cartaoSonda2(estado.go || {}, { repo: cfg.repo, pastaDados }) : ''}
${base ? cartaoBase(c, base, baseAutomatica) : ''}
${historico.length ? `<section class="secao" aria-labelledby="t-historico">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-historico">Atualizações feitas</h2><a class="pequeno" href="/auditoria?busca=${encodeURIComponent('Atualizou o sistema')}">Ver na auditoria</a></div>
  <div class="tabela-envoltorio"><table class="tabela tabela--densa">
    <caption class="visualmente-oculto">Últimas atualizações aplicadas, da mais recente para a mais antiga</caption>
    <thead><tr><th scope="col">Quando</th><th scope="col">Quem</th><th scope="col">De → para</th></tr></thead>
    <tbody>${historico.map(r => `<tr><td class="sem-quebra">${quando(r.em, ' data--linha')}</td><td class="sem-quebra">${esc(nomePor[r.usuario] || r.usuario)}</td><td class="mono">${esc(r.detalhe)}</td></tr>`).join('')}</tbody>
  </table></div>
</section>` : ''}
<details class="opcoes-avancadas secao"${c.erro || estado.erro ? ' open' : ''}><summary>${ic('direita', 'icone--14')}Repositório e token <span class="texto-3 mono">github.com/${esc(cfg.repo)} · ${esc(cfg.ramo)}${cfg.temToken ? ' · com token' : ''}</span></summary>
  <div class="grade-lateral grade-lateral--larga mt-4">
  <form class="formulario" method="post" action="/atualizacoes/config">${campoCsrf(c)}
    <div class="campo"><label class="campo-rotulo" for="repo">Repositório</label>
      <div class="entrada-prefixo"><span class="entrada-prefixo-texto" aria-hidden="true">github.com/</span><input class="entrada" id="repo" name="repo" required pattern="[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+" value="${esc(cfg.repo)}" spellcheck="false" autocapitalize="none"></div></div>
    ${campo('campo-ramo', 'Ramo', `<input class="entrada entrada--mono" name="ramo" type="text" required maxlength="100" value="${esc(cfg.ramo)}" spellcheck="false" autocapitalize="none">`)}
    ${campo('campo-token', 'Token de acesso', `<input class="entrada" name="token" type="password" autocomplete="off" maxlength="300"${cfg.temToken ? ' placeholder="••••••••••••  (salvo)"' : ''}>`, { opc: true, dica: cfg.temToken ? 'Salvo. Deixe em branco para manter; escreva "remover" para apagar.' : 'Necessário se o repositório for privado.' })}
    <div class="formulario-acoes"><button class="botao botao--secundario" type="submit">Salvar configuração</button></div>
  </form>
  <aside class="prosa pequeno">
    <h3 class="lado-titulo">Como criar o token</h3>
    <p>Só é preciso se o repositório for privado. No GitHub, abra Settings → Developer settings → Personal access tokens → Fine-grained tokens e crie um token com acesso apenas a <span class="mono">${esc(cfg.repo)}</span>, permissão <em>Contents: Read-only</em>. Cole aqui. Ele fica cifrado no servidor.</p>
  </aside>
  </div>
</details>`, c, { ativo: 'atualizacoes', refresh: base?.rodando ? '15' : 0 });
}

export const telaAtualizando = (c, sha) => acesso('Atualizando', `<div class="reiniciando" role="status" aria-live="polite">
  ${marcaAcesso}
  <h1 class="acesso-titulo">Reiniciando o sistema…</h1>
  <p class="texto-2">Instalando a versão <span class="mono">${curto(sha)}</span>. Leva poucos segundos. Esta página recarrega sozinha quando terminar.</p>
  <div class="progresso progresso--indeterminado" role="progressbar" aria-label="Reiniciando"><span class="progresso-barra"></span></div>
  <p class="minimo texto-3">Se a versão nova não subir, a Sonda volta sozinha para a <span class="mono">${curto(versaoAtual.commit)}</span>.</p>
</div>`, { refresh: '6; url=/atualizacoes' });

// ---------- 14 Erros ----------
export function telaErro(c, codigo, titulo, texto) {
  const corpo = `<div class="vazio"><p class="erro-codigo">Erro ${codigo}</p><h1 class="erro-titulo">${esc(titulo)}</h1><p class="vazio-texto">${esc(texto)}</p>
<div class="acoes"><a class="botao botao--primario" href="/">Ir para a visão geral</a>${c.u ? '<a class="botao botao--secundario" href="/varreduras">Ver varreduras</a>' : ''}</div></div>`;
  return c.u && !c.u.trocarSenha ? layout(titulo, corpo, c) : acesso(titulo, `${marcaAcesso}<div class="acesso-cartao">${corpo}</div>`);
}

// ---------- Endereço e HTTPS ----------
// Sem JavaScript: as partes de cada escolha aparecem pelo CSS (:has) conforme o botão marcado.
export function telaEndereco(c, { D, porta, https, ips, conferencia, linux = false, portaFalhou = null, soCloudflare = false, viaCloudflare = false }) {
  const topo = cabecalho('Endereço e HTTPS', { sub: 'Um nome fácil para a equipe acessar a Sonda e o certificado do HTTPS.' });
  if (!D) return layout('Endereço e HTTPS', `${topo}${avisos(c)}${alerta('aviso', '<strong>Falta um arquivo desta versão.</strong> Ela foi baixada por um atualizador antigo. A Sonda está buscando o arquivo no GitHub e reinicia sozinha; recarregue a página em um minuto.')}`, c, { ativo: 'endereco' });
  const conf = D.conf; const t = D.tarefa; const f = c.form || {};
  const v = (campo, padrao = '') => esc(f[campo] ?? padrao ?? '');
  const marcado = (campo, valor, padrao) => (f[campo] ?? padrao) === valor ? ' checked' : '';
  const cert = conf.certificado; const endereco = conf.nome ? `https://${conf.nome}${porta === 443 ? '' : ':' + porta}` : '';
  const TIPO_CERT = { proprio: 'Próprio (gerado pela Sonda)', gratuito: "Gratuito (Let's Encrypt)", cloudflare: 'Próprio, atrás do proxy da Cloudflare' };

  // Situação
  const diasCert = cert?.validoAte ? Math.floor((new Date(cert.validoAte) - Date.now()) / 864e5) : null;
  const situacao = `<section class="painel secao mb-6" aria-labelledby="t-situacao"><div class="painel-corpo">
  <h2 class="secao-titulo mb-4" id="t-situacao">Situação</h2>
  <dl class="metadados">
    <div class="metadado"><dt>Endereço</dt><dd>${endereco ? `<span class="mono">${esc(endereco)}</span>` : '<span class="texto-3">nenhum nome configurado</span>'}</dd></div>
    <div class="metadado"><dt>DNS</dt><dd>${conf.apontado ? `${esc(conf.nome)} → <span class="mono">${esc(conf.apontado.ip)}</span>${conf.apontado.proxy ? ' (proxy da Cloudflare)' : ''} <span class="texto-3">${relativa(conf.apontado.em)}</span>` : conf.dns?.tipo === 'manual' ? 'criado à mão (use Conferir)' : '<span class="texto-3">ainda não apontado</span>'}</dd></div>
    <div class="metadado"><dt>Certificado</dt><dd>${cert?.ativo ? `${TIPO_CERT[cert.tipo] || 'Próprio'}<span class="texto-3"> · emitido por ${esc(cert.emissor)}</span>` : https ? 'O do instalador (próprio)' : '<span class="texto-3">sem HTTPS</span>'}</dd></div>
    <div class="metadado"><dt>Vale até</dt><dd>${cert?.validoAte ? `${fmt(cert.validoAte, { day: '2-digit', month: '2-digit', year: 'numeric' })} <span class="${diasCert < 30 ? 'atraso atraso--erro' : 'texto-3'}">${diasCert < 0 ? 'vencido' : plural(diasCert, 'dia', 'dias')}</span>` : '—'}</dd></div>
  </dl>
  ${cert?.nomes?.length ? `<p class="minimo texto-3 mt-2">Vale para: <span class="mono">${cert.nomes.map(esc).join(', ')}</span></p>` : ''}
  ${conferencia ? `<div class="conferencia mt-4"><h3 class="lado-titulo">O que o DNS responde para ${esc(conf.nome)}</h3><ul class="lista-corrigidas">
    ${conferencia.empresa ? `<li>${conferencia.empresa.includes(conferencia.esperado) ? ic('check') : ic('aviso', 'icone--alerta')}<span>Servidor DNS ${esc(conf.dns.servidor)}: <span class="mono">${conferencia.empresa.map(esc).join(', ') || 'nada'}</span></span></li>` : ''}
    <li>${conferencia.publico.includes(conferencia.esperado) ? ic('check') : ic('info', 'icone--neutro')}<span>DNS público: <span class="mono">${conferencia.publico.map(esc).join(', ') || 'nada'}</span>${conf.cert?.tipo === 'cloudflare' ? ' (com o proxy ligado, aparecem os IPs da Cloudflare)' : ''}</span></li>
    <li>${ic('info', 'icone--neutro')}<span>IP esperado: <span class="mono">${esc(conferencia.esperado || '—')}</span></span></li></ul></div>` : ''}
  </div>
  ${conf.nome ? `<div class="painel-rodape"><div class="formulario-acoes">${formBotao(c, '/endereco/conferir', `${ic('globo')}Conferir DNS`)}${cert?.ativo || conf.cert ? formBotao(c, '/endereco/certificado', `${ic('atualizar')}${conf.cert?.tipo === 'gratuito' ? 'Renovar certificado agora' : 'Gerar o certificado de novo'}`) : ''}</div></div>` : ''}
</section>`;

  // Tarefa em andamento / resultado / TXT manual
  let andamento = '';
  if (t.rodando) andamento = alerta('info', `<strong>${esc(t.fase)}…</strong> Esta página se atualiza sozinha.`);
  else if (t.aguardando) andamento = `<section class="painel secao" aria-labelledby="t-txt"><div class="painel-corpo prosa">
  <h2 class="secao-titulo" id="t-txt">Crie ${t.registros.length > 1 ? 'estes registros' : 'este registro'} no DNS público do domínio</h2>
  <p>O Let's Encrypt confere se você controla o domínio procurando um registro TXT. Crie no painel do DNS público de <strong>${esc(conf.nome)}</strong>:</p>
  <div class="tabela-envoltorio"><table class="tabela tabela--densa"><thead><tr><th scope="col">Tipo</th><th scope="col">Nome</th><th scope="col">Valor</th></tr></thead><tbody>${t.registros.map(r => `<tr><td>TXT</td><td class="mono quebra">${esc(r.nome)}</td><td class="mono quebra">${esc(r.valor)}</td></tr>`).join('')}</tbody></table></div>
  <p class="pequeno texto-2">Alguns painéis pedem só a parte antes do domínio (por exemplo <span class="mono">_acme-challenge.sonda</span>). Use um TTL baixo, como 60 ou 300 segundos. Depois de criar, espere um ou dois minutos e clique em continuar. O registro pode ser apagado depois que o certificado sair.</p>
  </div><div class="painel-rodape"><div class="formulario-acoes">${formBotao(c, '/endereco/continuar', 'Já criei, continuar', 'botao botao--primario')}${formBotao(c, '/endereco/cancelar', 'Cancelar', 'botao botao--fantasma')}</div></div></section>`;
  else if (t.erro) andamento = alerta('erro', `<strong>Não deu certo:</strong> ${esc(t.erro)}`);
  else if (t.ok) andamento = alerta('sucesso', esc(t.ok));

  // Formulário
  const ipAtual = conf.ipAuto === true ? 'auto' : conf.ip || ips[0]?.ip || 'outro';
  const ipSel = f.ip ?? (ipAtual && ipAtual !== 'auto' && !ips.some(x => x.ip === ipAtual) ? 'outro' : ipAtual);
  const opcao = (nome, valor, titulo, texto, padrao, id) => `<label class="papel-opcao"><input type="radio" name="${nome}" value="${valor}" id="${id}"${marcado(nome, valor, padrao)}><span class="papel-opcao-nome">${titulo}</span><span class="papel-opcao-texto">${texto}</span></label>`;
  const dnsPadrao = conf.dns?.tipo || 'empresa'; const certPadrao = conf.cert?.tipo || 'proprio'; const valPadrao = conf.cert?.validacao || 'cloudflare';
  const tokenCampo = id => campo(id, 'Token de API da Cloudflare', `<input class="entrada" name="cfToken" type="password" autocomplete="off" maxlength="200"${conf.cfToken ? ' placeholder="••••••••••••  (salvo)"' : ''}>`, { dica: `${conf.cfToken ? 'Salvo. Deixe em branco para manter. ' : ''}No painel da Cloudflare: My Profile → API Tokens → Create Token → modelo "Edit zone DNS", só na zona do domínio. Fica cifrado no servidor.` });
  const form = `<form class="formulario form-endereco" method="post" action="/endereco">${campoCsrf(c)}
  <h2 class="secao-titulo">1. Nome</h2>
  ${campo('campo-nome', 'Nome da Sonda', `<input class="entrada entrada--mono" name="nome" type="text" required maxlength="253" placeholder="sonda.empresa.com.br" spellcheck="false" autocapitalize="none" value="${v('nome', conf.nome)}">`, { dica: `A equipe vai acessar https://nome:${porta}.` })}
  <div class="campo"><label class="campo-rotulo" for="campo-ip">IP desta máquina</label>
    <span class="selecao"><select class="entrada" id="campo-ip" name="ip">
      ${ips.map(x => `<option value="${esc(x.ip)}"${ipSel === x.ip ? ' selected' : ''}>${esc(x.ip)} (${esc(x.rede)})</option>`).join('')}
      <option value="auto"${ipSel === 'auto' ? ' selected' : ''}>Automático: o primeiro IP da máquina, e reaponta se ele mudar</option>
      <option value="outro"${ipSel === 'outro' ? ' selected' : ''}>Outro (por exemplo, o IP público do roteador)</option>
    </select>${ic('baixo')}</span></div>
  <div class="so-ip-outro">${campo('campo-ip-outro', 'Outro IP', `<input class="entrada entrada--mono" name="ipOutro" type="text" maxlength="15" inputmode="decimal" placeholder="200.100.50.10" value="${v('ipOutro', conf.ipAuto === false ? conf.ip : '')}">`)}</div>

  <fieldset class="formulario-grupo"><legend class="visualmente-oculto">Onde criar o registro</legend><h2 class="secao-titulo" aria-hidden="true">2. Onde criar o registro do nome</h2>
  <div class="papel-opcoes">
    ${opcao('dnsTipo', 'empresa', 'Servidor DNS da empresa', 'A Sonda cria o registro sozinha no servidor DNS (Windows Server DNS, BIND…) pelo IP dele.', dnsPadrao, 'dns-empresa')}
    ${opcao('dnsTipo', 'cloudflare', 'Cloudflare', 'A Sonda cria o registro pela API da Cloudflare.', dnsPadrao, 'dns-cloudflare')}
    ${opcao('dnsTipo', 'manual', 'Eu crio à mão', 'Você cria o registro A no painel do seu DNS. A Sonda só confere se ele já responde.', dnsPadrao, 'dns-manual')}
  </div>
  <div class="so-dns-servidor">${campo('campo-dns', 'IP do servidor DNS', `<input class="entrada entrada--mono" name="dnsServidor" type="text" maxlength="15" inputmode="decimal" placeholder="192.168.0.10" value="${v('dnsServidor', conf.dns?.servidor)}">`, { dica: 'O IP da máquina que roda o DNS. No modo à mão é opcional: serve para conferir.' })}</div>
  <div class="so-dns-empresa">
    ${campo('campo-zona', 'Zona', `<input class="entrada entrada--mono" name="dnsZona" type="text" maxlength="253" placeholder="empresa.com.br" spellcheck="false" value="${v('dnsZona', conf.dns?.zona)}">`, { opc: true, dica: 'Em branco: a Sonda descobre.' })}
    <details class="opcoes-avancadas"><summary>${ic('direita', 'icone--14')}Chave TSIG e porta ${opcional}</summary><div class="opcoes-avancadas-corpo">
      ${campo('campo-tsig-nome', 'Nome da chave', `<input class="entrada entrada--mono" name="tsigNome" type="text" maxlength="200" spellcheck="false" value="${v('tsigNome', conf.dns?.tsigNome)}">`)}
      <div class="campo"><label class="campo-rotulo" for="campo-tsig-alg">Algoritmo</label><span class="selecao"><select class="entrada" id="campo-tsig-alg" name="tsigAlg">${['hmac-sha256', 'hmac-sha512', 'hmac-sha1'].map(a => `<option${(f.tsigAlg ?? conf.dns?.tsigAlg) === a ? ' selected' : ''}>${a}</option>`).join('')}</select>${ic('baixo')}</span></div>
      ${campo('campo-dns-porta', 'Porta do DNS', `<input class="entrada num" name="dnsPorta" type="number" min="1" max="65535" value="${v('dnsPorta', conf.dns?.porta || 53)}">`)}
      <div class="largura-total">${campo('campo-tsig-segredo', 'Segredo (base64)', `<input class="entrada entrada--mono" name="tsigSegredo" type="password" autocomplete="off" maxlength="200"${conf.dns?.tsigSegredo ? ' placeholder="••••••••••••  (salvo)"' : ''}>`, { dica: 'Do BIND (tsig-keygen). Sem chave, a zona precisa aceitar atualização dinâmica não segura: no DNS do Windows, Propriedades da zona → Atualizações dinâmicas → "Não seguras e seguras".' })}</div>
    </div></details>
  </div>
  <div class="so-dns-cloudflare">${tokenCampo('campo-cf-token')}</div>
  </fieldset>

  <fieldset class="formulario-grupo"><legend class="visualmente-oculto">Certificado HTTPS</legend><h2 class="secao-titulo" aria-hidden="true">3. Certificado HTTPS</h2>
  <div class="papel-opcoes">
    ${opcao('certTipo', 'proprio', 'Próprio', 'Gerado pela Sonda na hora, funciona em qualquer rede. O navegador avisa que não reconhece o certificado.', certPadrao, 'cert-proprio')}
    ${opcao('certTipo', 'gratuito', "Gratuito do Let's Encrypt", 'Reconhecido por todos os navegadores, sem aviso. Precisa de um domínio público; a máquina pode ficar só na rede interna. Renova sozinho a cada 60 dias.', certPadrao, 'cert-gratuito')}
    ${opcao('certTipo', 'cloudflare', 'Proxy da Cloudflare', 'A Cloudflare entrega o HTTPS de graça na frente da Sonda. A máquina precisa ser alcançável pela internet nesse IP.', certPadrao, 'cert-cloudflare')}
  </div>
  <div class="so-cert-gratuito">
    ${campo('campo-email', 'E-mail para avisos', `<input class="entrada" name="email" type="email" maxlength="120" autocomplete="email" placeholder="ti@empresa.com.br" value="${v('email', conf.cert?.email)}">`, { opc: true, dica: "O Let's Encrypt avisa nele se algo der errado com o certificado." })}
    <p class="formulario-grupo-titulo">Como provar que o domínio é de vocês</p>
    <div class="papel-opcoes">
      ${opcao('validacao', 'cloudflare', 'Cloudflare, sozinho', 'A Sonda cria e apaga o registro TXT de validação pela API.', valPadrao, 'val-cloudflare')}
      ${opcao('validacao', 'empresa', 'Servidor DNS da empresa, sozinho', 'Só se esse servidor também responde pelo domínio na internet.', valPadrao, 'val-empresa')}
      ${opcao('validacao', 'manual', 'Eu crio o TXT à mão', 'A Sonda mostra o registro TXT e espera você criar. A renovação também é à mão: a Sonda avisa quando chegar a hora.', valPadrao, 'val-manual')}
    </div>
    <div class="so-val-cloudflare">${tokenCampo('campo-cf-token-2')}</div>
    <label class="caixa-selecao"><input type="checkbox" name="teste" value="1"${(f.teste ?? (conf.cert?.teste ? '1' : '')) === '1' ? ' checked' : ''}><span class="caixa-selecao-texto">Usar o ambiente de teste do Let's Encrypt</span><span class="campo-dica">Para experimentar sem gastar o limite de pedidos. O certificado de teste não é reconhecido pelos navegadores.</span></label>
  </div>
  <div class="so-cert-cloudflare">${alerta('info', `Com o proxy ligado, a equipe acessa pela Cloudflare: ela precisa alcançar <strong>este IP na porta ${porta}</strong> pela internet${D.PORTAS_PROXY_CLOUDFLARE.includes(porta) ? '' : ` — e a Cloudflare só repassa as portas ${D.PORTAS_PROXY_CLOUDFLARE.join(', ')}; a Sonda está na ${porta}`}. A Sonda instala um certificado próprio por trás. Na Cloudflare, em SSL/TLS, deixe o modo <strong>Full</strong>.`)}</div>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit"${t.rodando ? ' disabled' : ''}>Salvar e aplicar</button><span class="pequeno texto-2">Aponta o nome e gera o certificado. O HTTPS troca na hora, sem derrubar quem está usando.</span></div>
</form>`;
  const lado = `<aside class="prosa pequeno">
  <h2 class="lado-titulo">Qual certificado escolher</h2>
  <p><strong>Rede interna com domínio público</strong> (como sonda.empresa.com.br, acessada só por dentro): gratuito do Let's Encrypt, validando pela Cloudflare ou com o TXT à mão.</p>
  <p><strong>Nome só interno</strong> (.local, .corp): próprio. Nenhuma autoridade pública emite para esses nomes.</p>
  <p><strong>Sonda aberta na internet:</strong> proxy da Cloudflare ou Let's Encrypt.</p>
  <h2 class="lado-titulo mt-4">Segurança</h2>
  <p>Token, chave TSIG e chave da conta do Let's Encrypt ficam cifrados no servidor e nunca voltam para a tela. Cada mudança fica na auditoria.</p>
  ${https ? '' : '<p><strong>A Sonda está rodando sem HTTPS.</strong> Ao gerar o certificado, ela reinicia em HTTPS.</p>'}
</aside>`;
  const padrao = https ? 443 : 80;
  const secaoPorta = `<section class="painel secao mb-6" aria-labelledby="t-porta"><form class="painel-corpo formulario formulario--compacto" method="post" action="/endereco/porta">${campoCsrf(c)}
  <h2 class="secao-titulo" id="t-porta">Porta</h2>
  ${portaFalhou ? alerta('aviso', `A porta <strong>${esc(portaFalhou.porta)}</strong> não abriu (${portaFalhou.erro === 'EACCES' ? 'sem permissão' : portaFalhou.erro === 'EADDRINUSE' ? 'em uso por outro programa' : esc(portaFalhou.erro)}) e a Sonda voltou sozinha para a ${porta}.`) : ''}
  <div class="formulario-linha formulario-linha--porta">
    ${campo('campo-porta', 'Porta de acesso', `<input class="entrada num" name="porta" type="number" min="1" max="65535" required value="${porta}" aria-describedby="porta-dica">`)}
    <button class="botao botao--secundario" type="submit">Mudar porta</button>
  </div>
  <p class="campo-dica" id="porta-dica">Hoje: ${porta}. ${porta === padrao ? `É a porta padrão do ${https ? 'HTTPS' : 'HTTP'}: o endereço não precisa de ":${porta}".` : `Com a ${padrao}, a porta padrão do ${https ? 'HTTPS' : 'HTTP'}, o endereço fica sem ":${porta}" no final.`} A Sonda testa a porta antes de trocar, reinicia em poucos segundos e, se a porta nova não abrir, volta sozinha para a atual.</p>
  <p class="campo-dica">Depois, libere a porta nova no firewall${linux ? ': <span class="mono">sudo ufw allow PORTA/tcp</span> ou <span class="mono">sudo firewall-cmd --permanent --add-port=PORTA/tcp &amp;&amp; sudo firewall-cmd --reload</span>.' : '. Instalações feitas pelo instalador 1.6.0 ou mais novo já liberam qualquer porta da Sonda no Firewall do Windows; nas mais antigas, rode o instalador de novo.'}</p>
</form></section>`;
  const secaoCf = `<section class="painel secao mb-6" aria-labelledby="t-so-cf"><form class="painel-corpo formulario formulario--compacto" method="post" action="/endereco/so-cloudflare">${campoCsrf(c)}
  <h2 class="secao-titulo" id="t-so-cf">Acesso só pela Cloudflare</h2>
  <p class="secao-descricao">${soCloudflare ? '<strong>Ligado.</strong> A Sonda recusa conexões que não venham da Cloudflare. O próprio servidor continua acessando por <span class="mono">localhost</span>.' : 'Com o proxy da Cloudflare na frente, quem souber o IP do servidor ainda abre a Sonda direto, sem a proteção dela. Ligando isto, a Sonda recusa essas conexões.'}</p>
  ${soCloudflare ? '' : viaCloudflare ? '' : alerta('aviso', 'Você está acessando a Sonda direto, sem passar pela Cloudflare. Para não se trancar do lado de fora, ligue isto abrindo a Sonda pelo nome que passa pela Cloudflare.')}
  <input type="hidden" name="ligar" value="${soCloudflare ? '0' : '1'}">
  <div class="formulario-acoes"><button class="botao botao--secundario" type="submit"${!soCloudflare && !viaCloudflare ? ' disabled' : ''}>${soCloudflare ? 'Desligar' : 'Ligar'}</button><span class="pequeno texto-2">Para desfazer sem a tela: apague a linha <span class="mono">"soCloudflare"</span> do config.json e reinicie a Sonda.</span></div>
</form></section>`;
  return layout('Endereço e HTTPS', `${topo}${avisos(c)}${andamento}${situacao}${secaoPorta}${secaoCf}
<div class="grade-lateral grade-lateral--larga">${form}${lado}</div>`, c, { ativo: 'endereco', refresh: t.rodando ? 3 : 0 });
}

// Mudando de porta: a Sonda reinicia e a página leva o navegador para o endereço novo.
export const telaMudandoPorta = (c, { nova, antiga, destino }) => acesso('Mudando a porta', `<div class="reiniciando" role="status" aria-live="polite">
  ${marcaAcesso}
  <h1 class="acesso-titulo">Mudando para a porta ${nova}…</h1>
  <p class="texto-2">A Sonda está reiniciando. Em alguns segundos esta página abre o endereço novo:</p>
  <p class="mono"><a href="${esc(destino)}">${esc(destino)}</a></p>
  <div class="progresso progresso--indeterminado" role="progressbar" aria-label="Reiniciando"><span class="progresso-barra"></span></div>
  <p class="minimo texto-3">Se não abrir, a porta ${nova} pode estar bloqueada no firewall. Se a porta não abrir no servidor, a Sonda volta sozinha para a ${antiga}.</p>
</div>`, { refresh: `6;url=${destino}` });
