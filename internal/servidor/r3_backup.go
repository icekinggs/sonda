package servidor

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/avisos"
	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Backup e restauração ----------

func init() {
	registrar(rotaBackup)
	maxBackup = func() int64 {
		mb := 512.0
		if v, ok := os.LookupEnv("SONDA_BACKUP_MAX_MB"); ok {
			if n := r3Num(v); n > 0 {
				mb = n
			}
		}
		return int64(mb * 1024 * 1024)
	}
	restaurarNaInstalacao = func(s *Servidor, w http.ResponseWriter, f *Form, ip string) {
		r, msg := s.r3RestaurarBackup(f.Arquivos["arquivo"], f.Get("senhaBackup"), "instalacao", ip)
		if msg != "" {
			s.tent.Errou(ip)
			s.Responder(w, 400, telas.TelaInstalar(telas.Ctx{ErroRestaurar: msg}, s.arqToken()))
			return
		}
		s.Responder(w, 200, telas.TelaRestaurando(r))
	}
}

// r3RestaurarBackup confere o backup inteiro, deixa os arquivos prontos e reinicia. A troca acontece na subida
// (banco.Abrir). Devolve o resumo do backup, ou a mensagem de erro.
func (s *Servidor) r3RestaurarBackup(buf []byte, senha, quem, ip string) (telas.Restaurado, string) {
	if len(buf) == 0 {
		return telas.Restaurado{}, "Escolha o arquivo do backup (termina em .sonda-backup)."
	}
	if s.r3Rodando() > 0 {
		return telas.Restaurado{}, "Há varreduras rodando. Espere terminarem, ou cancele, antes de restaurar."
	}
	if !s.r3ComInicializador() {
		return telas.Restaurado{}, `A restauração precisa reiniciar a Sonda, e ela não está rodando como serviço. Inicie pelo serviço (ou com "npm start") e tente de novo.`
	}
	ab, err := banco.AbrirBackup(buf, senha)
	if err != nil {
		return telas.Restaurado{}, err.Error()
	}
	texto := func(k string) string { x, _ := ab.Cab[k].(string); return x }
	if err := banco.PrepararRestauracao(s.D.Dir, ab, map[string]any{"quem": quem, "ip": ip, "criadoEm": texto("criadoEm"), "versao": texto("versao")}); err != nil {
		return telas.Restaurado{}, err.Error()
	}
	s.D.Auditar(quem, "backup_restauracao", "Backup de "+r3DataHora(texto("criadoEm"), s.r3Local())+": "+strconv.Itoa(ab.Usuarios)+" usuários, "+strconv.Itoa(ab.Varreduras)+" varreduras. A Sonda reinicia com estes dados.", ip)
	if s.Sair != nil {
		time.AfterFunc(800*time.Millisecond, func() { s.Sair(Reiniciar) })
	}
	return telas.Restaurado{CriadoEm: texto("criadoEm"), Empresa: texto("empresa"), Usuarios: ab.Usuarios, Varreduras: ab.Varreduras}, ""
}

var (
	r3FazendoMu sync.Mutex
	r3Fazendo   = map[*Servidor]bool{}
)

// r3BackupAutomatico: todo dia no horário escolhido, guarda em dados/backups e apaga os mais antigos.
func (s *Servidor) r3BackupAutomatico(agora time.Time, forcar bool) {
	d := s.D
	loc := s.r3Local()
	r3FazendoMu.Lock()
	if r3Fazendo[s] {
		r3FazendoMu.Unlock()
		return
	}
	d.Mu.Lock()
	b := d.Preferencias.Backup
	if b == nil || b.Senha == "" {
		d.Mu.Unlock()
		r3FazendoMu.Unlock()
		return
	}
	if !forcar {
		base := b.UltimaTentativa
		if base == "" {
			base = b.Desde
		}
		if !b.Ativo || telas.ProximaExecucao(&banco.Agenda{Freq: "diaria", Hora: b.Hora}, r3LerISO(base)).After(agora) {
			d.Mu.Unlock()
			r3FazendoMu.Unlock()
			return
		}
	}
	r3Fazendo[s] = true
	r3FazendoMu.Unlock()
	b.UltimaTentativa = banco.ISO(agora)
	senhaCifrada, manter, empresa := b.Senha, b.Manter, d.Preferencias.Empresa
	d.Mu.Unlock()
	defer func() {
		r3FazendoMu.Lock()
		delete(r3Fazendo, s)
		r3FazendoMu.Unlock()
		d.SalvarPreferencias()
	}()
	var ult *banco.UltimoBackup
	senha, err := d.Cofre.Decifrar(senhaCifrada)
	var buf []byte
	if err == nil {
		buf, err = banco.GerarBackup(d.Dir, senha, empresa, map[string]any{"versao": telas.Versao.Numero, "automatico": true})
	}
	nome := ""
	if err == nil {
		nome, err = banco.GuardarBackup(d.Dir, buf, agora.In(loc), manter)
	}
	if err == nil {
		ult = &banco.UltimoBackup{Em: banco.AgoraISO(), OK: true, Nome: nome, Tamanho: int64(len(buf))}
	} else {
		ult = &banco.UltimoBackup{Em: banco.AgoraISO(), OK: false, Detalhe: cortarJS(err.Error(), 300)}
	}
	d.Mu.Lock()
	if b := d.Preferencias.Backup; b != nil {
		b.Ultimo = ult
	}
	endereco := ""
	if d.Preferencias.Avisos != nil {
		endereco = d.Preferencias.Avisos.Endereco
	}
	d.Mu.Unlock()
	if !ult.OK {
		d.Auditar("sonda", "backup_falhou", ult.Detalhe, "")
		link := ""
		if endereco != "" {
			link = endereco + "/backup"
		}
		go s.r3Avisar(avisos.Mensagem{Titulo: "Sonda: o backup automático falhou", Linhas: []string{"Motivo: " + ult.Detalhe, "Confira o espaço em disco do servidor e a tela Backup."}, Link: link}, "")
	}
}

var reHora = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

func rotaBackup(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/backup" && !strings.HasPrefix(p.Caminho, "/backup/") {
		return false
	}
	d, f, u := s.D, p.F, p.U
	tela := func(c telas.Ctx, status int) {
		guardados := banco.BackupsGuardados(d.Dir)
		ini, rod := s.r3ComInicializador(), s.r3Rodando()
		s.r3Tela(w, status, func() string {
			return telas.TelaBackup(&c, telas.OpcoesBackup{B: d.Preferencias.Backup, Guardados: guardados, Pasta: filepath.Join(d.Dir, "backups"), Antes: filepath.Join(d.Dir, "antes-da-restauracao"),
				Inicializador: ini, Rodando: rod, Minimo: banco.SenhaBackupMin})
		})
	}
	erroEm := func(m, alvo string, status int, form map[string]string) bool {
		c := r3Ctx(p, "", m, form)
		c.Alvo = alvo
		tela(c, status)
		return true
	}
	if f == nil {
		if p.Caminho == "/backup" {
			tela(p.C, 200)
		} else {
			s.Ir(w, "/backup")
		}
		return true
	}
	// Ações que entregam ou trocam todos os dados pedem a senha de quem está pedindo.
	confereMinhaSenha := func() string {
		if s.tent.Bloqueado(p.IP, "u:"+u.Login) {
			return "Muitas tentativas. Espere 15 minutos."
		}
		d.Mu.RLock()
		sal, hash := u.Sal, u.Hash
		d.Mu.RUnlock()
		if banco.ConfereSenha(f.Get("minhaSenha"), sal, hash) {
			return ""
		}
		s.tent.Errou(p.IP, "u:"+u.Login)
		d.Auditar(u.Login, "backup_senha_errada", p.Caminho, p.IP)
		return "Sua senha da Sonda está incorreta."
	}
	minimo := banco.SenhaBackupMin
	senhaNova := func(campo, campo2 string) (string, string) {
		x := f.Get(campo)
		if tamanhoJS(x) < minimo {
			return "", "A senha do backup precisa ter pelo menos " + strconv.Itoa(minimo) + " caracteres."
		}
		if tamanhoJS(x) > 200 {
			return "", "A senha do backup é grande demais."
		}
		if x != f.Get(campo2) {
			return "", "As senhas do backup não conferem."
		}
		return x, ""
	}
	baixar := func(buf []byte, nome string) {
		s.Responder(w, 200, string(buf), [2]string{"Content-Type", "application/octet-stream"}, [2]string{"Content-Disposition", `attachment; filename="` + nome + `"`}, [2]string{"Content-Length", strconv.Itoa(len(buf))})
	}

	switch p.Caminho {
	case "/backup/baixar":
		senha, e := senhaNova("senhaBackup", "senhaBackup2")
		if e != "" {
			return erroEm(e, "baixar", 400, nil)
		}
		if e := confereMinhaSenha(); e != "" {
			return erroEm(e, "baixar", 403, nil)
		}
		loc := s.r3Local()
		d.Mu.RLock()
		empresa := d.Preferencias.Empresa
		d.Mu.RUnlock()
		buf, err := banco.GerarBackup(d.Dir, senha, empresa, map[string]any{"versao": telas.Versao.Numero})
		if err != nil {
			s.Responder(w, 500, "Erro interno.", [2]string{"Content-Type", "text/plain; charset=utf-8"})
			return true
		}
		d.Auditar(u.Login, "backup_baixado", strconv.FormatFloat(float64(len(buf))/1024/1024, 'f', 1, 64)+" MB", p.IP)
		baixar(buf, "sonda-"+time.Now().In(loc).Format("2006-01-02-1504")+".sonda-backup")
		return true
	case "/backup/arquivo":
		nome := f.Get("nome")
		if !banco.NomeBackup.MatchString(nome) {
			return erroEm("Backup não encontrado.", "", 404, nil)
		}
		buf, err := os.ReadFile(filepath.Join(d.Dir, "backups", nome))
		if err != nil {
			return erroEm("Backup não encontrado. Ele pode ter sido apagado por ser antigo.", "", 404, nil)
		}
		d.Auditar(u.Login, "backup_baixado", nome, p.IP)
		baixar(buf, nome)
		return true
	case "/backup/automatico":
		d.Mu.RLock()
		ant := banco.Backup{}
		if d.Preferencias.Backup != nil {
			ant = *d.Preferencias.Backup
		}
		d.Mu.RUnlock()
		ativo := f.Get("ativo") == "1"
		hora := f.Get("hora")
		if hora == "" {
			hora = "03:00"
		}
		manterTxt := f.Get("manter")
		if manterTxt == "" {
			manterTxt = "7"
		}
		manter, manterOk := r3Inteiro(r3Num(manterTxt))
		form := map[string]string{"ativo": "", "hora": hora, "manter": f.Get("manter")}
		if ativo {
			form["ativo"] = "1"
		}
		erro := func(m string) bool { return erroEm(m, "automatico", 400, form) }
		if !reHora.MatchString(hora) {
			return erro("Informe o horário do backup, como 03:00.")
		}
		if !manterOk || manter < 1 || manter > 90 {
			return erro("Guarde de 1 a 90 backups.")
		}
		senha := ant.Senha
		if f.Get("senhaBackup") != "" {
			x, e := senhaNova("senhaBackup", "senhaBackup2")
			if e != "" {
				return erro(e)
			}
			senha = d.Cofre.Cifrar(x)
		}
		if ativo && senha == "" {
			return erro("Escolha a senha dos backups automáticos. Sem ela, ninguém consegue restaurar.")
		}
		mudouHora := ant.Hora != hora || !ant.Ativo
		novo := ant
		novo.Ativo, novo.Hora, novo.Manter, novo.Senha = ativo, hora, manter, senha
		if mudouHora {
			novo.Desde, novo.UltimaTentativa = banco.AgoraISO(), ""
		}
		d.Mu.Lock()
		d.Preferencias.Backup = &novo
		d.Mu.Unlock()
		d.SalvarPreferencias()
		det := "Automático desligado"
		if ativo {
			det = "Automático todo dia às " + hora + ", guarda " + strconv.Itoa(manter)
			if f.Get("senhaBackup") != "" {
				det += "; senha trocada"
			}
		}
		d.Auditar(u.Login, "backup_configurado", det, p.IP)
		if f.Get("agora") == "1" {
			if senha == "" {
				return erro("Escolha a senha dos backups antes.")
			}
			s.r3BackupAutomatico(time.Now(), true)
			d.Mu.RLock()
			var ult *banco.UltimoBackup
			if b := d.Preferencias.Backup; b != nil {
				ult = b.Ultimo
			}
			d.Mu.RUnlock()
			if ult != nil && ult.OK {
				tela(r3Ctx(p, "Backup feito: "+ult.Nome+".", "", nil), 200)
				return true
			}
			det := "motivo desconhecido"
			if ult != nil && ult.Detalhe != "" {
				det = ult.Detalhe
			}
			return erroEm("O backup falhou: "+det, "automatico", 500, nil)
		}
		if ativo {
			tela(r3Ctx(p, "Backup automático ligado: todo dia às "+hora+".", "", nil), 200)
		} else {
			tela(r3Ctx(p, "Backup automático desligado.", "", nil), 200)
		}
		return true
	case "/backup/restaurar":
		if f.Get("confirmo") != "1" {
			return erroEm("Marque a caixa confirmando que os dados de agora serão substituídos.", "restaurar", 400, nil)
		}
		if e := confereMinhaSenha(); e != "" {
			return erroEm(e, "restaurar", 403, nil)
		}
		r, msg := s.r3RestaurarBackup(f.Arquivos["arquivo"], f.Get("senhaBackup"), u.Login, p.IP)
		if msg != "" {
			d.Auditar(u.Login, "backup_restauracao_recusada", msg, p.IP)
			return erroEm(msg, "restaurar", 400, nil)
		}
		s.Responder(w, 200, telas.TelaRestaurando(r))
		return true
	}
	s.Ir(w, "/backup")
	return true
}
