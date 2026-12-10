package regras

import (
	"encoding/json"
	"sync"
)

// ---------- Endereço e HTTPS (dominio.json): DNS públicos, proxy da Cloudflare, nomes internos e TSIG ----------

type Dominio struct {
	DNSPublicos           []string          `json:"dnsPublicos"`
	PortasProxyCloudflare []int             `json:"portasProxyCloudflare"`
	SufixosInternos       []string          `json:"sufixosInternos"`
	AlgoritmosTsig        map[string]string `json:"algoritmosTsig"` // nome do algoritmo → hash (sha256, sha512, sha1)
	DiasCertificado       int               `json:"diasCertificadoProprio"`
	DiasParaRenovar       int               `json:"diasParaRenovar"`
	CodigosDNS            map[string]string `json:"codigosDns"` // RCODE da resposta → explicação
}

var (
	dominioUma sync.Once
	dominio    Dominio
)

// RegrasDominio: lido uma vez do arquivo embutido.
func RegrasDominio() *Dominio {
	dominioUma.Do(func() {
		b, err := padrao.ReadFile("padrao/dominio.json")
		if err == nil {
			err = json.Unmarshal(b, &dominio)
		}
		if err != nil {
			panic("dominio.json inválido: " + err.Error())
		}
	})
	return &dominio
}
