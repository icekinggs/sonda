package regras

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

// RegrasDominio: dominio.json das regras em uso (embutido ou do pacote instalado).
func RegrasDominio() *Dominio { return demais().dominio }
