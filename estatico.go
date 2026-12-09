// Package sonda guarda os arquivos que vão dentro do executável: o CSS e as fontes das telas.
package sonda

import "embed"

// Estaticos: estilo.css e as fontes, com os mesmos caminhos da versão em JavaScript (app/).
//
//go:embed app/estilo.css app/fontes/*.woff2
var Estaticos embed.FS
