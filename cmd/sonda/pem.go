package main

import "encoding/pem"

func encodePEM(tipo string, dados []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: tipo, Bytes: dados})
}
