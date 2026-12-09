package assinatura

import (
	"crypto/ed25519"
	"testing"
)

func TestAssinatura(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	dados := []byte("conteúdo")
	sig := Assinar(priv, Regras, dados)
	if err := conferirCom(pub, Regras, dados, sig); err != nil {
		t.Fatal(err)
	}
	if conferirCom(pub, Executavel, dados, sig) == nil {
		t.Fatal("assinatura de regras não pode valer como executável")
	}
	if conferirCom(pub, Regras, []byte("conteúdo alterado"), sig) == nil {
		t.Fatal("dado alterado passou")
	}
	if conferirCom(pub, Regras, dados, "lixo") == nil || Conferir(Regras, dados, sig) == nil {
		t.Fatal("assinatura de outra chave ou malformada passou")
	}
	if len(chave()) != ed25519.PublicKeySize {
		t.Fatal("chave pública embutida inválida")
	}
}
