package motor

import (
	"context"
	"net/url"
	"testing"
)

func TestEnderecoInterno(t *testing.T) {
	ctx := context.Background()
	for h, quer := range map[string]bool{"172.16.1.29": true, "10.0.0.5": true, "192.168.15.14": true, "127.0.0.1": true, "[fd00::1]": true,
		"8.8.8.8": false, "45.138.25.36": false, "172.32.0.1": false, "nome-que-nao-existe.invalid": false} {
		if g := EnderecoInterno(ctx, h); g != quer {
			t.Errorf("%s: %v", h, g)
		}
	}
}

func TestRedeMarcadaNoCadastro(t *testing.T) {
	u, _ := url.Parse("https://10.1.2.3/")
	for rede, quer := range map[string]bool{"": true, RedeInterna: true, RedeExterna: false} {
		v := &varredura{ctx: context.Background(), op: OpcoesVarrer{Rede: rede}, inicio: u}
		if g := v.redeInterna(); g != quer {
			t.Errorf("rede %q: %v", rede, g)
		}
	}
	u, _ = url.Parse("https://8.8.8.8/")
	v := &varredura{ctx: context.Background(), op: OpcoesVarrer{Rede: RedeInterna}, inicio: u}
	if !v.redeInterna() {
		t.Error("marcado como interno deve valer mesmo com IP público")
	}
}
