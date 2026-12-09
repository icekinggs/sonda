package servidor

import (
	"errors"
	"strconv"
	"strings"
)

// QR code (modo byte, correção M, versões 1 a 10): porta do qr() de app/banco.js, com a mesma escolha de
// máscara, para sair o mesmo desenho.

var (
	r1EccM    = []int{0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26}
	r1BlocosM = []int{0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5}
)

func r1ModulosDados(v int) int {
	r := (16*v+128)*v + 64
	if v >= 2 {
		n := v/7 + 2
		r -= (25*n-10)*n - 55
		if v >= 7 {
			r -= 36
		}
	}
	return r
}

func r1Capacidade(v int) int { return r1ModulosDados(v)/8 - r1EccM[v]*r1BlocosM[v] }

func r1Bit(x, i int) bool { return (uint32(x)>>uint(i))&1 != 0 }

func r1GfMul(x, y int) int {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11d)
		z ^= ((y >> uint(i)) & 1) * x
	}
	return z
}

func r1DivisorRs(grau int) []int {
	r := make([]int, grau)
	r[grau-1] = 1
	raiz := 1
	for i := 0; i < grau; i++ {
		for j := range r {
			r[j] = r1GfMul(r[j], raiz)
			if j+1 < len(r) {
				r[j] ^= r[j+1]
			}
		}
		raiz = r1GfMul(raiz, 2)
	}
	return r
}

func r1RestoRs(dados, div []int) []int {
	r := make([]int, len(div))
	for _, b := range dados {
		f := b ^ r[0]
		r = append(r[1:], 0)
		for i, c := range div {
			r[i] ^= r1GfMul(c, f)
		}
	}
	return r
}

// r1QR: a matriz do QR (true = escuro).
func r1QR(texto string) ([][]bool, error) {
	bs := []byte(texto)
	v := 1
	for ; v <= 10; v++ {
		t := 8
		if v >= 10 {
			t = 16
		}
		if 4+t+len(bs)*8 <= r1Capacidade(v)*8 {
			break
		}
	}
	if v > 10 {
		return nil, errors.New("texto grande demais para o QR")
	}
	var bits []int
	por := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (val>>uint(i))&1)
		}
	}
	por(4, 4)
	if v < 10 {
		por(len(bs), 8)
	} else {
		por(len(bs), 16)
	}
	for _, b := range bs {
		por(int(b), 8)
	}
	cap8 := r1Capacidade(v) * 8
	por(0, min(4, cap8-len(bits)))
	por(0, (8-len(bits)%8)%8)
	for p := 0xec; len(bits) < cap8; p ^= 0xec ^ 0x11 {
		por(p, 8)
	}
	var dados []int
	for i := 0; i < len(bits); i += 8 {
		x := 0
		for _, b := range bits[i : i+8] {
			x = x<<1 | b
		}
		dados = append(dados, x)
	}
	nb, ecc, brutos := r1BlocosM[v], r1EccM[v], r1ModulosDados(v)/8
	curtos, tamCurto, div := nb-brutos%nb, brutos/nb, r1DivisorRs(ecc)
	var blocos [][]int
	k := 0
	for i := 0; i < nb; i++ {
		n := tamCurto - ecc
		if i >= curtos {
			n++
		}
		d := append([]int(nil), dados[k:k+n]...)
		k += n
		e := r1RestoRs(d, div)
		if i < curtos {
			d = append(d, 0)
		}
		blocos = append(blocos, append(d, e...))
	}
	var final []int
	for i := range blocos[0] {
		for j, b := range blocos {
			if i != tamCurto-ecc || j >= curtos {
				final = append(final, b[i])
			}
		}
	}

	n := v*4 + 17
	m := make([][]bool, n)
	fixo := make([][]bool, n)
	for i := range m {
		m[i], fixo[i] = make([]bool, n), make([]bool, n)
	}
	pos := func(x, y int, escuro bool) { m[y][x] = escuro; fixo[y][x] = true }
	abs := func(a int) int {
		if a < 0 {
			return -a
		}
		return a
	}
	for i := 0; i < n; i++ {
		pos(6, i, i%2 == 0)
		pos(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := max(abs(dx), abs(dy))
				x, y := c[0]+dx, c[1]+dy
				if x >= 0 && x < n && y >= 0 && y < n {
					pos(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	if v >= 2 {
		na := v/7 + 2
		passo := (v*4 + 4 + na*2 - 2 - 1) / (na*2 - 2) * 2
		ps := []int{6}
		for p := n - 7; len(ps) < na; p -= passo {
			ps = append(ps[:1], append([]int{p}, ps[1:]...)...)
		}
		for i, a := range ps {
			for j, b := range ps {
				if (i == 0 && j == 0) || (i == 0 && j == na-1) || (i == na-1 && j == 0) {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						pos(a+dx, b+dy, max(abs(dx), abs(dy)) != 1)
					}
				}
			}
		}
	}
	formato := func(mascara int) {
		r := mascara // correção M = 00
		for i := 0; i < 10; i++ {
			r = (r << 1) ^ ((r >> 9) * 0x537)
		}
		b := ((mascara << 10) | r) ^ 0x5412
		for i := 0; i <= 5; i++ {
			pos(8, i, r1Bit(b, i))
		}
		pos(8, 7, r1Bit(b, 6))
		pos(8, 8, r1Bit(b, 7))
		pos(7, 8, r1Bit(b, 8))
		for i := 9; i < 15; i++ {
			pos(14-i, 8, r1Bit(b, i))
		}
		for i := 0; i < 8; i++ {
			pos(n-1-i, 8, r1Bit(b, i))
		}
		for i := 8; i < 15; i++ {
			pos(8, n-15+i, r1Bit(b, i))
		}
		pos(8, n-8, true)
	}
	formato(0)
	if v >= 7 {
		r := v
		for i := 0; i < 12; i++ {
			r = (r << 1) ^ ((r >> 11) * 0x1f25)
		}
		b := (v << 12) | r
		for i := 0; i < 18; i++ {
			a, c := n-11+i%3, i/3
			pos(a, c, r1Bit(b, i))
			pos(c, a, r1Bit(b, i))
		}
	}
	i := 0
	for dir := n - 1; dir >= 1; dir -= 2 {
		if dir == 6 {
			dir = 5
		}
		for vert := 0; vert < n; vert++ {
			for j := 0; j < 2; j++ {
				x := dir - j
				y := vert
				if (dir+1)&2 == 0 {
					y = n - 1 - vert
				}
				if !fixo[y][x] && i < len(final)*8 {
					m[y][x] = r1Bit(final[i>>3], 7-(i&7))
					i++
				}
			}
		}
	}
	mascaras := []func(x, y int) bool{
		func(x, y int) bool { return (x+y)%2 == 0 }, func(x, y int) bool { return y%2 == 0 }, func(x, y int) bool { return x%3 == 0 },
		func(x, y int) bool { return (x+y)%3 == 0 }, func(x, y int) bool { return (x/3+y/2)%2 == 0 }, func(x, y int) bool { return x*y%2+x*y%3 == 0 },
		func(x, y int) bool { return (x*y%2+x*y%3)%2 == 0 }, func(x, y int) bool { return ((x+y)%2+x*y%3)%2 == 0 },
	}
	aplicar := func(k int) {
		for y := 0; y < n; y++ {
			for x := 0; x < n; x++ {
				if !fixo[y][x] && mascaras[k](x, y) {
					m[y][x] = !m[y][x]
				}
			}
		}
	}
	// Escolhe a máscara com menos penalidade (sequências longas, blocos 2x2 e desequilíbrio de cor).
	penalidade := func() int {
		p, escuros := 0, 0
		for a := 0; a < n; a++ {
			for _, lin := range []bool{true, false} {
				corrida := 1
				for b := 1; b <= n; b++ {
					var atual, ant bool
					if lin {
						ant = m[a][b-1]
						if b < n {
							atual = m[a][b]
						}
					} else {
						ant = m[b-1][a]
						if b < n {
							atual = m[b][a]
						}
					}
					if b < n && atual == ant {
						corrida++
					} else {
						if corrida >= 5 {
							p += corrida - 2
						}
						corrida = 1
					}
				}
			}
		}
		for y := 0; y < n; y++ {
			for x := 0; x < n; x++ {
				if m[y][x] {
					escuros++
				}
				if x < n-1 && y < n-1 && m[y][x] == m[y][x+1] && m[y][x] == m[y+1][x] && m[y][x] == m[y+1][x+1] {
					p += 3
				}
			}
		}
		return p + abs(escuros*20-n*n*10)/(n*n)*10
	}
	melhor, menor := 0, -1
	for k := 0; k < 8; k++ {
		aplicar(k)
		formato(k)
		if p := penalidade(); menor < 0 || p < menor {
			menor, melhor = p, k
		}
		aplicar(k)
	}
	aplicar(melhor)
	formato(melhor)
	return m, nil
}

// r1QRSvg: SVG do QR, com 4 módulos de margem branca (o leitor precisa dela).
func r1QRSvg(texto, rotulo string) string {
	m, err := r1QR(texto)
	if err != nil {
		return ""
	}
	n := len(m)
	t := strconv.Itoa(n + 8)
	var d strings.Builder
	for y, lin := range m {
		for x, esc := range lin {
			if esc {
				d.WriteString("M" + strconv.Itoa(x+4) + " " + strconv.Itoa(y+4) + "h1v1h-1z")
			}
		}
	}
	return `<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ` + t + ` ` + t + `" role="img" aria-label="` + rotulo + `" shape-rendering="crispEdges"><rect width="` + t + `" height="` + t + `" fill="#fff"/><path d="` + d.String() + `" fill="#000"/></svg>`
}
