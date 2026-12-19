package qr

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

// inputFor is the input generator of testdata/reference.cpp.
func inputFor(seed uint32, n int) []byte {
	v := make([]byte, n)
	x := seed*2654435761 + 1
	for i := range v {
		x = x*1664525 + 1013904223
		v[i] = byte(x >> 24)
	}
	return v
}

const otpauthURI = "otpauth://totp/Example%20Corp:ana@example.org?algorithm=SHA1&digits=6" +
	"&issuer=Example+Corp&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func grid(c *Code) []string {
	rows := make([]string, c.Size)
	for y := range c.Size {
		var b strings.Builder
		for x := range c.Size {
			if c.Dark(x, y) {
				b.WriteByte('#')
			} else {
				b.WriteByte('.')
			}
		}
		rows[y] = b.String()
	}
	return rows
}

// TestMatchesReference compares every module of the port's output with
// that of Project Nayuki's C++ library, for inputs that cover all 40
// versions' capacity range, every error correction level and an otpauth
// URI (testdata/reference.cpp, testdata/golden.txt).
func TestMatchesReference(t *testing.T) {
	f, err := os.Open("testdata/golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	var seed uint32 = 1
	versions := map[int]bool{}
	var otpauthRows []string
	cases := 0
	type golden struct {
		name              string
		n, ver, ecc, mask int
		digest            string
	}
	var all []golden
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "  ") {
			otpauthRows = append(otpauthRows, line[2:])
			continue
		}
		fs := strings.Fields(line)
		if len(fs) != 6 {
			t.Fatalf("bad line %q", line)
		}
		g := golden{name: fs[0], digest: fs[5]}
		for i, p := range []*int{&g.n, &g.ver, &g.ecc, &g.mask} {
			if *p, err = strconv.Atoi(fs[i+1]); err != nil {
				t.Fatal(err)
			}
		}
		all = append(all, g)
	}
	for _, g := range all {
		var data []byte
		ecl := Medium
		switch {
		case strings.HasPrefix(g.name, "random-"):
			data = inputFor(seed, g.n)
			seed++
		case strings.HasPrefix(g.name, "ecc-"):
			data = inputFor(seed, g.n)
			seed++
			n, _ := strconv.Atoi(strings.TrimPrefix(g.name, "ecc-"))
			ecl = ECC(n)
		case g.name == "otpauth":
			data = []byte(otpauthURI)
		}
		c, err := Encode(data, ecl)
		if err != nil {
			t.Fatalf("%s: %v", g.name, err)
		}
		cases++
		versions[c.Version] = true
		if c.Version != g.ver || int(c.ECC) != g.ecc || c.Mask != g.mask {
			t.Errorf("%s: version %d ecc %d mask %d, reference %d %d %d", g.name, c.Version, c.ECC, c.Mask, g.ver, g.ecc, g.mask)
		}
		rows := grid(c)
		sum := sha256.Sum256([]byte(strings.Join(rows, "\n")))
		if hex.EncodeToString(sum[:]) != g.digest {
			t.Errorf("%s: modules differ from the reference", g.name)
			if g.name == "otpauth" {
				for y := range rows {
					if rows[y] != otpauthRows[y] {
						t.Errorf("row %d:\n got %s\nwant %s", y, rows[y], otpauthRows[y])
					}
				}
			}
		}
	}
	if cases != 51 || len(versions) < 35 || !versions[1] || !versions[40] {
		t.Errorf("coverage: %d cases, versions %v", cases, versions)
	}
}

func TestTooLong(t *testing.T) {
	if _, err := Encode(make([]byte, 2332), Medium); !errors.Is(err, ErrTooLong) {
		t.Errorf("2332 bytes at M: %v", err)
	}
	if _, err := Encode(make([]byte, 2954), Low); !errors.Is(err, ErrTooLong) {
		t.Errorf("2954 bytes at L: %v", err)
	}
	if c, err := Encode(make([]byte, 2953), Low); err != nil || c.Version != 40 {
		t.Errorf("2953 bytes at L: %v", err)
	}
}

func TestSVG(t *testing.T) {
	c, err := Encode([]byte(otpauthURI), Medium)
	if err != nil {
		t.Fatal(err)
	}
	svg := c.SVG(4)
	dim := strconv.Itoa(c.Size + 8)
	if !strings.HasPrefix(svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `+dim+" "+dim+`"`) || !strings.HasSuffix(svg, "</svg>") {
		t.Errorf("SVG %.120s…", svg)
	}
	dark := 0
	for y := range c.Size {
		for x := range c.Size {
			if c.Dark(x, y) {
				dark++
			}
		}
	}
	if n := strings.Count(svg, "h1v1h-1z"); n != dark {
		t.Errorf("%d squares for %d dark modules", n, dark)
	}
	// The top-left module is the corner of a finder pattern.
	if !strings.Contains(svg, `d="M4,4h1v1h-1z`) || c.Dark(-1, 0) || c.Dark(0, c.Size) {
		t.Error("finder corner or bounds wrong")
	}
}

func BenchmarkEncodeOTPAuth(b *testing.B) {
	for b.Loop() {
		c, _ := Encode([]byte(otpauthURI), Medium)
		_ = c.SVG(4)
	}
}
