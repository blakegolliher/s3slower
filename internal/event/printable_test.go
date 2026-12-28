package event

import (
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		"data/key 1.csv":          "data/key 1.csv",
		"données/汉字/ключ":         "données/汉字/ключ",
		`a\b`:                     `a\b`,
		"a\nb\r\tc":               `a\nb\r\tc`,
		"\x1b[2J":                 `\x1b[2J`,
		"\x00\x7f":                `\x00\x7f`,
		"\u0085\u2028\u202e":      `\u0085\u2028\u202e`, // next line, line separator, right-to-left override
		"cut\xe6\xb1":             `cut\xe6\xb1`,
		"\x05\xff":                `\x05\xff`,
		"non\u00a0breaking":       `non\u00a0breaking`,
		"replacement \uFFFD kept": "replacement \uFFFD kept",
	} {
		assert.Equal(t, want, Printable(in), "%q", in)
	}
}

func FuzzPrintable(f *testing.F) {
	f.Add("a\nb\xff汉")
	f.Fuzz(func(t *testing.T, s string) {
		out := Printable(s)
		if !utf8.ValidString(out) {
			t.Fatalf("%q gave invalid UTF-8", s)
		}
		for _, r := range out {
			if !unicode.IsPrint(r) {
				t.Fatalf("%q left %q", s, r)
			}
		}
		if Printable(out) != out {
			t.Fatalf("%q is escaped twice", s)
		}
	})
}
