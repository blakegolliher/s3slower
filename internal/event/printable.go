package event

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Messagef prints a message for the user to standard error. It is one line of
// text whatever is in it, such as the name of another user's program.
func Messagef(format string, args ...any) {
	fmt.Fprintln(os.Stderr, Printable(fmt.Sprintf(format, args...)))
}

// Printable returns s with everything that is not a visible character or a
// space written as an escape sequence, such as \n or \x1b. What an event says
// comes from requests and process names, which can hold anything: a line break
// would make two records of one in the output, and an escape character could
// have the terminal do as the sender likes.
//
// It is for output that people read. A backslash in s stays as it is, so the
// result cannot be turned back into s.
func Printable(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			clean = false
			break
		}
	}
	if clean {
		return s
	}

	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString(`\x`)
			b.WriteString(strconv.FormatUint(uint64(s[i])|0x100, 16)[1:])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		i += size
	}
	return b.String()
}
