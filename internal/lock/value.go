package lock

import (
	"errors"
	"strconv"
	"strings"
)

var encoder = strings.NewReplacer(" ", `\x20`, ">", `\x3e`, "#", `\x23`, "*", `\x2a`)

// enc is the canonical token for a literal value.
func enc(v string) string {
	q := strconv.Quote(v)
	return encoder.Replace(q[1 : len(q)-1])
}

func dec(tok string) (string, error) {
	if tok == "" {
		return "", errors.New("empty token")
	}
	v, err := strconv.Unquote(`"` + tok + `"`)
	if err != nil {
		return "", errors.New("invalid escape in token")
	}
	if enc(v) != tok {
		return "", errors.New("non-canonical token")
	}
	return v, nil
}

func decValue(tok string) (string, error) {
	if strings.Contains(tok, "*") {
		return "", errors.New("glob not allowed here")
	}
	return dec(tok)
}

// EscapeLiteral returns s in the held target form, where an unescaped `*`
// is a glob and `\*` and `\\` are literal.
func EscapeLiteral(s string) string {
	return escaper.Replace(s)
}

var escaper = strings.NewReplacer(`\`, `\\`, "*", `\*`)

// encTarget encodes a held target: globs stay raw, literals are encoded.
func encTarget(held string) string {
	atoms, err := parseAtoms(held)
	if err != nil {
		return enc(held)
	}
	var out strings.Builder
	var lit []byte
	flush := func() {
		if len(lit) > 0 {
			out.WriteString(enc(string(lit)))
			lit = lit[:0]
		}
	}
	for _, a := range atoms {
		if a.star {
			flush()
			out.WriteByte('*')
			continue
		}
		lit = append(lit, a.b)
	}
	flush()
	return out.String()
}

func decTarget(tok string) (string, error) {
	if tok == "" {
		return "", errors.New("empty token")
	}
	pieces := strings.Split(tok, "*")
	for i, p := range pieces {
		if p == "" {
			continue
		}
		v, err := dec(p)
		if err != nil {
			return "", err
		}
		pieces[i] = EscapeLiteral(v)
	}
	return strings.Join(pieces, "*"), nil
}
