package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// DigestPrefix starts every details digest.
const DigestPrefix = "sha256:"

// Digest is the details digest of a call (pontive-spec 51 §6.2): "sha256:"
// and the lowercase hex SHA-256 of the details' canonical JSON (RFC 8785).
// details is marshaled with encoding/json first; pass a json.RawMessage to
// digest JSON as it was received, without a round trip through Go values.
//
// Every Pontive SDK digests the same details to the same value, so a digest
// the resource server computes matches one an agent computed for CIBA.
func Digest(details any) (string, error) {
	raw, err := json.Marshal(details)
	if err != nil {
		return "", fmt.Errorf("approval: the details do not marshal to JSON: %w", err)
	}
	return DigestJSON(raw)
}

// DigestJSON is Digest of a JSON document.
func DigestJSON(raw []byte) (string, error) {
	canonical, err := Canonicalize(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return DigestPrefix + hex.EncodeToString(sum[:]), nil
}

// Canonicalize returns the RFC 8785 (JSON Canonicalization Scheme) form of a
// JSON document: object members sorted by their names' UTF-16 code units, no
// whitespace, strings with only the escapes JSON requires, and numbers as
// ECMAScript writes them (2500.0 is 2500, 1e21 is 1e+21, -0 is 0).
//
// A document with a duplicate member name, a number outside IEEE 754 double
// range or invalid UTF-8 is an error, as the RFC requires.
func Canonicalize(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var buf bytes.Buffer
	if err := canonicalValue(dec, &buf); err != nil {
		return nil, fmt.Errorf("approval: canonical JSON: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("approval: canonical JSON: data after the document")
	}
	return buf.Bytes(), nil
}

// canonicalValue writes the next value of dec. It reads tokens, not Go
// values, so a duplicate member name is seen rather than silently dropped.
func canonicalValue(dec *json.Decoder, buf *bytes.Buffer) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return canonicalObject(dec, buf)
		case '[':
			buf.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					buf.WriteByte(',')
				}
				if err := canonicalValue(dec, buf); err != nil {
					return err
				}
			}
			_, err := dec.Token() // ]
			buf.WriteByte(']')
			return err
		}
		return fmt.Errorf("unexpected %v", v)
	case string:
		return canonicalString(buf, v)
	case json.Number:
		return canonicalNumber(buf, v)
	case bool:
		buf.WriteString(strconv.FormatBool(v))
	case nil:
		buf.WriteString("null")
	}
	return nil
}

func canonicalObject(dec *json.Decoder, buf *bytes.Buffer) error {
	type member struct {
		name  string
		key   []uint16
		value []byte
	}
	var members []member
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		name, _ := tok.(string)
		if seen[name] {
			return fmt.Errorf("duplicate member %q", name)
		}
		seen[name] = true
		var value bytes.Buffer
		if err := canonicalValue(dec, &value); err != nil {
			return err
		}
		members = append(members, member{name: name, key: utf16.Encode([]rune(name)), value: value.Bytes()})
	}
	if _, err := dec.Token(); err != nil { // }
		return err
	}
	slices.SortFunc(members, func(a, b member) int { return slices.Compare(a.key, b.key) })
	buf.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := canonicalString(buf, m.name); err != nil {
			return err
		}
		buf.WriteByte(':')
		buf.Write(m.value)
	}
	buf.WriteByte('}')
	return nil
}

// canonicalString escapes only what JSON requires (RFC 8785 §3.2.2.2):
// the quote, the backslash and control characters, the five with a short
// form using it, the rest \u00xx in lowercase hex.
func canonicalString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("a string is not valid UTF-8")
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// canonicalNumber writes a number as ECMAScript's Number.prototype.toString
// does (RFC 8785 §3.2.2.3). encoding/json's float64 encoding is exactly that
// conversion, but for negative zero, which ECMAScript writes 0.
func canonicalNumber(buf *bytes.Buffer, n json.Number) error {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return fmt.Errorf("the number %s is not an IEEE 754 double", n)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	buf.Write(b)
	return nil
}
