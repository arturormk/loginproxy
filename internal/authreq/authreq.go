// Package authreq parses the bodies of authentication requests (login,
// password change) strictly, extracts the credential fields, and re-encodes
// the remaining application fields for forwarding (BLUEPRINT §13).
//
// Two encodings are accepted: a JSON object and
// application/x-www-form-urlencoded. Anything ambiguous is rejected:
// duplicate fields (including duplicates disguised by JSON escapes), case
// variants of credential field names, wrong value types, trailing data.
package authreq

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// MaxBody bounds authentication request bodies.
const MaxBody = 64 << 10

// Error describes why a request was rejected. Status is the HTTP status to
// answer with. Messages never contain field values.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

func malformed(format string, args ...any) error {
	return &Error{Status: http.StatusBadRequest, Message: fmt.Sprintf(format, args...)}
}

type field struct {
	key  string
	json json.RawMessage // JSON encoding
	form string          // form encoding
}

// Body is a parsed authentication request body.
type Body struct {
	isJSON bool
	fields []field
}

// Parse reads and parses the request body. credentials lists the field
// names the operation consumes; keys that differ from them only in case
// are rejected as ambiguous.
func Parse(r *http.Request, credentials ...string) (*Body, error) {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return nil, &Error{Status: http.StatusUnsupportedMediaType, Message: "Content-Type must be application/json or application/x-www-form-urlencoded"}
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return nil, &Error{Status: http.StatusUnsupportedMediaType, Message: "only UTF-8 is supported"}
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return nil, malformed("could not read request body")
	}
	if len(data) > MaxBody {
		return nil, &Error{Status: http.StatusRequestEntityTooLarge, Message: "request body too large"}
	}

	var b *Body
	switch mt {
	case "application/json":
		b, err = parseJSON(data)
	case "application/x-www-form-urlencoded":
		b, err = parseForm(data)
	default:
		return nil, &Error{Status: http.StatusUnsupportedMediaType, Message: "Content-Type must be application/json or application/x-www-form-urlencoded"}
	}
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	for _, f := range b.fields {
		if seen[f.key] {
			return nil, malformed("duplicate field %q", f.key)
		}
		seen[f.key] = true
		for _, c := range credentials {
			if f.key != c && strings.EqualFold(f.key, c) {
				return nil, malformed("ambiguous field name %q (expected %q)", f.key, c)
			}
		}
	}
	return b, nil
}

func parseJSON(data []byte) (*Body, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, malformed("request body must be a JSON object")
	}
	b := &Body{isJSON: true}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, malformed("malformed JSON")
		}
		key, ok := tok.(string)
		if !ok {
			return nil, malformed("malformed JSON")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, malformed("malformed JSON")
		}
		b.fields = append(b.fields, field{key: key, json: raw})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, malformed("malformed JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, malformed("unexpected data after JSON object")
	}
	return b, nil
}

func parseForm(data []byte) (*Body, error) {
	b := &Body{}
	if len(data) == 0 {
		return b, nil
	}
	// url.ParseQuery would merge duplicates and lose order; parse pairs
	// directly so both can be checked and preserved.
	for _, pair := range strings.Split(string(data), "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		key, err1 := url.QueryUnescape(k)
		val, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil || key == "" {
			return nil, malformed("malformed form data")
		}
		b.fields = append(b.fields, field{key: key, form: val})
	}
	return b, nil
}

func (b *Body) find(key string) (*field, bool) {
	for i := range b.fields {
		if b.fields[i].key == key {
			return &b.fields[i], true
		}
	}
	return nil, false
}

// Has reports whether a field is present.
func (b *Body) Has(key string) bool {
	_, ok := b.find(key)
	return ok
}

// String returns a required string field.
func (b *Body) String(key string) (string, error) {
	f, ok := b.find(key)
	if !ok {
		return "", malformed("missing field %q", key)
	}
	if !b.isJSON {
		return f.form, nil
	}
	var s string
	if len(f.json) == 0 || f.json[0] != '"' || json.Unmarshal(f.json, &s) != nil {
		return "", malformed("field %q must be a string", key)
	}
	return s, nil
}

// Bool returns an optional boolean field; absent means false. Forms accept
// true/on/1 and false/0/"".
func (b *Body) Bool(key string) (bool, error) {
	f, ok := b.find(key)
	if !ok {
		return false, nil
	}
	if b.isJSON {
		switch string(f.json) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return false, malformed("field %q must be true or false", key)
	}
	switch f.form {
	case "true", "on", "1":
		return true, nil
	case "false", "0", "":
		return false, nil
	}
	return false, malformed("field %q must be true or false", key)
}

// Len returns the number of fields.
func (b *Body) Len() int { return len(b.fields) }

// Remove deletes fields.
func (b *Body) Remove(keys ...string) {
	out := b.fields[:0]
	for _, f := range b.fields {
		drop := false
		for _, k := range keys {
			if f.key == k {
				drop = true
			}
		}
		if !drop {
			out = append(out, f)
		}
	}
	b.fields = out
}

// Encode returns the remaining fields in the original encoding and order,
// with application values unchanged, and the Content-Type to send.
func (b *Body) Encode() ([]byte, string) {
	var buf bytes.Buffer
	if b.isJSON {
		buf.WriteByte('{')
		for i, f := range b.fields {
			if i > 0 {
				buf.WriteByte(',')
			}
			k, _ := json.Marshal(f.key)
			buf.Write(k)
			buf.WriteByte(':')
			buf.Write(f.json)
		}
		buf.WriteByte('}')
		return buf.Bytes(), "application/json"
	}
	for i, f := range b.fields {
		if i > 0 {
			buf.WriteByte('&')
		}
		buf.WriteString(url.QueryEscape(f.key))
		buf.WriteByte('=')
		buf.WriteString(url.QueryEscape(f.form))
	}
	return buf.Bytes(), "application/x-www-form-urlencoded"
}
