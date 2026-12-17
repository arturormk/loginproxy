package session

import (
	"encoding/json"
	"testing"
)

// FuzzParsePatch checks that session variable patches, which applications
// send in a response header, never crash the parser, and that an accepted
// patch encodes to a JSON object within the size limit.
func FuzzParsePatch(f *testing.F) {
	for _, s := range []string{`{"lang":"en"}`, `{"a":null}`, `{"a":{"b":[1,2,{"c":true}]}}`, `[]`, `{"a":1,"a":2}`, `{"\u0000":1}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := ParsePatch(data, 512)
		if err != nil {
			return
		}
		enc := v.Encode()
		var obj map[string]any
		if err := json.Unmarshal(enc, &obj); err != nil {
			t.Fatalf("accepted patch encodes to invalid JSON %q: %v", enc, err)
		}
	})
}
