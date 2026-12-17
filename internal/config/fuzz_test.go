package config

import "testing"

// FuzzParse checks that no configuration document crashes the loader, and
// that an accepted one validates again to the same result.
func FuzzParse(f *testing.F) {
	f.Add([]byte(validYAML))
	f.Add([]byte("server: {listen: \"unix:/run/x.sock\"}\napplications: {a: {}}\nroutes: {a: {application: a, upstream: \"unix:/run/a.sock\"}}\n"))
	f.Add([]byte("server: &a {listen: *a}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		if err := cfg.validate(); err != nil {
			t.Fatalf("accepted configuration fails revalidation: %v", err)
		}
		_ = cfg.Warnings()
	})
}
