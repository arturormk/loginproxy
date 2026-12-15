package ids

import "testing"

func TestNewUUID(t *testing.T) {
	seen := make(map[string]bool)
	for range 10000 {
		u := NewUUID()
		if _, err := ParseUUID(u); err != nil {
			t.Fatalf("generated invalid UUID %q", u)
		}
		if u[14] != '4' {
			t.Fatalf("version nibble in %q", u)
		}
		if v := u[19]; v != '8' && v != '9' && v != 'a' && v != 'b' {
			t.Fatalf("variant nibble in %q", u)
		}
		if seen[u] {
			t.Fatalf("duplicate UUID %q", u)
		}
		seen[u] = true
	}
}

func TestParseUUID(t *testing.T) {
	if _, err := ParseUUID("0b8f6b8e-2d6c-4c33-9a59-61e4f1d2a7c0"); err != nil {
		t.Error(err)
	}
	for _, s := range []string{
		"",
		"0B8F6B8E-2D6C-4C33-9A59-61E4F1D2A7C0",
		"{0b8f6b8e-2d6c-4c33-9a59-61e4f1d2a7c0}",
		"0b8f6b8e2d6c4c339a5961e4f1d2a7c0",
		"0b8f6b8e-2d6c-4c33-9a59-61e4f1d2a7c",
		"0b8f6b8e-2d6c-4c33-9a59_61e4f1d2a7c0",
		"0b8f6b8e-2d6c-4c33-9a59-61e4f1d2a7cg",
		"urn:uuid:0b8f6b8e-2d6c-4c33-9a59-61e4f",
	} {
		if _, err := ParseUUID(s); err == nil {
			t.Errorf("ParseUUID(%q) succeeded", s)
		}
	}
}
