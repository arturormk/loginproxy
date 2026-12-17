package realm

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/arturormk/loginproxy/internal/password"
)

// BenchmarkAuthenticate measures password logins with the default Argon2id
// parameters (64 MiB, 3 iterations, 4 lanes) and as many concurrent hash
// operations as CPUs: the ceiling on login throughput. A wrong password
// and an unknown user cost the same (dummy verification).
func BenchmarkAuthenticate(b *testing.B) {
	h, err := password.NewHasher(password.DefaultParams, runtime.NumCPU())
	if err != nil {
		b.Fatal(err)
	}
	s, _, err := OpenStore(ctx, "bench", filepath.Join(b.TempDir(), "bench.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	r := New("bench", s, Options{Usernames: DefaultUsernamePolicy,
		Passwords: password.Policy{MinLength: 8, MaxLength: 64}, Hasher: h})
	defer r.Close()
	pw := "correct horse battery"
	if _, err := r.CreateUser(ctx, "arturo", &pw); err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct{ name, user, pw string }{
		{"success", "arturo", pw},
		{"unknown_user", "nobody", pw},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, err := r.Authenticate(ctx, c.user, c.pw); (err == nil) != (c.name == "success") {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}
