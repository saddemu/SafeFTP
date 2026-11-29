package resolve

import (
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkResolve measures a file three levels below the source root.
func BenchmarkResolve(b *testing.B) {
	fx := newFixture(b)
	deep := filepath.Join(fx.src, "sub", "deep")
	if err := os.MkdirAll(deep, 0o750); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "c.iso"), []byte("c"), 0o600); err != nil {
		b.Fatal(err)
	}
	const p = "/iso/linux/sub/deep/c.iso"
	for _, bc := range []struct {
		name   string
		follow bool
	}{{"nofollow", false}, {"follow", true}} {
		r := fx.resolver(b, bc.follow)
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.Resolve(p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
