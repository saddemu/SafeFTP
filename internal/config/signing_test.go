package config

import (
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/saddemu/safeftp/internal/minisign"
)

const (
	testKeyPath = "../minisign/testdata/test.key"
	testPubPath = "../minisign/testdata/test.pub"
	// manualPubKey is the public key of the minisign manual's example.
	manualPubKey = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
)

func readTestPub(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(testPubPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := minisign.ParsePublicKey(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return pub.String()
}

func TestSigningConfig(t *testing.T) {
	pub := readTestPub(t)
	keyBytes, err := os.ReadFile(testKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	secretLine := strings.Split(string(keyBytes), "\n")[1]
	dir := t.TempDir()
	// An encrypted key: scrypt marker "EdSc" at the start of the key blob.
	blob := append([]byte("EdSc"), make([]byte, 100)...)
	encrypted := filepath.Join(dir, "enc.key")
	if err := os.WriteFile(encrypted, []byte("untrusted comment: encrypted\n"+base64.StdEncoding.EncodeToString(blob)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	garbage := filepath.Join(dir, "garbage.key")
	if err := os.WriteFile(garbage, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		s       Signing
		wantErr string // substring; "" = success
		signing bool   // a private key is expected
		derived bool
		wantPub string
	}{
		{name: "none"},
		{name: "public only", s: Signing{PublicKey: pub}, wantPub: pub},
		{name: "key only derives", s: Signing{KeyFile: testKeyPath}, signing: true, derived: true, wantPub: pub},
		{name: "key and matching public", s: Signing{KeyFile: testKeyPath, PublicKey: pub}, signing: true, wantPub: pub},
		{name: "missing key file", s: Signing{KeyFile: filepath.Join(dir, "absent.key")}, wantErr: "signing.key_file"},
		{name: "encrypted key", s: Signing{KeyFile: encrypted}, wantErr: "minisign -G -W"},
		{name: "garbage key", s: Signing{KeyFile: garbage}, wantErr: "signing.key_file"},
		{name: "mismatch", s: Signing{KeyFile: testKeyPath, PublicKey: manualPubKey}, wantErr: "signing.public_key does not match signing.key_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sk, err := CheckSigning(&Config{Signing: tc.s})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), secretLine) || strings.Contains(err.Error(), dir) {
					t.Fatalf("error leaks key bytes or path: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantPub == "" {
				if sk != nil {
					t.Fatalf("unexpected result %+v", sk)
				}
				return
			}
			if sk == nil || sk.Public.String() != tc.wantPub || sk.Derived != tc.derived || (sk.Private != nil) != tc.signing {
				t.Fatalf("got %+v, want pub=%s derived=%v signing=%v", sk, tc.wantPub, tc.derived, tc.signing)
			}
		})
	}
}

func TestValidateSigningPublicKey(t *testing.T) {
	c := validConfig()
	c.Signing.PublicKey = "not a key"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "signing.public_key") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "not a key") {
		t.Fatal("error echoes the value")
	}
	c.Signing.PublicKey = manualPubKey
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSigningWarnings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix mode bits")
	}
	keyBytes, err := os.ReadFile(testKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := func(mode os.FileMode) string {
		p := filepath.Join(dir, "k"+mode.String())
		if err := os.WriteFile(p, keyBytes, 0o600); err != nil { //nolint:gosec // G703: p is under t.TempDir()
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name string
		s    Signing
		want []string
	}{
		{"0400", Signing{KeyFile: key(0o400)}, nil},
		{"0600", Signing{KeyFile: key(0o600)}, nil},
		{"group readable", Signing{KeyFile: key(0o640)}, []string{"signing.key_file is readable by group or others; chmod 0400"}},
		{"world readable", Signing{KeyFile: key(0o604)}, []string{"signing.key_file is readable by group or others; chmod 0400"}},
		{"public only", Signing{PublicKey: manualPubKey}, []string{"signing.public_key is set without signing.key_file: the server serves no SHA256SUMS.minisig"}},
		{"nothing", Signing{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Signing = tc.s
			k, err := CheckSigning(c)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			if k != nil {
				got = k.Warnings
			}
			if len(got) != len(tc.want) || (len(got) == 1 && got[0] != tc.want[0]) {
				t.Fatalf("warnings = %q, want %q", got, tc.want)
			}
		})
	}
}

// oneByte returns a single byte per Read call.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func TestReadKeyFileShortReads(t *testing.T) {
	got, err := readKey(oneByte{strings.NewReader("untrusted comment: k\nsecretkeydata\n")}, 1024)
	if err != nil || string(got) != "untrusted comment: k\nsecretkeydata\n" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := readKey(oneByte{strings.NewReader(strings.Repeat("a", 11))}, 10); err == nil {
		t.Fatal("oversize accepted")
	}
	if got, err := readKey(strings.NewReader(strings.Repeat("a", 10)), 10); err != nil || len(got) != 10 {
		t.Fatalf("exact max: %d, %v", len(got), err)
	}
}
