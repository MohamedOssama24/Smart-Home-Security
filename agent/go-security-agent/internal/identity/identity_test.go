package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSaveLoadAndKeyProtection(t *testing.T) {
	store := Store{Dir: filepath.Join(t.TempDir(), "agent")}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	state := State{AgentID: "a1", HomeID: "h1", CredentialID: "c1", APIURL: "https://example.test"}
	if err := store.Save(state, key); err != nil {
		t.Fatal(err)
	}
	loaded, loadedKey, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AgentID != "a1" || !bytes.Equal(loadedKey, key) {
		t.Fatal("identity not restored")
	}
	raw, err := os.ReadFile(filepath.Join(store.Dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if !bytes.HasPrefix(raw, []byte(dpapiMagic)) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatal("on Windows the key file must be encrypted with DPAPI")
		}
	} else {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN PRIVATE KEY-----")) {
			t.Fatal("expected a PEM key file")
		}
		info, _ := os.Stat(store.Dir)
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("state directory mode %v, want 0700", info.Mode().Perm())
		}
		info, _ = os.Stat(filepath.Join(store.Dir, keyFile))
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %v, want 0600", info.Mode().Perm())
		}
	}
}

func TestLegacyPlainPEMKeyIsStillReadable(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	key, _ := GenerateKey()
	if err := store.SaveState(State{AgentID: "a1"}); err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	legacy := pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})
	if err := os.WriteFile(filepath.Join(store.Dir, keyFile), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	_, loaded, err := store.Load()
	if err != nil || !bytes.Equal(loaded, key) {
		t.Fatalf("legacy key not readable: %v", err)
	}
}

func TestRetireDeletesKeysAndAllowsANewEnrollment(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	key, _ := GenerateKey()
	next, _ := GenerateKey()
	if err := store.Save(State{AgentID: "a1"}, key); err != nil {
		t.Fatal(err)
	}
	if err := store.SavePendingKey(next); err != nil {
		t.Fatal(err)
	}
	if err := store.Retire(time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if store.Exists() {
		t.Fatal("identity must not exist after retirement")
	}
	for _, name := range []string{keyFile, pendingFile} {
		if _, err := os.Stat(filepath.Join(store.Dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s must be deleted", name)
		}
	}
	archived, err := os.ReadFile(filepath.Join(store.Dir, "agent.revoked-20261117T100000Z.json"))
	if err != nil || !strings.Contains(string(archived), `"agentId": "a1"`) {
		t.Fatalf("archived identity missing: %v", err)
	}
	if _, _, err := store.Load(); err != ErrNotEnrolled {
		t.Fatalf("Load after retirement = %v, want ErrNotEnrolled", err)
	}
	// retiring twice is harmless
	if err := store.Retire(time.Now()); err != nil {
		t.Fatal(err)
	}
}

// testCA creates a TEST certificate (MOCK): a CA when isCA, otherwise a server certificate.
func testCA(t *testing.T, name string, isCA bool, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, IsCA: isCA}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

func pemOf(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func TestParseCAsAcceptsOnlyValidCACertificates(t *testing.T) {
	now := time.Now()
	ca1 := testCA(t, "ca1", true, now.Add(-time.Hour), now.Add(time.Hour))
	ca2 := testCA(t, "ca2", true, now.Add(-time.Hour), now.Add(time.Hour))
	certs, err := ParseCAs(pemOf(ca1, ca2), now)
	if err != nil || len(certs) != 2 {
		t.Fatalf("bundle of two CAs: %d %v", len(certs), err)
	}
	for name, data := range map[string][]byte{
		"server certificate": pemOf(testCA(t, "leaf", false, now.Add(-time.Hour), now.Add(time.Hour))),
		"expired":            pemOf(testCA(t, "old", true, now.Add(-2*time.Hour), now.Add(-time.Hour))),
		"not yet valid":      pemOf(testCA(t, "future", true, now.Add(time.Hour), now.Add(2*time.Hour))),
		"one bad in bundle":  pemOf(ca1, testCA(t, "leaf", false, now.Add(-time.Hour), now.Add(time.Hour))),
		"empty":              nil,
		"garbage":            []byte("garbage"),
		"other block":        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"trailing data":      append(pemOf(ca1), []byte("x")...),
	} {
		if _, err := ParseCAs(data, now); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestAddCAAppendsKeepsPreviousAndIsIdempotent(t *testing.T) {
	now := time.Now()
	store := Store{Dir: filepath.Join(t.TempDir(), "agent")}
	key, _ := GenerateKey()
	state := State{AgentID: "a1", HomeID: "h1", APIURL: "https://example.test"}
	if err := store.Save(state, key); err != nil {
		t.Fatal(err)
	}
	// enrolled without --ca-file: the first CA creates ca.pem and records it in the state
	ca1 := testCA(t, "ca1", true, now.Add(-time.Hour), now.Add(time.Hour))
	path, added, err := store.AddCA(state, []*x509.Certificate{ca1})
	if err != nil || added != 1 {
		t.Fatalf("added=%d err=%v", added, err)
	}
	loaded, _, _ := store.Load()
	if loaded.CAFile != path || filepath.Base(path) != caFile {
		t.Fatalf("state CA file %q, want %q", loaded.CAFile, path)
	}
	if _, err := os.Stat(path + ".prev"); !os.IsNotExist(err) {
		t.Fatal("no backup when there was no previous file")
	}
	ca2 := testCA(t, "ca2", true, now.Add(-time.Hour), now.Add(time.Hour))
	before, _ := os.ReadFile(path)
	if _, added, err = store.AddCA(loaded, []*x509.Certificate{ca1, ca2}); err != nil || added != 1 {
		t.Fatalf("second add: added=%d err=%v", added, err)
	}
	if prev, _ := os.ReadFile(path + ".prev"); !bytes.Equal(prev, before) {
		t.Fatal("ca.pem.prev must hold the previous content")
	}
	trusted, err := store.TrustedCAs(loaded)
	if err != nil || len(trusted) != 2 || !trusted[0].Equal(ca1) || !trusted[1].Equal(ca2) {
		t.Fatalf("trusted=%d err=%v", len(trusted), err)
	}
	after, _ := os.ReadFile(path)
	if _, added, err = store.AddCA(loaded, []*x509.Certificate{ca2}); err != nil || added != 0 {
		t.Fatalf("idempotent add: added=%d err=%v", added, err)
	}
	if again, _ := os.ReadFile(path); !bytes.Equal(again, after) {
		t.Fatal("adding a known CA must not rewrite the file")
	}
}

// A run interrupted after writing ca.pem and before saving agent.json: repeating the
// command adds nothing but records the file, otherwise the agent would never use it.
func TestAddCARecordsTheFileAfterAnInterruptedRun(t *testing.T) {
	now := time.Now()
	store := Store{Dir: filepath.Join(t.TempDir(), "agent")}
	key, _ := GenerateKey()
	state := State{AgentID: "a1", HomeID: "h1", APIURL: "https://example.test"}
	if err := store.Save(state, key); err != nil {
		t.Fatal(err)
	}
	ca := testCA(t, "ca", true, now.Add(-time.Hour), now.Add(time.Hour))
	if err := os.WriteFile(filepath.Join(store.Dir, caFile), pemOf(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	path, added, err := store.AddCA(state, []*x509.Certificate{ca})
	if err != nil || added != 0 {
		t.Fatalf("added=%d err=%v", added, err)
	}
	loaded, _, _ := store.Load()
	if loaded.CAFile != path {
		t.Fatalf("state CA file %q, want %q", loaded.CAFile, path)
	}
}
