package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shsc/agent/internal/cloud"
	"shsc/agent/internal/identity"
)

// testCert is a TEST certificate (MOCK) with its key, generated for each test.
type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func (c testCert) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

func (c testCert) tls() *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key, Leaf: c.cert}
}

// issue creates a certificate signed by parent (self-signed when parent is nil).
func issue(t *testing.T, name string, isCA bool, parent *testCert, notBefore, notAfter time.Time) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tmpl.MaxPathLenZero = true
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{cert: cert, key: key}
}

// rotatingBackend is a TEST DOUBLE of the backend whose certificate can be swapped while it
// runs, like nginx reloading a renewed certificate.
type rotatingBackend struct {
	url     string
	current atomic.Pointer[tls.Certificate]
	srv     *http.Server
}

func newRotatingBackend(t *testing.T, cert *tls.Certificate) *rotatingBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &rotatingBackend{url: "https://" + ln.Addr().String()}
	b.current.Store(cert)
	b.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		TLSConfig: &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return b.current.Load(), nil
		}},
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = b.srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = b.srv.Close() })
	return b
}

// enrolledWith stores an identity for apiURL whose ca.pem holds the given certificate, as an
// agent enrolled with --ca-file (e.g. the self-signed development certificate before ADR-088).
func enrolledWith(t *testing.T, apiURL string, trusted testCert) (identity.Store, string) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "enroll-ca.pem")
	if err := os.WriteFile(source, trusted.pem(), 0o600); err != nil {
		t.Fatal(err)
	}
	store := identity.Store{Dir: filepath.Join(dir, "state")}
	key, _ := identity.GenerateKey()
	if err := store.Save(identity.State{AgentID: "a1", HomeID: "h1", APIURL: apiURL}, key); err != nil {
		t.Fatal(err)
	}
	caPath, err := store.SaveCA(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveState(identity.State{AgentID: "a1", HomeID: "h1", APIURL: apiURL, CAFile: caPath}); err != nil {
		t.Fatal(err)
	}
	return store, caPath
}

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func probeWith(t *testing.T, apiURL, caFile string) error {
	t.Helper()
	client, err := cloud.New(apiURL, caFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return client.Probe(ctx)
}

// The whole rotation of ADR-088: the agent trusts the old self-signed certificate, the local
// CA is added while the backend still serves the old one, then the backend switches to a
// certificate of the CA and later renews it: the agent keeps connecting, with no new enrollment.
func TestTrustAddCAKeepsTheOldCertificateAndSurvivesTheSwitch(t *testing.T) {
	now := time.Now()
	legacy := issue(t, "localhost", false, nil, now.Add(-time.Hour), now.Add(20*24*time.Hour))
	backend := newRotatingBackend(t, legacy.tls())
	store, caPath := enrolledWith(t, backend.url, legacy)
	before, _ := os.ReadFile(caPath)

	ca := issue(t, "SHSC local CA (localhost)", true, nil, now.Add(-time.Hour), now.Add(5*365*24*time.Hour))
	code, stdout, stderr := run("trust", "add-ca", "--ca-file", writeFile(t, ca.pem()), "--state-dir", store.Dir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "still uses the previous certificate") || !strings.Contains(stdout, "Added 1 CA") {
		t.Fatalf("stdout=%q", stdout)
	}
	state, _, _ := store.Load()
	trusted, err := store.TrustedCAs(state)
	if err != nil || len(trusted) != 2 || !trusted[0].Equal(legacy.cert) || !trusted[1].Equal(ca.cert) {
		t.Fatalf("trusted=%d err=%v: the previous certificate must be kept, the CA appended", len(trusted), err)
	}
	if prev, _ := os.ReadFile(caPath + ".prev"); !bytes.Equal(prev, before) {
		t.Fatal("ca.pem.prev must hold the previous content")
	}
	if err := probeWith(t, backend.url, state.CAFile); err != nil {
		t.Fatalf("old certificate must still be trusted: %v", err)
	}

	// the backend switches to a certificate issued by the CA (nginx reload)
	server1 := issue(t, "localhost", false, &ca, now.Add(-time.Minute), now.Add(90*24*time.Hour))
	backend.current.Store(server1.tls())
	if err := probeWith(t, backend.url, state.CAFile); err != nil {
		t.Fatalf("certificate of the CA must be trusted after the switch: %v", err)
	}
	if err := probeWith(t, backend.url, caPath+".prev"); err == nil {
		t.Fatal("without the CA the switch must fail: the test would prove nothing")
	}

	// renewal: a new server certificate from the same CA, nothing to do on the agent
	server2 := issue(t, "localhost", false, &ca, now.Add(-time.Minute), now.Add(90*24*time.Hour))
	backend.current.Store(server2.tls())
	if err := probeWith(t, backend.url, state.CAFile); err != nil {
		t.Fatalf("renewed certificate must be trusted: %v", err)
	}

	// adding the same CA again changes nothing
	code, stdout, _ = run("trust", "add-ca", "--ca-file", writeFile(t, ca.pem()), "--state-dir", store.Dir)
	if code != ExitOK || !strings.Contains(stdout, "already trusted") {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = run("trust", "list", "--state-dir", store.Dir)
	if code != ExitOK || strings.Count(stdout, "SHA-256") != 2 || !strings.Contains(stdout, "SHSC local CA") {
		t.Fatalf("list: code=%d stdout=%q", code, stdout)
	}
}

func TestTrustAddCARejectsWithoutChangingAnything(t *testing.T) {
	now := time.Now()
	legacy := issue(t, "localhost", false, nil, now.Add(-time.Hour), now.Add(20*24*time.Hour))
	backend := newRotatingBackend(t, legacy.tls())
	store, caPath := enrolledWith(t, backend.url, legacy)
	before, _ := os.ReadFile(caPath)
	ca := issue(t, "CA", true, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	otherCA := issue(t, "other CA", true, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	keyDER, _ := x509.MarshalECPrivateKey(ca.key)

	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"server certificate", issue(t, "leaf", false, &ca, now.Add(-time.Hour), now.Add(time.Hour)).pem(), "not a CA"},
		{"expired CA", issue(t, "old", true, nil, now.Add(-48*time.Hour), now.Add(-24*time.Hour)).pem(), "not valid now"},
		{"private key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), "only certificates"},
		{"no PEM", []byte("not a certificate"), "no PEM certificate"},
		{"trailing data", append(ca.pem(), []byte("garbage")...), "unexpected data"},
	}
	for _, c := range cases {
		code, _, stderr := run("trust", "add-ca", "--ca-file", writeFile(t, c.data), "--state-dir", store.Dir)
		if code != ExitError || !strings.Contains(stderr, c.want) {
			t.Fatalf("%s: code=%d stderr=%q", c.name, code, stderr)
		}
	}

	// the backend serves a certificate that neither the old file nor the new CA validates
	foreign := issue(t, "localhost", false, &otherCA, now.Add(-time.Minute), now.Add(time.Hour))
	backend.current.Store(foreign.tls())
	code, _, stderr := run("trust", "add-ca", "--ca-file", writeFile(t, ca.pem()), "--state-dir", store.Dir)
	if code != ExitError || !strings.Contains(stderr, "not reachable with the new set") {
		t.Fatalf("unreachable: code=%d stderr=%q", code, stderr)
	}
	if after, _ := os.ReadFile(caPath); !bytes.Equal(after, before) {
		t.Fatal("ca.pem must be unchanged after a rejection")
	}
	if _, err := os.Stat(caPath + ".prev"); !os.IsNotExist(err) {
		t.Fatal("no backup must be written after a rejection")
	}

	// backend offline: only with --skip-check
	_ = backend.srv.Close()
	code, _, _ = run("trust", "add-ca", "--ca-file", writeFile(t, ca.pem()), "--state-dir", store.Dir)
	if code != ExitError {
		t.Fatal("an offline backend must block the change without --skip-check")
	}
	code, stdout, stderr := run("trust", "add-ca", "--ca-file", writeFile(t, ca.pem()), "--skip-check", "--state-dir", store.Dir)
	if code != ExitOK || !strings.Contains(stdout, "Added 1 CA") {
		t.Fatalf("skip-check: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestTrustUsage(t *testing.T) {
	if code, _, _ := run("trust"); code != ExitUsage {
		t.Fatalf("trust without subcommand: %d", code)
	}
	if code, _, _ := run("trust", "add-ca"); code != ExitUsage {
		t.Fatalf("add-ca without --ca-file: %d", code)
	}
	if code, _, stderr := run("trust", "add-ca", "--ca-file", "x.pem", "--state-dir", t.TempDir()); code != ExitError ||
		!strings.Contains(stderr, "not enrolled") {
		t.Fatalf("not enrolled: %d %q", code, stderr)
	}
	if code, stdout, _ := run("help"); code != ExitOK || !strings.Contains(stdout, "trust") {
		t.Fatal("help must list the trust command")
	}
}
