package cli

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"shsc/agent/internal/cloud"
	"shsc/agent/internal/identity"
)

const trustUsage = `Usage:
  shsc-agent trust add-ca --ca-file <file> [--skip-check] [--state-dir <dir>]
  shsc-agent trust list [--state-dir <dir>]

add-ca adds the CA certificates of the file to the ones this agent trusts for the backend
(ADR-088). Nothing is removed: the previous certificate keeps working until the backend
switches. Only CA certificates (CA:TRUE) valid now are accepted. Before saving, the agent
checks that the backend is still reachable with the new set (skip with --skip-check when
the backend is offline). The change applies at the next login, without restarting the service.
`

// trustNow is replaced by the tests.
var trustNow = time.Now

func runTrust(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, trustUsage)
		return ExitUsage
	}
	switch args[0] {
	case "add-ca":
		return runTrustAddCA(args[1:], stdout, stderr)
	case "list":
		return runTrustList(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, trustUsage)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "trust: unknown subcommand %q\n\n%s", args[0], trustUsage)
		return ExitUsage
	}
}

func runTrustAddCA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust add-ca", flag.ContinueOnError)
	caFile := fs.String("ca-file", "", "PEM file with the CA certificate(s) to trust")
	skipCheck := fs.Bool("skip-check", false, "do not check the backend connection before saving")
	stateDir := stateDirFlag(fs)
	if !parse(fs, args, stderr) {
		return ExitUsage
	}
	if *caFile == "" {
		fmt.Fprintln(stderr, "trust add-ca: --ca-file is required")
		return ExitUsage
	}
	store := identity.Store{Dir: *stateDir}
	state, _, err := store.Load()
	if err != nil {
		return fail(stderr, "trust add-ca", err)
	}
	data, err := os.ReadFile(*caFile)
	if err != nil {
		return fail(stderr, "trust add-ca", err)
	}
	cas, err := identity.ParseCAs(data, trustNow())
	if err != nil {
		return fail(stderr, "trust add-ca", fmt.Errorf("%s: %w (nothing changed)", *caFile, err))
	}
	current, err := store.TrustedCAs(state)
	if err != nil {
		return fail(stderr, "trust add-ca", fmt.Errorf("read the trusted certificates: %w (nothing changed)", err))
	}

	if !*skipCheck {
		combined := encodeCertificates(append(append([]*x509.Certificate{}, current...), cas...))
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		err := probe(ctx, state.APIURL, combined)
		cancel()
		if err != nil {
			return fail(stderr, "trust add-ca", fmt.Errorf(
				"the backend %s is not reachable with the new set of certificates: %w (nothing changed; "+
					"use --skip-check only if the backend is offline)", state.APIURL, err))
		}
		ctx, cancel = context.WithTimeout(context.Background(), requestTimeout)
		newOnly := probe(ctx, state.APIURL, encodeCertificates(cas))
		cancel()
		if newOnly == nil {
			fmt.Fprintln(stdout, "The backend certificate is already trusted through the new CA.")
		} else {
			fmt.Fprintln(stdout, "The backend still uses the previous certificate: it stays trusted until it is replaced.")
		}
	}

	path, added, err := store.AddCA(state, cas)
	if err != nil {
		return fail(stderr, "trust add-ca", err)
	}
	// also when nothing was added: AddCA may have recorded the file in agent.json
	if err := store.MatchOwner(); err != nil {
		// the files are saved, but a service running as another user may not be able to read them
		return fail(stderr, "trust add-ca", fmt.Errorf("saved %s, but could not give the files to the service user: %w; "+
			"fix the owner of the state directory files before the next login", path, err))
	}
	if added == 0 {
		fmt.Fprintf(stdout, "Nothing to add: the certificate is already trusted (%s).\n", path)
		return ExitOK
	}
	fmt.Fprintf(stdout, "Added %d CA certificate(s) to %s (previous content kept in %s.prev):\n", added, path, path)
	for _, cert := range cas {
		printCertificate(stdout, cert)
	}
	fmt.Fprintln(stdout, "The agent uses them from its next login; no restart is needed.")
	return ExitOK
}

func runTrustList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust list", flag.ContinueOnError)
	stateDir := stateDirFlag(fs)
	if !parse(fs, args, stderr) {
		return ExitUsage
	}
	store := identity.Store{Dir: *stateDir}
	state, _, err := store.Load()
	if err != nil {
		return fail(stderr, "trust list", err)
	}
	certs, err := store.TrustedCAs(state)
	if err != nil {
		return fail(stderr, "trust list", err)
	}
	if len(certs) == 0 {
		fmt.Fprintln(stdout, "No extra certificates: only the system certificate authorities are trusted.")
		return ExitOK
	}
	path, _ := store.CAPath(state)
	fmt.Fprintf(stdout, "Extra certificates trusted for %s (%s):\n", state.APIURL, path)
	for _, cert := range certs {
		printCertificate(stdout, cert)
	}
	return ExitOK
}

// probe checks that the backend is reachable with the system roots plus caPEM.
func probe(ctx context.Context, apiURL string, caPEM []byte) error {
	client, err := cloud.NewWithCAs(apiURL, caPEM)
	if err != nil {
		return err
	}
	return client.Probe(ctx)
}

func encodeCertificates(certs []*x509.Certificate) []byte {
	var out []byte
	for _, cert := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return out
}

func printCertificate(w io.Writer, cert *x509.Certificate) {
	sum := sha256.Sum256(cert.Raw)
	hexSum := strings.ToUpper(fmt.Sprintf("%x", sum[:]))
	pairs := make([]string, 0, len(hexSum)/2)
	for i := 0; i < len(hexSum); i += 2 {
		pairs = append(pairs, hexSum[i:i+2])
	}
	kind := "certificate"
	if cert.IsCA {
		kind = "CA"
	}
	fmt.Fprintf(w, "  - %s %q, valid until %s\n    SHA-256 %s\n", kind, cert.Subject.String(),
		cert.NotAfter.UTC().Format("2006-01-02 15:04 MST"), strings.Join(pairs, ":"))
}
