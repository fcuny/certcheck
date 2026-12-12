package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testHost       = "127.0.0.1"
	testOtherHost  = "127.0.0.2"
	testCommonName = "certcheck-test"

	// runMainEnv makes the test binary behave as the certcheck CLI, so tests can
	// observe real flag parsing, stdout and exit codes.
	runMainEnv = "CERTCHECK_TEST_RUN_MAIN"
)

// The half-day offsets keep the whole-day counts in the CLI output stable while
// a test runs.
var (
	validUntil   = time.Now().Add(30*24*time.Hour + 12*time.Hour)
	expiredSince = time.Now().Add(-30*24*time.Hour - 12*time.Hour)
)

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// startTLSServer serves a self-signed certificate on the loopback interface. It
// returns the port and a pool that trusts the certificate.
func startTLSServer(t *testing.T, notAfter time.Time, san string) (int, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: testCommonName},
		NotBefore:             notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP(san)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	return serveTLS(t, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}), roots
}

// startChainServer serves a P-256 leaf issued by an intermediate, itself issued
// by a root. It returns the port and a PEM file with the root.
func startChainServer(t *testing.T, intermediateCurve, rootCurve elliptic.Curve) (int, string) {
	t.Helper()

	issue := func(name string, curve elliptic.Curve, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generating key: %v", err)
		}
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              validUntil,
			IsCA:                  isCA,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		if !isCA {
			template.KeyUsage = x509.KeyUsageDigitalSignature
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.IPAddresses = []net.IP{net.ParseIP(testHost)}
		}
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatalf("creating certificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parsing certificate: %v", err)
		}
		return cert, key
	}

	root, rootKey := issue("test-root", rootCurve, true, nil, nil)
	intermediate, intermediateKey := issue("test-intermediate", intermediateCurve, true, root, rootKey)
	leaf, leafKey := issue(testCommonName, elliptic.P256(), false, intermediate, intermediateKey)

	rootFile := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600); err != nil {
		t.Fatalf("writing root: %v", err)
	}
	port := serveTLS(t, tls.Certificate{Certificate: [][]byte{leaf.Raw, intermediate.Raw}, PrivateKey: leafKey})
	return port, rootFile
}

// serveTLS completes handshakes with cert on the loopback interface until the
// test ends. It returns the port.
func serveTLS(t *testing.T, cert tls.Certificate) int {
	t.Helper()

	listener, err := tls.Listen("tcp", net.JoinHostPort(testHost, "0"), &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				// Reading drives the handshake, then waits for the client to hang up.
				_, _ = io.Copy(io.Discard, conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})

	return listener.Addr().(*net.TCPAddr).Port
}

func isUnknownAuthority(err error) bool {
	var target x509.UnknownAuthorityError
	return errors.As(err, &target)
}

func isExpired(err error) bool {
	var target x509.CertificateInvalidError
	return errors.As(err, &target) && target.Reason == x509.Expired
}

func isHostnameMismatch(err error) bool {
	var target x509.HostnameError
	return errors.As(err, &target)
}

func TestGetChainsVerification(t *testing.T) {
	tests := []struct {
		name        string
		notAfter    time.Time
		san         string
		trusted     bool // pass the server's certificate as roots, otherwise use system roots
		insecure    bool
		wantErr     func(error) bool // nil means the call must succeed
		wantExpired bool
	}{
		{name: "untrusted chain fails", notAfter: validUntil, san: testHost, wantErr: isUnknownAuthority},
		{name: "untrusted chain with insecure succeeds", notAfter: validUntil, san: testHost, insecure: true},
		{name: "trusted chain succeeds", notAfter: validUntil, san: testHost, trusted: true},
		{name: "expired certificate fails", notAfter: expiredSince, san: testHost, trusted: true, wantErr: isExpired},
		{name: "expired certificate with insecure is reported as expired", notAfter: expiredSince, san: testHost, insecure: true, wantExpired: true},
		{name: "hostname mismatch fails", notAfter: validUntil, san: testOtherHost, trusted: true, wantErr: isHostnameMismatch},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, serverRoots := startTLSServer(t, tt.notAfter, tt.san)
			var roots *x509.CertPool
			if tt.trusted {
				roots = serverRoots
			}

			chains, err := getChains(testHost, port, tt.insecure, roots, 5*time.Second)

			if tt.wantErr != nil {
				if err == nil {
					t.Fatal("expected a verification error, got nil")
				}
				if !tt.wantErr(err) {
					t.Fatalf("unexpected error type: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			cert := chains[0][0]
			if cert.Subject.CommonName != testCommonName {
				t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, testCommonName)
			}
			if got := buildCertificateInfo(chains, !tt.insecure).Expired; got != tt.wantExpired {
				t.Errorf("Expired = %v, want %v", got, tt.wantExpired)
			}
		})
	}
}

// The listener never accepts or writes, so the handshake stalls until the
// timeout fires. The timeout covers the connect and the handshake together.
func TestGetChainsTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	port := listener.Addr().(*net.TCPAddr).Port

	done := make(chan error, 1)
	go func() {
		_, err := getChains(testHost, port, false, nil, 100*time.Millisecond)
		done <- err
	}()

	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("getChains did not honor its timeout")
	}

	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected a timeout error, got %v", err)
	}
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("locating test binary: %v", err)
	}
	cmd := exec.Command(executable, args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("running CLI: %v", err)
		}
	}
	return outBuf.String(), errBuf.String(), cmd.ProcessState.ExitCode()
}

func TestCLI(t *testing.T) {
	validPort, _ := startTLSServer(t, validUntil, testHost)
	expiredPort, _ := startTLSServer(t, expiredSince, testHost)

	tests := []struct {
		name       string
		args       []string
		wantExit   int
		wantStdout []string
		wantStderr string
	}{
		{
			name:       "positional domain with default short format",
			args:       []string{"-insecure", "-port", strconv.Itoa(validPort), testHost},
			wantStdout: []string{testCommonName + ":", "(30 days left)"},
		},
		{
			name:       "domain flag with short format on expired certificate",
			args:       []string{"-domain", testHost, "-port", strconv.Itoa(expiredPort), "-insecure"},
			wantStdout: []string{"(it expired 30 days ago)"},
		},
		{
			name:       "domain flag with long format on expired certificate",
			args:       []string{"-domain", testHost, "-port", strconv.Itoa(expiredPort), "-insecure", "-format", "long"},
			wantStdout: []string{"remaining days: -30", "IP address:" + testHost},
		},
		{
			name:       "json format on expired certificate",
			args:       []string{"-domain", testHost, "-port", strconv.Itoa(expiredPort), "-insecure", "-format", "json"},
			wantStdout: []string{`"expired": true`, `"commonName": "` + testCommonName + `"`},
		},
		{
			name:       "untrusted certificate exits 1 without insecure",
			args:       []string{"-port", strconv.Itoa(validPort), testHost},
			wantExit:   1,
			wantStderr: fmt.Sprintf("failed to connect to %s:%d", testHost, validPort),
		},
		{
			// -version must not require a domain or open a connection.
			name:       "version flag prints version and exits 0",
			args:       []string{"-version"},
			wantStdout: []string{"certcheck ", " built with " + runtime.Version() + "\n"},
		},
		{
			name:       "version flag ignores the domain",
			args:       []string{"-version", "-port", strconv.Itoa(validPort), testHost},
			wantStdout: []string{" built with " + runtime.Version()},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, exitCode := runCLI(t, tt.args...)

			if exitCode != tt.wantExit {
				t.Fatalf("exit code = %d, want %d\nstdout: %s\nstderr: %s", exitCode, tt.wantExit, stdout, stderr)
			}
			for _, want := range tt.wantStdout {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout missing %q:\n%s", want, stdout)
				}
			}
			if tt.wantExit != 0 && stdout != "" {
				t.Errorf("expected empty stdout on failure, got:\n%s", stdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr missing %q:\n%s", tt.wantStderr, stderr)
			}
		})
	}
}

func TestCLIFailP256CA(t *testing.T) {
	p256, p384 := elliptic.P256(), elliptic.P384()
	const failure = "error: every verified chain has a CA with a P-256 key: "

	tests := []struct {
		name         string
		intermediate elliptic.Curve
		root         elliptic.Curve
		args         []string
		wantExit     int
		wantStderr   string
	}{
		{name: "P-256 leaf under P-384 CAs passes", intermediate: p384, root: p384, args: []string{"-fail-p256-ca"}},
		{name: "P-256 intermediate fails", intermediate: p256, root: p384, args: []string{"-fail-p256-ca"}, wantExit: 2, wantStderr: failure + "CN=test-intermediate\n"},
		{name: "P-256 root fails", intermediate: p384, root: p256, args: []string{"-fail-p256-ca"}, wantExit: 2, wantStderr: failure + "CN=test-root\n"},
		{name: "P-256 intermediate passes without the flag", intermediate: p256, root: p384},
		{name: "warn-days still applies when the chain passes", intermediate: p384, root: p384, args: []string{"-fail-p256-ca", "-warn-days", "60"}, wantExit: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, rootFile := startChainServer(t, tt.intermediate, tt.root)
			t.Setenv("SSL_CERT_FILE", rootFile)

			stdout, stderr, exitCode := runCLI(t, append(tt.args, "-port", strconv.Itoa(port), testHost)...)

			if exitCode != tt.wantExit {
				t.Errorf("exit code = %d, want %d", exitCode, tt.wantExit)
			}
			if stderr != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr, tt.wantStderr)
			}
			// The check adds to the normal output, it does not replace it.
			if !strings.Contains(stdout, "(30 days left)") {
				t.Errorf("stdout misses the certificate: %q", stdout)
			}
		})
	}
}

func TestCLIFailP256CARejectsInsecure(t *testing.T) {
	stdout, stderr, exitCode := runCLI(t, "-fail-p256-ca", "-insecure", testHost)

	if exitCode != 1 || stdout != "" || !strings.Contains(stderr, "cannot be used with -insecure") {
		t.Errorf("exit code = %d, stdout = %q, stderr = %q", exitCode, stdout, stderr)
	}
}

func TestCLIChainOutput(t *testing.T) {
	port, rootFile := startChainServer(t, elliptic.P384(), elliptic.P521())
	t.Setenv("SSL_CERT_FILE", rootFile)

	tests := []struct {
		name         string
		args         []string
		wantLong     string
		wantVerified bool
		wantChain    []string
	}{
		{
			name:         "verified chain includes the root",
			wantLong:     " chain 1 (verified):\n  P-256: CN=" + testCommonName + ", expires ",
			wantVerified: true,
			wantChain:    []string{"P-256 CN=" + testCommonName, "P-384 CN=test-intermediate", "P-521 CN=test-root"},
		},
		{
			name:      "insecure shows what the server sent",
			args:      []string{"-insecure"},
			wantLong:  " chain 1 (sent by the server, not verified):\n  P-256: CN=" + testCommonName + ", expires ",
			wantChain: []string{"P-256 CN=" + testCommonName, "P-384 CN=test-intermediate"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append(tt.args, "-port", strconv.Itoa(port), "-domain", testHost, "-format")

			long, stderr, exitCode := runCLI(t, append(args, "long")...)
			if exitCode != 0 {
				t.Fatalf("long: exit code = %d, stderr = %q", exitCode, stderr)
			}
			if !strings.Contains(long, tt.wantLong) {
				t.Errorf("long output missing %q:\n%s", tt.wantLong, long)
			}

			out, stderr, exitCode := runCLI(t, append(args, "json")...)
			if exitCode != 0 {
				t.Fatalf("json: exit code = %d, stderr = %q", exitCode, stderr)
			}
			var info CertificateInfo
			if err := json.Unmarshal([]byte(out), &info); err != nil {
				t.Fatalf("parsing json output: %v", err)
			}
			if info.ChainsVerified != tt.wantVerified {
				t.Errorf("ChainsVerified = %v, want %v", info.ChainsVerified, tt.wantVerified)
			}
			if len(info.Chains) != 1 {
				t.Fatalf("got %d chains, want 1", len(info.Chains))
			}
			var got []string
			for _, c := range info.Chains[0] {
				got = append(got, c.KeyType+" "+c.Subject)
			}
			if !slices.Equal(got, tt.wantChain) {
				t.Errorf("chain = %q, want %q", got, tt.wantChain)
			}
		})
	}
}

func TestBlockingP256CAs(t *testing.T) {
	cert := func(name string, key crypto.PublicKey) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, PublicKey: key}
	}
	p256 := &ecdsa.PublicKey{Curve: elliptic.P256()}
	p384 := &ecdsa.PublicKey{Curve: elliptic.P384()}
	leaf := cert("leaf", p256)
	p256CA, p256Root := cert("p256-ca", p256), cert("p256-root", p256)
	p384CA, rsaRoot := cert("p384-ca", p384), cert("rsa-root", &rsa.PublicKey{N: big.NewInt(1)})

	tests := []struct {
		name   string
		chains [][]*x509.Certificate
		want   []string
	}{
		{"P-256 leaf alone", [][]*x509.Certificate{{leaf}}, nil},
		{"no P-256 CA", [][]*x509.Certificate{{leaf, p384CA, rsaRoot}}, nil},
		{"several P-256 CAs in one chain", [][]*x509.Certificate{{leaf, p256CA, p256Root}}, []string{"CN=p256-ca", "CN=p256-root"}},
		{"one clean chain is enough", [][]*x509.Certificate{{leaf, p384CA, p256Root}, {leaf, p384CA, rsaRoot}}, nil},
		{"a CA shared by all chains is named once", [][]*x509.Certificate{{leaf, p256CA, p256Root}, {leaf, p256CA, rsaRoot}}, []string{"CN=p256-ca", "CN=p256-root"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := blockingP256CAs(tt.chains); !slices.Equal(got, tt.want) {
				t.Errorf("blockingP256CAs() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestKeyType(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generating ML-DSA key: %v", err)
	}

	tests := []struct {
		cert *x509.Certificate
		want string
	}{
		{&x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}}, "P-256"},
		{&x509.Certificate{PublicKey: &rsaKey.PublicKey}, "RSA-2048"},
		{&x509.Certificate{PublicKey: mldsaKey.PublicKey()}, "ML-DSA-65"},
		{&x509.Certificate{PublicKey: ed25519.PublicKey{}, PublicKeyAlgorithm: x509.Ed25519}, "Ed25519"},
		{&x509.Certificate{}, "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := keyType(tt.cert); got != tt.want {
				t.Errorf("keyType() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVersionString(t *testing.T) {
	const rev = "ffb84d0e02c692abae48e91feb5dca65bfc94773"
	vcs := func(revision, modified string) []debug.BuildSetting {
		return []debug.BuildSetting{
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: revision},
			{Key: "vcs.modified", Value: modified},
		}
	}

	tests := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{
			name: "tagged install",
			info: &debug.BuildInfo{GoVersion: "go1.27.3", Main: debug.Module{Version: "v0.1.0"}},
			want: "certcheck v0.1.0 built with go1.27.3",
		},
		{
			name: "pseudo-version from a dirty checkout keeps its own commit",
			info: &debug.BuildInfo{
				GoVersion: "go1.27.3",
				Main:      debug.Module{Version: "v0.0.0-20261109171944-ffb84d0e02c6+dirty"},
				Settings:  vcs(rev, "true"),
			},
			want: "certcheck v0.0.0-20261109171944-ffb84d0e02c6+dirty built with go1.27.3",
		},
		{
			name: "devel build falls back to the commit",
			info: &debug.BuildInfo{GoVersion: "go1.27.3", Main: debug.Module{Version: "(devel)"}, Settings: vcs(rev, "false")},
			want: "certcheck ffb84d0e02c6 built with go1.27.3",
		},
		{
			name: "devel build marks uncommitted changes",
			info: &debug.BuildInfo{GoVersion: "go1.27.3", Main: debug.Module{Version: "(devel)"}, Settings: vcs(rev, "true")},
			want: "certcheck ffb84d0e02c6+dirty built with go1.27.3",
		},
		{
			name: "devel build without VCS information",
			info: &debug.BuildInfo{GoVersion: "go1.27.3", Main: debug.Module{Version: "(devel)"}},
			want: "certcheck (devel) built with go1.27.3",
		},
		{
			name: "empty version and Go version",
			info: &debug.BuildInfo{},
			want: "certcheck (devel) built with " + runtime.Version(),
		},
		{
			name: "no build information",
			info: nil,
			want: "certcheck unknown built with " + runtime.Version(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionString(tt.info); got != tt.want {
				t.Errorf("versionString() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExitCodeForExpiry(t *testing.T) {
	tests := []struct {
		name          string
		remainingDays int
		warnDays      int
		want          int
	}{
		{"disabled always zero", 1, 0, 0},
		{"disabled even when expired", -30, 0, 0},
		{"well above threshold", 30, 5, 0},
		{"exactly at threshold", 5, 5, 2},
		{"below threshold", 3, 5, 2},
		{"expired", -10, 5, 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := exitCodeForExpiry(tt.remainingDays, tt.warnDays)
			if got != tt.want {
				t.Errorf("exitCodeForExpiry(%d, %d) = %d, want %d", tt.remainingDays, tt.warnDays, got, tt.want)
			}
		})
	}
}

func TestBuildCertificateInfo(t *testing.T) {
	notBefore := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.AddDate(0, 0, 30)

	cert := &x509.Certificate{
		Version:      3,
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "example.com"},
		Issuer:       pkix.Name{CommonName: "Test CA"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{"example.com", "www.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("192.0.2.1")},
	}

	info := buildCertificateInfo([][]*x509.Certificate{{cert}}, true)

	if info.CommonName != "example.com" {
		t.Errorf("CommonName = %q, want %q", info.CommonName, "example.com")
	}
	if info.SerialNumber != "12345" {
		t.Errorf("SerialNumber = %q, want %q", info.SerialNumber, "12345")
	}
	if info.Version != 3 {
		t.Errorf("Version = %d, want %d", info.Version, 3)
	}
	if info.ValidityDays != 30 {
		t.Errorf("ValidityDays = %d, want %d", info.ValidityDays, 30)
	}
	if !info.Expired {
		t.Errorf("Expired = %v, want %v", info.Expired, true)
	}
	if len(info.DNSNames) != 2 || info.DNSNames[0] != "example.com" || info.DNSNames[1] != "www.example.com" {
		t.Errorf("DNSNames = %v, want %v", info.DNSNames, []string{"example.com", "www.example.com"})
	}
	if len(info.IPAddresses) != 1 || info.IPAddresses[0] != "192.0.2.1" {
		t.Errorf("IPAddresses = %v, want %v", info.IPAddresses, []string{"192.0.2.1"})
	}
}

func TestBuildCertificateInfoNoCommonName(t *testing.T) {
	cert := &x509.Certificate{
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
	}

	info := buildCertificateInfo([][]*x509.Certificate{{cert}}, true)

	if info.CommonName != "<no name>" {
		t.Errorf("CommonName = %q, want %q", info.CommonName, "<no name>")
	}
	if info.Expired {
		t.Errorf("Expired = %v, want %v", info.Expired, false)
	}
}
