package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

type OutputFormat string

const (
	FormatShort OutputFormat = "short"
	FormatLong  OutputFormat = "long"
	FormatJSON  OutputFormat = "json"
)

type Config struct {
	Domain     string
	Port       int
	Insecure   bool
	Format     OutputFormat
	Timeout    time.Duration
	WarnDays   int
	FailP256CA bool
}

func main() {
	var config Config
	var formatStr string
	var showVersion bool

	flag.StringVar(&config.Domain, "domain", "", "Domain to check (required)")
	flag.IntVar(&config.Port, "port", 443, "Port to check")
	flag.BoolVar(&config.Insecure, "insecure", false, "Accept invalid certificate")
	flag.StringVar(&formatStr, "format", "short", "Output format (short|long|json)")
	flag.DurationVar(&config.Timeout, "timeout", 10*time.Second, "Connection timeout")
	flag.IntVar(&config.WarnDays, "warn-days", 0, "Exit with status 2 if certificate expires within this many days (0 disables)")
	flag.BoolVar(&config.FailP256CA, "fail-p256-ca", false, "Exit with status 2 if every verified chain has a CA with an ECDSA P-256 key")
	flag.BoolVar(&showVersion, "version", false, "Print the version and the Go toolchain it was built with, then exit")
	flag.Parse()

	if showVersion {
		info, _ := debug.ReadBuildInfo() // nil when the binary has no build info
		fmt.Println(versionString(info))
		os.Exit(0)
	}

	if config.Domain == "" {
		if len(flag.Args()) == 0 {
			fmt.Fprintf(os.Stderr, "Error: domain is required\n")
			flag.Usage()
			os.Exit(1)
		}
		config.Domain = flag.Args()[0]
	}

	switch formatStr {
	case "short":
		config.Format = FormatShort
	case "long":
		config.Format = FormatLong
	case "json":
		config.Format = FormatJSON
	default:
		fmt.Fprintf(os.Stderr, "Error: invalid format '%s', must be 'short', 'long' or 'json'\n", formatStr)
		os.Exit(1)
	}

	// Without verification there is no chain to a trusted root to judge.
	if config.FailP256CA && config.Insecure {
		fmt.Fprintf(os.Stderr, "Error: -fail-p256-ca needs a verified chain and cannot be used with -insecure\n")
		os.Exit(1)
	}

	chains, err := getChains(config.Domain, config.Port, config.Insecure, nil, config.Timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	printCertificate(chains, !config.Insecure, config.Format)

	remainingDays := int(time.Until(chains[0][0].NotAfter).Hours() / 24)
	exitCode := exitCodeForExpiry(remainingDays, config.WarnDays)
	if config.FailP256CA {
		if cas := blockingP256CAs(chains); len(cas) > 0 {
			fmt.Fprintf(os.Stderr, "error: every verified chain has a CA with a P-256 key: %s\n", strings.Join(cas, "; "))
			exitCode = 2
		}
	}
	os.Exit(exitCode)
}

// versionString describes the build from the information the Go toolchain
// embeds in every binary, so it needs no -ldflags. The module version is the
// tag for `go install ...@vX.Y.Z`, or a pseudo-version with the commit (and
// "+dirty" for uncommitted changes) for builds from a checkout. The Go version
// matters too: it decides which crypto/x509 fixes, such as distrusted
// intermediates, the binary has.
func versionString(info *debug.BuildInfo) string {
	if info == nil {
		return fmt.Sprintf("certcheck unknown built with %s", runtime.Version())
	}

	version := info.Main.Version
	if version == "" || version == "(devel)" {
		version = "(devel)"
		var revision string
		var modified bool
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				revision = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
		if revision != "" {
			if len(revision) > 12 {
				revision = revision[:12]
			}
			version = revision
			if modified {
				version += "+dirty"
			}
		}
	}

	goVersion := info.GoVersion
	if goVersion == "" {
		goVersion = runtime.Version()
	}
	return fmt.Sprintf("certcheck %s built with %s", version, goVersion)
}

func exitCodeForExpiry(remainingDays int, warnDays int) int {
	if warnDays > 0 && remainingDays <= warnDays {
		return 2
	}
	return 0
}

// blockingP256CAs returns the subjects of the CAs with an ECDSA P-256 key when
// every chain has one, and nil when at least one chain has none. Chrome plans
// to stop trusting such chains, but one chain without a P-256 CA is enough for
// it to accept the certificate. The key of the leaf, the first certificate of
// each chain, does not matter.
func blockingP256CAs(chains [][]*x509.Certificate) []string {
	var subjects []string
	for _, chain := range chains {
		clean := true
		for _, ca := range chain[1:] {
			if key, ok := ca.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P256() {
				continue
			}
			clean = false
			if subject := ca.Subject.String(); !slices.Contains(subjects, subject) {
				subjects = append(subjects, subject)
			}
		}
		if clean {
			return nil
		}
	}
	return subjects
}

// getChains returns the certificate chains for domain:port, each starting with
// the leaf. It verifies them against roots, or against the system roots when
// roots is nil. There can be several verified chains when CAs are cross-signed.
// When insecure is set it verifies nothing and returns one chain, the
// certificates as the server sent them.
func getChains(domain string, port int, insecure bool, roots *x509.CertPool, timeout time.Duration) ([][]*x509.Certificate, error) {
	address := fmt.Sprintf("%s:%d", domain, port)

	tlsConfig := &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: insecure,
		RootCAs:            roots,
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", address, err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			// Log the error but don't override the main function's return value
			fmt.Fprintf(os.Stderr, "warning: failed to close connection: %v\n", closeErr)
		}
	}()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no certificate found for %s", domain)
	}
	if insecure {
		return [][]*x509.Certificate{state.PeerCertificates}, nil
	}
	return state.VerifiedChains, nil
}

func printCertificate(chains [][]*x509.Certificate, verified bool, format OutputFormat) {
	switch format {
	case FormatShort:
		printShort(chains[0][0])
	case FormatLong:
		printLong(chains, verified)
	case FormatJSON:
		printJSON(chains, verified)
	}
}

func printShort(cert *x509.Certificate) {
	remaining := time.Until(cert.NotAfter)

	commonName := getCommonName(cert)

	if remaining >= 0 {
		days := int(remaining.Hours() / 24)
		fmt.Printf("%s: %s (%d days left)\n",
			commonName,
			cert.NotAfter.Format(time.RFC1123Z),
			days)
	} else {
		days := int(-remaining.Hours() / 24)
		fmt.Printf("%s: %s (it expired %d days ago)\n",
			commonName,
			cert.NotAfter.Format(time.RFC1123Z),
			days)
	}
}

func printLong(chains [][]*x509.Certificate, verified bool) {
	cert := chains[0][0]
	remaining := time.Until(cert.NotAfter)
	validityDuration := cert.NotAfter.Sub(cert.NotBefore)

	fmt.Println("certificate")
	fmt.Printf(" version: %d\n", cert.Version)
	fmt.Printf(" serial: %s\n", cert.SerialNumber.String())
	fmt.Printf(" subject: %s\n", cert.Subject.String())
	fmt.Printf(" issuer: %s\n", cert.Issuer.String())

	fmt.Println(" validity")
	fmt.Printf("  not before    : %s\n", cert.NotBefore.Format(time.RFC1123Z))
	fmt.Printf("  not after     : %s\n", cert.NotAfter.Format(time.RFC1123Z))
	fmt.Printf("  validity days : %d\n", int(validityDuration.Hours()/24))
	fmt.Printf("  remaining days: %d\n", int(remaining.Hours()/24))

	fmt.Println(" SANs:")
	printSANs(cert)

	source := "verified"
	if !verified {
		source = "sent by the server, not verified"
	}
	for i, chain := range chains {
		fmt.Printf(" chain %d (%s):\n", i+1, source)
		for _, c := range chain {
			subject := c.Subject.String()
			if subject == "" {
				subject = "<no name>"
			}
			fmt.Printf("  %s: %s, expires %s\n", keyType(c), subject, c.NotAfter.Format(time.RFC1123Z))
		}
	}
}

// keyType names the public key of cert with its curve or size.
func keyType(cert *x509.Certificate) string {
	switch key := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return key.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", key.N.BitLen())
	case *mldsa.PublicKey:
		return key.Parameters().String()
	}
	if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return "unknown"
	}
	return cert.PublicKeyAlgorithm.String()
}

type CertificateInfo struct {
	CommonName     string    `json:"commonName"`
	Subject        string    `json:"subject"`
	Issuer         string    `json:"issuer"`
	SerialNumber   string    `json:"serialNumber"`
	Version        int       `json:"version"`
	NotBefore      time.Time `json:"notBefore"`
	NotAfter       time.Time `json:"notAfter"`
	ValidityDays   int       `json:"validityDays"`
	RemainingDays  int       `json:"remainingDays"`
	Expired        bool      `json:"expired"`
	DNSNames       []string  `json:"dnsNames,omitempty"`
	IPAddresses    []string  `json:"ipAddresses,omitempty"`
	EmailAddresses []string  `json:"emailAddresses,omitempty"`
	URIs           []string  `json:"uris,omitempty"`

	// Chains each start with the leaf. They are the verified chains when
	// ChainsVerified is set, otherwise the one chain the server sent.
	ChainsVerified bool                 `json:"chainsVerified"`
	Chains         [][]ChainCertificate `json:"chains"`
}

type ChainCertificate struct {
	Subject  string    `json:"subject"`
	KeyType  string    `json:"keyType"`
	NotAfter time.Time `json:"notAfter"`
}

func buildCertificateInfo(chains [][]*x509.Certificate, verified bool) CertificateInfo {
	cert := chains[0][0]
	remaining := time.Until(cert.NotAfter)
	validityDuration := cert.NotAfter.Sub(cert.NotBefore)

	ipAddresses := make([]string, len(cert.IPAddresses))
	for i, ip := range cert.IPAddresses {
		ipAddresses[i] = ip.String()
	}

	uris := make([]string, len(cert.URIs))
	for i, uri := range cert.URIs {
		uris[i] = uri.String()
	}

	chainInfos := make([][]ChainCertificate, len(chains))
	for i, chain := range chains {
		for _, c := range chain {
			chainInfos[i] = append(chainInfos[i], ChainCertificate{
				Subject:  c.Subject.String(),
				KeyType:  keyType(c),
				NotAfter: c.NotAfter,
			})
		}
	}

	return CertificateInfo{
		CommonName:     getCommonName(cert),
		Subject:        cert.Subject.String(),
		Issuer:         cert.Issuer.String(),
		SerialNumber:   cert.SerialNumber.String(),
		Version:        cert.Version,
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
		ValidityDays:   int(validityDuration.Hours() / 24),
		RemainingDays:  int(remaining.Hours() / 24),
		Expired:        remaining < 0,
		DNSNames:       cert.DNSNames,
		IPAddresses:    ipAddresses,
		EmailAddresses: cert.EmailAddresses,
		URIs:           uris,
		ChainsVerified: verified,
		Chains:         chainInfos,
	}
}

func printJSON(chains [][]*x509.Certificate, verified bool) {
	info := buildCertificateInfo(chains, verified)

	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to marshal certificate info: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(data))
}

func getCommonName(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	return "<no name>"
}

func printSANs(cert *x509.Certificate) {
	// DNS names
	for _, name := range cert.DNSNames {
		fmt.Printf("  DNS:%s\n", name)
	}

	// IP addresses
	for _, ip := range cert.IPAddresses {
		fmt.Printf("  IP address:%s\n", ip.String())
	}

	// Email addresses
	for _, email := range cert.EmailAddresses {
		fmt.Printf("  Email:%s\n", email)
	}

	// URIs
	for _, uri := range cert.URIs {
		fmt.Printf("  URI:%s\n", uri.String())
	}
}
