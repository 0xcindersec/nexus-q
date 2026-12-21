// Command tls-interop-client verifies nexusq-server's hybrid TLS 1.3
// termination against Go's independent crypto/tls implementation.
//
// Requires Go >= 1.25: tls.ConnectionState.CurveID (the negotiated key
// exchange group) was added in Go 1.25. Go 1.24 is the minimum that
// negotiates standard X25519MLKEM768 at all; Go 1.23 only spoke the
// pre-standard Kyber draft, so it cannot verify this.
//
// Manual pre-release check (issue #236, decision 5). Not run in CI:
// the sandbox has no Go toolchain.
//
// Usage:
//
//	go run . -addr 127.0.0.1:8443 -cert /path/to/cert.pem
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "nexusq-server address")
	certFile := flag.String("cert", "", "PEM file with the server certificate to trust (required)")
	flag.Parse()
	if *certFile == "" {
		fmt.Fprintln(os.Stderr, "-cert is required")
		os.Exit(2)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(*certFile)
	if err != nil {
		fatal(err)
	}
	if !roots.AppendCertsFromPEM(pem) {
		fatal(fmt.Errorf("no certificate found in %s", *certFile))
	}

	failed := false
	// 1. Default client: must negotiate X25519MLKEM768 and serve /health.
	check("hybrid", &tls.Config{RootCAs: roots, ServerName: "localhost"}, *addr, tls.X25519MLKEM768, &failed)
	// 2. Classical-only client: must still connect (hybrid negotiation).
	check("classical", &tls.Config{
		RootCAs:          roots,
		ServerName:       "localhost",
		CurvePreferences: []tls.CurveID{tls.X25519},
	}, *addr, tls.X25519, &failed)
	// 3. TLS 1.2-only client: the handshake must fail.
	cfg := &tls.Config{RootCAs: roots, ServerName: "localhost", MaxVersion: tls.VersionTLS12}
	conn, err := tls.Dial("tcp", *addr, cfg)
	if err == nil {
		conn.Close()
		fmt.Println("FAIL tls12: handshake unexpectedly succeeded")
		failed = true
	} else {
		fmt.Printf("PASS tls12: handshake refused (%v)\n", err)
	}

	if failed {
		os.Exit(1)
	}
	fmt.Println("ALL CHECKS PASSED")
}

func check(name string, cfg *tls.Config, addr string, want tls.CurveID, failed *bool) {
	transport := &http.Transport{TLSClientConfig: cfg}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + addr + "/health")
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		*failed = true
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	group := resp.TLS.CurveID
	if group != want {
		fmt.Printf("FAIL %s: negotiated group %v, want %v\n", name, group, want)
		*failed = true
		return
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Printf("FAIL %s: /health status %d\n", name, resp.StatusCode)
		*failed = true
		return
	}
	fmt.Printf("PASS %s: group %v, /health %d %s\n", name, group, resp.StatusCode, body)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(2)
}
