// Command generate-dev-dot-cert creates a short-lived self-signed localhost
// certificate for local DNS-over-TLS testing. Do not use it in production.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	certificatePath := flag.String("cert", filepath.Join(".local-data", "tls", "server.crt"), "output certificate PEM path")
	privateKeyPath := flag.String("key", filepath.Join(".local-data", "tls", "server.key"), "output private key PEM path")
	validFor := flag.Duration("valid-for", 30*24*time.Hour, "certificate validity duration")
	flag.Parse()

	if *validFor <= 0 {
		fatalf("valid-for must be positive")
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatalf("generate private key: %v", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		fatalf("generate certificate serial number: %v", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(*validFor),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		fatalf("create certificate: %v", err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		fatalf("encode private key: %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(*certificatePath), 0o700); err != nil {
		fatalf("create certificate directory: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*privateKeyPath), 0o700); err != nil {
		fatalf("create private key directory: %v", err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	if err := os.WriteFile(*certificatePath, certificatePEM, 0o644); err != nil {
		fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(*privateKeyPath, privateKeyPEM, 0o600); err != nil {
		fatalf("write private key: %v", err)
	}

	fingerprint := sha256.Sum256(certificateDER)
	fmt.Printf("Development DoT certificate created.\nCertificate: %s\nPrivate key: %s\nSHA-256 fingerprint: %s\nValid until: %s\n", *certificatePath, *privateKeyPath, hex.EncodeToString(fingerprint[:]), template.NotAfter.Format(time.RFC3339))
	fmt.Println("WARNING: This self-signed certificate is for local testing only; never deploy it to production.")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
