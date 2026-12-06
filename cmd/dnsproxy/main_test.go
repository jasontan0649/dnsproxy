package main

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
	"strings"
	"testing"
	"time"
)

func TestRunCheckConfigLoadsDoTCertificatePair(t *testing.T) {
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "server.crt")
	privateKeyPath := filepath.Join(directory, "server.key")
	writeTestCertificatePair(t, certificatePath, privateKeyPath)

	configPath := filepath.Join(directory, "config.yaml")
	configContents := `app:
  name: DoT Test
  environment: test
dns:
  dot:
    enabled: true
    listen: "127.0.0.1:8853"
    certificate_file: server.crt
    private_key_file: server.key
`
	if err := os.WriteFile(configPath, []byte(configContents), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"--config", configPath, "--check-config"}, &stdout, &stderr); err != nil {
		t.Fatalf("run --check-config with valid DoT certificate = %v; stderr=%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Configuration is valid") {
		t.Fatalf("stdout = %q, want configuration validation message", stdout.String())
	}
}

func TestRunCheckConfigRejectsMismatchedDoTCertificatePair(t *testing.T) {
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "server.crt")
	privateKeyPath := filepath.Join(directory, "server.key")
	writeTestCertificatePair(t, certificatePath, privateKeyPath)

	// Replace the key with an unrelated key so LoadX509KeyPair rejects it.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate unrelated key: %v", err)
	}
	otherKeyDER, err := x509.MarshalPKCS8PrivateKey(otherKey)
	if err != nil {
		t.Fatalf("marshal unrelated key: %v", err)
	}
	if err := os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherKeyDER}), 0o600); err != nil {
		t.Fatalf("replace private key: %v", err)
	}

	configPath := filepath.Join(directory, "config.yaml")
	configContents := `app:
  name: DoT Test
  environment: test
dns:
  dot:
    enabled: true
    listen: "127.0.0.1:8853"
    certificate_file: server.crt
    private_key_file: server.key
`
	if err := os.WriteFile(configPath, []byte(configContents), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	err = run([]string{"--config", configPath, "--check-config"}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "load DoT certificate/key pair") {
		t.Fatalf("run --check-config error = %v, want DoT certificate/key pair error", err)
	}
}

func writeTestCertificatePair(t *testing.T, certificatePath, privateKeyPath string) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test private key: %v", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate test certificate serial number: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal test private key: %v", err)
	}
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o600); err != nil {
		t.Fatalf("write test certificate: %v", err)
	}
	if err := os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}), 0o600); err != nil {
		t.Fatalf("write test private key: %v", err)
	}
}
