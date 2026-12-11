package attest_test

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	attest "github.com/takimoto3/app-attest"
	"github.com/takimoto3/app-attest/certs"
)

const (
	largeRSAAppID = "1234567890.com.example.myapp"
)

type largeRSAKeyFixture struct {
	bits             int
	credentialFile   string
	intermediateFile string
}

var largeRSAKeyFixtures = []largeRSAKeyFixture{
	{
		bits:             16384,
		credentialFile:   "credential-16384.pem",
		intermediateFile: "intermediate-16384.pem",
	},
	{
		bits:             32768,
		credentialFile:   "credential-32768.pem",
		intermediateFile: "intermediate-32768.pem",
	},
	{
		bits:             65536,
		credentialFile:   "credential-65536.pem",
		intermediateFile: "intermediate-65536.pem",
	},
}

// loadCertificate loads and parses an X.509 certificate from a PEM file.
func loadCertificate(t testing.TB, name string) *x509.Certificate {
	t.Helper()

	path := filepath.Join("testdata/investigation", name)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("investigation fixture not found: %s", path)
		}
		t.Fatalf("read certificate %q: %v", path, err)
	}

	block, rest := pem.Decode(data)
	if block == nil {
		t.Fatalf("decode certificate %q: no PEM block found", path)
	}
	if block.Type != "CERTIFICATE" {
		t.Fatalf("decode certificate %q: unexpected PEM block type %q", path, block.Type)
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatalf("decode certificate %q: unexpected trailing data", path)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate %q: %v", path, err)
	}

	return cert
}

// loadLargeRSAAttestationObject loads a Credential Certificate and
// Intermediate Certificate generated beforehand by OpenSSL.
func loadLargeRSAAttestationObject(
	t testing.TB,
	fixture largeRSAKeyFixture,
) *attest.AttestationObject {
	t.Helper()

	credentialCert := loadCertificate(t, fixture.credentialFile)
	intermediateCert := loadCertificate(t, fixture.intermediateFile)

	// Confirm that the Intermediate Certificate has the expected RSA key size.
	intermediateKey, ok := intermediateCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf(
			"intermediate public key type = %T, want *rsa.PublicKey",
			intermediateCert.PublicKey,
		)
	}
	if got := intermediateKey.N.BitLen(); got != fixture.bits {
		t.Fatalf("RSA key size = %d bits, want %d bits", got, fixture.bits)
	}

	return &attest.AttestationObject{
		Format:   "apple-appattest",
		AuthData: []byte{0x00},
		AttStmt: attest.AttStmt{
			X5C: [][]byte{
				credentialCert.Raw,
				intermediateCert.Raw,
			},
		},
	}
}

func TestVerifyForiOSLargeRSAIntermediate(t *testing.T) {
	pool, err := certs.LoadCertFiles("testdata/Apple_App_Attestation_Root_CA.pem")
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		skipKeyAlgorithmCheck bool
	}{
		"original": {skipKeyAlgorithmCheck: true},
		"fixed":    {},
	}

	for _, fixture := range largeRSAKeyFixtures {
		t.Run(fmt.Sprintf("%d-bits", fixture.bits), func(t *testing.T) {
			attestationObject := loadLargeRSAAttestationObject(t, fixture)
			clientDataHash := sha256.Sum256([]byte("test challenge"))

			for name, tt := range tests {
				var service *attest.AttestationService
				if tt.skipKeyAlgorithmCheck {
					service = &attest.AttestationService{
						RootCertPool: pool,
						CanVerifyCert: func(crypto.PublicKey) bool {
							return true
						},
					}
				} else {
					service = &attest.AttestationService{
						RootCertPool: pool,
					}
				}
				t.Run(name, func(t *testing.T) {
					_, err := service.VerifyForiOS(attestationObject, largeRSAAppID, clientDataHash[:], nil)

					if tt.skipKeyAlgorithmCheck {
						if err == nil || !strings.Contains(err.Error(), "unknown authority") {
							t.Fatalf("expected unknown authority error, got: %v", err)
						}
						return
					}

					if !errors.Is(err, attest.ErrUnsupportedKeyAlgorithm) {
						t.Fatalf(
							"expected ErrUnsupportedKeyAlgorithm, got: %v",
							err,
						)
					}
					t.Logf("verification error: %v", err)
				})
			}
		})
	}
}

func BenchmarkVerifyForiOSLargeRSAIntermediate(b *testing.B) {
	pool, err := certs.LoadCertFiles("testdata/Apple_App_Attestation_Root_CA.pem")
	if err != nil {
		b.Fatal(err)
	}

	benchmarks := []struct {
		name                  string
		skipKeyAlgorithmCheck bool
	}{
		{name: "original", skipKeyAlgorithmCheck: true},
		{name: "fixed"},
	}

	for _, fixture := range largeRSAKeyFixtures {
		b.Run(fmt.Sprintf("%d-bits", fixture.bits), func(b *testing.B) {
			attestationObject := loadLargeRSAAttestationObject(b, fixture)
			clientDataHash := sha256.Sum256([]byte("test challenge"))

			for _, bm := range benchmarks {
				b.Run(bm.name, func(b *testing.B) {
					service := &attest.AttestationService{
						RootCertPool: pool,
					}
					if bm.skipKeyAlgorithmCheck {
						service.CanVerifyCert = func(crypto.PublicKey) bool {
							return true
						}
					}

					// Confirm the expected verification error before benchmarking.
					_, err := service.VerifyForiOS(
						attestationObject,
						largeRSAAppID,
						clientDataHash[:],
						nil,
					)

					if bm.skipKeyAlgorithmCheck {
						if err == nil || !strings.Contains(err.Error(), "unknown authority") {
							b.Fatalf("expected unknown authority error, got: %v", err)
						}
					} else {
						if !errors.Is(err, attest.ErrUnsupportedKeyAlgorithm) {
							b.Fatalf(
								"expected ErrUnsupportedKeyAlgorithm, got: %v",
								err,
							)
						}
					}

					b.Logf("verification error: %v", err)

					b.ReportAllocs()
					b.ResetTimer()

					for i := 0; i < b.N; i++ {
						_, _ = service.VerifyForiOS(
							attestationObject,
							largeRSAAppID,
							clientDataHash[:],
							nil,
						)
					}
				})
			}
		})
	}
}

func BenchmarkX509CertificateCosts(b *testing.B) {
	for _, fixture := range largeRSAKeyFixtures {
		b.Run(fmt.Sprintf("%d-bits", fixture.bits), func(b *testing.B) {
			attestationObject := loadLargeRSAAttestationObject(b, fixture)

			x5c := attestationObject.AttStmt.X5C

			leafDER := x5c[0]
			intermediateDER := x5c[1]

			leaf, err := x509.ParseCertificate(leafDER)
			if err != nil {
				b.Fatal(err)
			}

			intermediate, err := x509.ParseCertificate(intermediateDER)
			if err != nil {
				b.Fatal(err)
			}

			intermediates := x509.NewCertPool()
			intermediates.AddCert(intermediate)

			pool, err := certs.LoadCertFiles("testdata/Apple_App_Attestation_Root_CA.pem")
			if err != nil {
				b.Fatal(err)
			}

			verifyOptions := x509.VerifyOptions{
				Roots:         pool,
				Intermediates: intermediates,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
				CurrentTime:   time.Now(),
			}

			_, err = leaf.Verify(verifyOptions)
			if err == nil || !strings.Contains(err.Error(), "unknown authority") {
				b.Fatalf("expected unknown authority, got: %v", err)
			}

			b.Run("ParseLeaf", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()

				for i := 0; i < b.N; i++ {
					_, err := x509.ParseCertificate(leafDER)
					if err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("ParseIntermediate", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()

				for i := 0; i < b.N; i++ {
					_, err := x509.ParseCertificate(intermediateDER)
					if err != nil {
						b.Fatal(err)
					}
				}
			})

			b.Run("Verify", func(b *testing.B) {
				b.ReportAllocs()

				// Confirm the expected verification error before benchmarking.
				_, err := leaf.Verify(verifyOptions)
				if err == nil || !strings.Contains(err.Error(), "unknown authority") {
					b.Fatalf("expected unknown authority, got: %v", err)
				}

				b.ResetTimer()

				for i := 0; i < b.N; i++ {
					_, _ = leaf.Verify(verifyOptions)
				}
			})
		})
	}
}
