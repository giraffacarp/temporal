package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type tokenSpec struct {
	filename string
	subject  string
	email    string
	scp      string
	roles    []string
	groups   []string
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: generate-mercury-tokens <output-dir>")
	}
	outDir := os.Args[1]

	if err := os.MkdirAll(outDir, 0755); err != nil {
		log.Fatalf("mkdir %s: %v", outDir, err)
	}

	// Generate ECDSA P-256 key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}

	kid := "test-key-1"

	// Write JWKS (public key)
	jwk := jose.JSONWebKey{
		Key:       &privateKey.PublicKey,
		KeyID:     kid,
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
	jwksJSON, err := json.MarshalIndent(jwks, "", "  ")
	if err != nil {
		log.Fatalf("marshal jwks: %v", err)
	}
	jwksPath := filepath.Join(outDir, "jwks.json")
	if err := os.WriteFile(jwksPath, jwksJSON, 0644); err != nil {
		log.Fatalf("write jwks: %v", err)
	}
	fmt.Println("wrote jwks.json")

	// Token specs matching corporate JWT format:
	//   scp:    "access_as_user" | "access_as_application"
	//   roles:  ["admin"] | ["user"]
	//   groups: AD groups like "LS-A2-LIEC-Z0-AP-<TeamName>-TeamMember"
	tokens := []tokenSpec{
		{
			filename: "token-admin.jwt",
			subject:  "admin@example.com",
			email:    "admin@example.com",
			scp:      "access_as_user",
			roles:    []string{"admin"},
			groups:   []string{"LS-A2-LIEC-Z0-AP-Platform-TeamMember"},
		},
		{
			filename: "token-team-analytics.jwt",
			subject:  "alice@example.com",
			email:    "alice@example.com",
			scp:      "access_as_user",
			roles:    []string{"user"},
			groups:   []string{"LS-A2-LIEC-Z0-AP-Analytics-TeamMember"},
		},
		{
			filename: "token-team-platform.jwt",
			subject:  "bob@example.com",
			email:    "bob@example.com",
			scp:      "access_as_user",
			roles:    []string{"user"},
			groups:   []string{"LS-A2-LIEC-Z0-AP-Platform-TeamMember"},
		},
		{
			filename: "token-user-no-group.jwt",
			subject:  "carol@example.com",
			email:    "carol@example.com",
			scp:      "access_as_user",
			roles:    []string{"user"},
			groups:   []string{"SomeOtherGroup"},
		},
		{
			filename: "token-worker.jwt",
			subject:  "worker-svc@example.com",
			email:    "worker-svc@example.com",
			scp:      "access_as_application",
			roles:    []string{"user"},
			groups:   []string{"LS-A2-LIEC-Z0-AP-Analytics-TeamMember"},
		},
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: privateKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid),
	)
	if err != nil {
		log.Fatalf("new signer: %v", err)
	}

	now := time.Now()
	for _, t := range tokens {
		claims := map[string]interface{}{
			"sub":    t.subject,
			"email":  t.email,
			"scp":    t.scp,
			"roles":  t.roles,
			"groups": t.groups,
			"iat":    now.Unix(),
			"exp":    now.Add(365 * 24 * time.Hour).Unix(),
			"iss":    "test-issuer",
			"aud":    "temporal",
		}
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			log.Fatalf("sign token %s: %v", t.filename, err)
		}
		path := filepath.Join(outDir, t.filename)
		if err := os.WriteFile(path, []byte(raw), 0644); err != nil {
			log.Fatalf("write %s: %v", t.filename, err)
		}
		fmt.Printf("wrote %s\n", path)
	}
}
