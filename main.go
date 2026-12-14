package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"
)

const keyID = "test-key-1"

func main() {
	issuer := flag.String("issuer", "", "Public HTTPS URL (e.g., https://ngrok-free.app)")
	port := flag.String("port", "8080", "Local port to listen on")
	flag.Parse()

	if *issuer == "" {
		log.Fatal("Usage: go run main.go -issuer https://example.com")
	}
	issuerURL := strings.TrimRight(*issuer, "/")

	// 1. Generate ephemeral RSA keypair for the test
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Serve OIDC Discovery Document
	http.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[OIDC] Discovery requested from %s", r.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuerURL,
			"jwks_uri":                              issuerURL + "/.well-known/jwks.json",
			"token_endpoint":                        issuerURL + "/token",
			"response_types_supported":              []string{"id_token"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	// 3. Serve Public JWKS Endpoint
	http.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[OIDC] JWKS requested from %s", r.RemoteAddr)
		pub := &privKey.PublicKey
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"kid": keyID,
					"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
				},
			},
		})
	})

	// 4. Mint a signed JWT on demand (GET /token?sub=test-runner-1)
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		sub := r.URL.Query().Get("sub")
		if sub == "" {
			sub = "test-runner-1"
		}
		token, err := signRS256JWT(privKey, issuerURL, sub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   600,
		})
	})

	// Print an initial test JWT immediately on startup
	initialJWT, _ := signRS256JWT(privKey, issuerURL, "test-runner-1")
	fmt.Printf("\n=== STACKIT WIF Test OIDC Issuer ===\n")
	fmt.Printf("Issuer URL : %s\n", issuerURL)
	fmt.Printf("Assertion  : aud = sts.accounts.stackit.cloud\n")
	fmt.Printf("Assertion  : sub = test-runner-1\n")
	fmt.Printf("\nInitial Test JWT (valid for 10 mins):\n%s\n\n", initialJWT)

	log.Printf("Listening on :%s ...", *port)
	log.Fatal(http.ListenAndServe(":"+*port, nil))
}

func signRS256JWT(priv *rsa.PrivateKey, issuer, sub string) (string, error) {
	now := time.Now()
	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": keyID,
	})
	payloadJSON, _ := json.Marshal(map[string]any{
		"iss": issuer,
		"aud": "sts.accounts.stackit.cloud",
		"sub": sub,
		"iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	})

	unsigned := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)

	hash := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hash[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
