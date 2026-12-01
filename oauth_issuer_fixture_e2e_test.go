// Copyright 2026 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package consul_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type jwksKeyFiles struct {
	private, public string
}

func newJWKSKeyFiles(t *testing.T, kid string) jwksKeyFiles {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("could not generate signing key")
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("could not encode private key")
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal("could not encode public key")
	}
	f := jwksKeyFiles{private: filepath.Join(t.TempDir(), kid+".pem"), public: filepath.Join(t.TempDir(), kid+".pem")}
	for _, entry := range []struct {
		path, kind string
		der        []byte
	}{{f.private, "PRIVATE KEY", private}, {f.public, "PUBLIC KEY", public}} {
		if err := os.WriteFile(entry.path, pem.EncodeToMemory(&pem.Block{Type: entry.kind, Bytes: entry.der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (k jwksKeyFiles) signer(kid string) string {
	return fmt.Sprintf("crypto key %s sign-verify from file %q", kid, k.private)
}

func (k jwksKeyFiles) verifier(kid string) string {
	return fmt.Sprintf("crypto key %s verify from file %q", kid, k.public)
}

// Reconstruct the verifier solely from the fetched JWKS and verify the original
// compact signing input with the standard library, without KMS or JWT methods.
func verifyCaddyJWKSSignature(t *testing.T, keys []map[string]string, signed, kid string) map[string]any {
	t.Helper()
	decode := func(value string) []byte {
		data, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil {
			t.Fatal("invalid base64url in token or JWKS")
		}
		return data
	}
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		t.Fatal("invalid compact JWT")
	}
	var header map[string]string
	var claims map[string]any
	if json.Unmarshal(decode(parts[0]), &header) != nil || json.Unmarshal(decode(parts[1]), &claims) != nil {
		t.Fatal("invalid JWT header or claims")
	}
	if header["alg"] != "RS512" || header["kid"] != kid {
		t.Fatalf("JWT changed exact alg/kid: %q/%q, want %q/%q", header["alg"], header["kid"], "RS512", kid)
	}
	var key map[string]string
	for _, candidate := range keys {
		if candidate["kid"] == kid && candidate["alg"] == "RS512" {
			key = candidate
			break
		}
	}
	if key == nil {
		t.Fatal("no JWKS key matches the exact JWT alg/kid")
	}
	input, signature := []byte(parts[0]+"."+parts[1]), decode(parts[2])
	n, e := decode(key["n"]), decode(key["e"])
	if key["kty"] != "RSA" || len(n) == 0 || len(e) == 0 || n[0] == 0 || e[0] == 0 {
		t.Fatal("invalid RSA public key")
	}
	public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	hash := sha512.Sum512(input)
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA512, hash[:], signature); err != nil {
		t.Fatal("independent JWT signature verification failed")
	}
	return claims
}

const oauthE2EClient = "caddy-oauth-client"

const oauthE2ESecret = "synthetic-upstream-client-secret"

type oauthE2EKey struct {
	id      string
	private ed25519.PrivateKey
	public  map[string]string
}

func newOAuthE2EKey(t *testing.T, id string) oauthE2EKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return oauthE2EKey{
		id: id, private: private,
		public: map[string]string{
			"kid": id, "alg": "EdDSA", "use": "sig", "kty": "OKP",
			"crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(public),
		},
	}
}

// Sign with Go's crypto primitives independently of the underlying OAuth client.
func (k oauthE2EKey) sign(claims map[string]any) (string, error) {
	header := map[string]string{"alg": "EdDSA", "kid": k.id, "typ": "JWT"}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(body)
	signature := ed25519.Sign(k.private, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

type oauthE2ECode struct{ state, nonce, challenge, redirect string }

type oauthE2EUpstream struct {
	mu                        sync.Mutex
	server                    *httptest.Server
	identity, access          oauthE2EKey
	callback, subject         string
	codes                     map[string]oauthE2ECode
	accessTokens              map[string]bool
	issuedSecrets             []string
	exchanges, authorizations int
}

func newOAuthE2EUpstream(t *testing.T, cert tls.Certificate, subject string) *oauthE2EUpstream {
	t.Helper()
	f := &oauthE2EUpstream{
		identity: newOAuthE2EKey(t, "identity"), access: newOAuthE2EKey(t, "access"),
		codes: make(map[string]oauthE2ECode), accessTokens: make(map[string]bool),
		subject: subject,
	}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }))
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

func (f *oauthE2EUpstream) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.TLS == nil {
		t.Error("upstream request lacked TLS")
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/metadata":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.server.URL, "authorization_endpoint": f.server.URL + "/authorize",
			"token_endpoint": f.server.URL + "/token", "jwks_uri": f.server.URL + "/jwks",
			"userinfo_endpoint":                     f.server.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"EdDSA"},
		})
	case "/jwks":
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{f.identity.public, f.access.public}})
	case "/authorize":
		q := r.URL.Query()
		if q.Get("client_id") != oauthE2EClient || q.Get("redirect_uri") != f.callback ||
			q.Get("response_type") != "code" || q.Get("state") == "" || q.Get("nonce") == "" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			t.Error("authorization violated client, redirect, state, nonce, or PKCE binding")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.authorizations++
		code := fmt.Sprintf("one-use-code-%d", f.authorizations)
		f.issuedSecrets = append(f.issuedSecrets, code)
		f.codes[code] = oauthE2ECode{q.Get("state"), q.Get("nonce"), q.Get("code_challenge"), f.callback}
		params := url.Values{"code": {code}, "state": {q.Get("state")}}
		http.Redirect(w, r, f.callback+"?"+params.Encode(), http.StatusFound)
	case "/token":
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			t.Error("invalid code exchange method")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code := r.Form.Get("code")
		record, ok := f.codes[code]
		delete(f.codes, code)
		verifier := r.Form.Get("code_verifier")
		f.issuedSecrets = append(f.issuedSecrets, verifier)
		challenge := sha256.Sum256([]byte(verifier))
		bound := ok && r.Form.Get("client_id") == oauthE2EClient && r.Form.Get("client_secret") == oauthE2ESecret &&
			r.Form.Get("redirect_uri") == record.redirect && r.Form.Get("grant_type") == "authorization_code" &&
			r.Form.Get("state") == record.state
		if !bound || len(verifier) < 43 || base64.RawURLEncoding.EncodeToString(challenge[:]) != record.challenge {
			t.Error("code exchange violated client, redirect, state, or PKCE binding")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.exchanges++
		now := time.Now()
		identity := map[string]any{
			"iss": f.server.URL, "aud": oauthE2EClient, "sub": f.subject,
			"email": f.subject + "@example.test", "name": "External User", "nonce": record.nonce,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "roles": []string{"authp/user"},
		}
		access := map[string]any{
			"iss": f.server.URL, "aud": "resource-api", "azp": oauthE2EClient,
			"exp": now.Add(time.Hour).Unix(), "roles": []string{"resource/editor"},
		}
		signedID, err := f.identity.sign(identity)
		if err != nil {
			t.Error("fixture identity signing failed")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		signedAccess, err := f.access.sign(access)
		if err != nil {
			t.Error("fixture access signing failed")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.accessTokens[signedAccess] = true
		f.issuedSecrets = append(f.issuedSecrets, signedID, signedAccess)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": signedID, "access_token": signedAccess, "token_type": "Bearer", "expires_in": 3600,
		})
	case "/userinfo":
		if !f.accessTokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
			t.Error("userinfo did not receive original access token")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": f.subject, "email": f.subject + "@example.test", "roles": []string{"userinfo/user"},
		})
	default:
		http.NotFound(w, r)
	}
}
