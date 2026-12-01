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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/logging"
	_ "github.com/greenpau/caddy-security"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const lifecyclePassword = "SyntheticPassword42!"

func lifecycleAddress(t *testing.T) string {
	t.Helper()
	// Caddy also starts an HTTP/3 UDP listener on its HTTPS port. A free TCP
	// port can already belong to another process's UDP socket.
	for range 32 {
		ln, packet, err := reserveLifecycleAddress("127.0.0.1:0")
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		if err := errors.Join(packet.Close(), ln.Close()); err != nil {
			t.Fatal(err)
		}
		return addr
	}
	t.Fatal("could not select a port available for both Caddy TCP and QUIC")
	return ""
}

func reserveLifecycleAddress(address string) (net.Listener, net.PacketConn, error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, nil, err
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return nil, nil, errors.Join(err, ln.Close())
	}
	packet, err := net.ListenPacket("udp", ":"+port)
	if err != nil {
		return nil, nil, errors.Join(err, ln.Close())
	}
	return ln, packet, nil
}

func TestLifecycleAddressRejectsOccupiedQUICPort(t *testing.T) {
	busy, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	_, port, err := net.SplitHostPort(busy.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort("127.0.0.1", port)
	if ln, packet, err := reserveLifecycleAddress(address); !errors.Is(err, syscall.EADDRINUSE) || ln != nil || packet != nil {
		t.Fatal("reservation did not reject the occupied QUIC port")
	}
	// Rejection must release the TCP listener it opened before checking UDP.
	probe, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal("rejected reservation leaked its TCP listener", err)
	}
	if err := errors.Join(probe.Close(), busy.Close()); err != nil {
		t.Fatal(err)
	}
	ln, packet, err := reserveLifecycleAddress(address)
	if err != nil {
		t.Fatal("released port could not be reserved", err)
	}
	t.Cleanup(func() { _ = errors.Join(packet.Close(), ln.Close()) })
}

type persistentCaddy struct {
	binary, base, admin, directory, config, ca, workspace string
	client                                                *http.Client
	cmd                                                   *exec.Cmd
	done                                                  chan error
	log                                                   *os.File
}

func newPersistentCaddy(t *testing.T, binary, cert, key string, roots *x509.CertPool) *persistentCaddy {
	t.Helper()
	f := &persistentCaddy{binary: binary, base: "https://" + lifecycleAddress(t), admin: lifecycleAddress(t), ca: cert, workspace: t.TempDir()}
	f.directory = filepath.Join(f.workspace, "private state")
	f.config = filepath.Join(f.workspace, "config.json")
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	f.client = &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(func() { f.kill(t); transport.CloseIdleConnections() })
	return f
}

func (f *persistentCaddy) input(security, routes, cert, key string) string {
	return fmt.Sprintf(`{
 admin %s
 auto_https off
 log {
  level ERROR
 }
 security {
  state {
   directory %q
  }
  %s
 }
}
%s {
 tls %q %q
 route /ready {
  respond "ready"
 }
 %s
}`, f.admin, f.directory, security, f.base, cert, key, routes)
}

func (f *persistentCaddy) write(t *testing.T, input string) []byte {
	t.Helper()
	data, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.config, data, 0600); err != nil {
		t.Fatal(err)
	}
	return data
}

func (f *persistentCaddy) command(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), f.binary, args...)
	cmd.Env = append(os.Environ(), "CADDY_SECURITY_TEST_CA="+f.ca, "CADDY_SECURITY_TEST_STATE_DIRECTORY="+f.directory, "XDG_CONFIG_HOME="+f.workspace, "XDG_DATA_HOME="+f.workspace)
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

func (f *persistentCaddy) start(t *testing.T) {
	t.Helper()
	var err error
	f.log, err = os.OpenFile(filepath.Join(f.workspace, "process.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.cmd = f.command(t, "run", "--config", f.config)
	f.cmd.Stdout, f.cmd.Stderr = f.log, f.log
	if err := f.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	f.done = make(chan error, 1)
	go func() { f.done <- f.cmd.Wait() }()
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-f.done:
			f.done = nil
			_ = f.log.Close()
			data, _ := os.ReadFile(filepath.Join(f.workspace, "process.log"))
			t.Fatalf("Caddy startup failed: %v\n%s", err, data)
		case <-deadline.C:
			t.Fatal("Caddy startup timed out")
		case <-tick.C:
			resp, err := f.client.Get(f.base + "/ready")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					// HTTP Start can precede security Start; probe a runtime route too.
					resp, err = f.client.Get(f.base + "/auth/.well-known/jwks.json")
					if err == nil {
						resp.Body.Close()
						if resp.StatusCode != 503 && resp.StatusCode != 401 {
							return
						}
					}
				}
			}
		}
	}
}

func (f *persistentCaddy) kill(t *testing.T) {
	t.Helper()
	if f.done == nil {
		return
	}
	if err := f.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Error(err)
	}
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Error("Caddy process did not exit")
	}
	f.done = nil
	_ = f.log.Close()
	f.client.CloseIdleConnections()
}

func (f *persistentCaddy) restart(t *testing.T) { t.Helper(); f.kill(t); f.start(t) }

func (f *persistentCaddy) browser(t *testing.T) *http.Client {
	t.Helper()
	client := *f.client
	var err error
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &client
}

func persistentRequest(t *testing.T, client *http.Client, method, target string, form url.Values, headers http.Header, status int) oidcRPResponse {
	t.Helper()
	code, header, body := registrationHTTP(t, client, method, target, form, headers)
	r := oidcRPResponse{code, header, body}
	r.requireStatus(t, status)
	return r
}

func cookieTLSCertificate(t *testing.T, dnsNames ...string) (string, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Cookie test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	template.DNSNames = dnsNames
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("certificate not trusted")
	}
	return certFile, keyFile, roots
}

func privateCaddyTestDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func registrationHTTP(t *testing.T, client *http.Client, method, target string, form url.Values, headers http.Header) (int, http.Header, []byte) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if headers != nil {
		r.Header = headers.Clone()
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header, data
}

type oidcRPResponse struct {
	status int
	header http.Header
	body   []byte
}

func (r oidcRPResponse) requireStatus(t *testing.T, want int) {
	t.Helper()
	if r.status != want {
		// Never dump tokens, checkpoint secrets or cookies on assertion failures.
		t.Fatalf("HTTP status %d, want %d", r.status, want)
	}
}

func (r oidcRPResponse) noStore(t *testing.T) {
	t.Helper()
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("Pragma") != "no-cache" {
		t.Fatal("OIDC response lost no-store/no-cache")
	}
}

func assertAdminRedacted(t *testing.T, data []byte, secrets []string) {
	t.Helper()
	for _, marker := range []string{"PRIVATE KEY", `"private_key"`, `\"private_key\"`} {
		if bytes.Contains(data, []byte(marker)) {
			t.Fatal("private material appeared in a public response, error, or log")
		}
	}
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(data, []byte(secret)) {
			t.Fatal("sensitive value appeared in a response or log")
		}
	}
}

func providerDestinationNoIssuance(t *testing.T, response oidcRPResponse) {
	t.Helper()
	if response.header.Get("Authorization") != "" {
		t.Fatal("rejected provider proof published authorization")
	}
	for _, cookie := range (&http.Response{Header: response.header}).Cookies() {
		if cookie.Value != "" && cookie.MaxAge >= 0 && (strings.HasSuffix(cookie.Name, "_ACCESS_TOKEN") || strings.HasSuffix(cookie.Name, "_REFRESH_TOKEN") || strings.HasSuffix(cookie.Name, "_OIDC_SESSION_ID")) {
			t.Fatal("rejected provider proof published a credential cookie")
		}
	}
}
