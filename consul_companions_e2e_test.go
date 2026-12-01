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
	"encoding/json"
	"io"

	"context"
	"encoding/base64"
	"fmt"
	"github.com/greenpau/go-authcrunch/pkg/apiauth"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch/pkg/authclient"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	consulapi "github.com/hashicorp/consul/api"

	"github.com/greenpau/caddy-security-consul/internal/consultest"
	accounts "github.com/greenpau/go-authcrunch-consul/identitystore"
	tickets "github.com/greenpau/go-authcrunch-consul/ticket"
)

const consulCompanionKey = "0123456789abcdef0123456789abcdef"

func TestCaddyConsulCompanionsE2E(t *testing.T) {
	address := consultest.Start(t)
	binary := buildConsulCaddy(t)
	cert, key, roots := cookieTLSCertificate(t)
	apiConfig := consulapi.DefaultConfig()
	apiConfig.Address = address
	client, err := consulapi.NewClient(apiConfig)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := consulkv.NewBinding(client, "companion-e2e", []byte(consulCompanionKey))
	if err != nil {
		t.Fatal(err)
	}
	storageBlock := fmt.Sprintf("storage consul {\naddress %q\nprefix companion-e2e\naes_key %s\n}\n", address, consulCompanionKey)
	t.Run("password_refresh_restart", func(t *testing.T) {
		f := newPersistentCaddy(t, binary, cert, key, roots)
		management, err := accounts.New(t.Context(), &accounts.Config{Name: "accounts", Realm: "staff", Capacity: 8, Timeout: "5s"}, storage)
		if err != nil {
			t.Fatal(err)
		}
		defer management.Close()
		if _, err := management.Create(t.Context(), &accounts.Account{Username: "alice", Email: "alice@example.test", Name: "Alice", Roles: []string{"authp/user"}}, lifecyclePassword); err != nil {
			t.Fatal(err)
		}
		security := fmt.Sprintf(`identity store consul accounts {
 realm staff
 capacity 8
 timeout 5s
}
token refresh store consul sessions {
 max sessions 8
 max rotations 8
 timeout 5s
}
authentication portal myportal {
 enable identity store accounts
 crypto key sign-verify %s
 token refresh {
  store sessions
  realms staff
  public origin %s
  base path /auth
  body transport enabled
  max sessions 8
  max rotations 8
 }
}
authorization policy app_policy {
 crypto key verify %s
 validate bearer header
 allow roles authp/user
 disable auth redirect
}`, "synthetic-consul-companion-signing-key-0123456789", f.base, "synthetic-consul-companion-signing-key-0123456789")
		source := f.input(security, "route /auth/* {\nauthenticate with myportal\n}\nroute /resource {\nauthorize with app_policy\nrespond Consul-resource\n}", cert, key)
		source = strings.Replace(source, "auto_https off", "auto_https off\n"+storageBlock, 1)
		f.write(t, source)
		f.start(t)
		auth := base64.StdEncoding.EncodeToString([]byte("alice:" + lifecyclePassword))
		response := persistentRequest(t, f.client, "GET", f.base+"/auth/basic/login/staff", nil, http.Header{"Authorization": {"Basic " + auth}}, 303)
		token := strings.TrimPrefix(response.header.Get("Authorization"), "Bearer ")
		persistentRequest(t, f.client, "GET", f.base+"/resource", nil, http.Header{"Authorization": {"Bearer " + token}}, 200)
		native, err := authclient.NewClient(&authclient.Config{BaseURL: f.base + "/auth", Realm: "staff", Username: "alice", Password: lifecyclePassword, RefreshTransport: authclient.RefreshTransportBody}, authclient.Options{HTTPClient: f.client})
		if err != nil {
			t.Fatal(err)
		}
		login, err := native.Authenticate(t.Context())
		if err != nil || login.RefreshToken == "" {
			t.Fatal("Consul login missing refresh", err)
		}
		f.restart(t)
		renewed := completeRefresh(t, f, login.RefreshToken, 200)
		persistentRequest(t, f.client, "GET", f.base+"/resource", nil, http.Header{"Authorization": {"Bearer " + renewed.AccessToken}}, 200)
		completeRefresh(t, f, login.RefreshToken, 401)
		completeRefresh(t, f, renewed.RefreshToken, 401)
		if err := management.DisableUser("alice", ""); err != nil {
			t.Fatal(err)
		}
		persistentRequest(t, f.client, "GET", f.base+"/auth/basic/login/staff", nil, http.Header{"Authorization": {"Basic " + auth}}, 401)
	})
	t.Run("ticket_callback_on_peer", func(t *testing.T) {
		first := newPersistentCaddy(t, binary, cert, key, roots)
		second := newPersistentCaddy(t, binary, cert, key, roots)
		cfg := &tickets.Config{Name: "tickets", Realm: "application", PublicOrigin: first.base, IssuerURL: "https://issuer.example.test/signin", Capacity: 8, Timeout: "5s"}
		issuer, err := tickets.New(t.Context(), cfg, storage)
		if err != nil {
			t.Fatal(err)
		}
		defer issuer.Close()
		for _, f := range []*persistentCaddy{first, second} {
			source := fmt.Sprintf(`{
 admin %s
 auto_https off
 %s
 security {
  identity provider consul tickets {
   realm application
   public_origin %s
   issuer_url https://issuer.example.test/signin
   capacity 8
   timeout 5s
  }
  authentication portal ticketportal {
   enable identity provider tickets
   crypto key sign-verify %s
  }
  authorization policy app_policy {
   crypto key verify %s
   validate bearer header
   allow roles authp/user
   disable auth redirect
  }
 }
}
%s {
 tls %q %q
 route /ready {
  respond "ready"
 }
 route /auth/* {
  authenticate with ticketportal
 }
 route /resource {
  authorize with app_policy
  respond "ticket resource"
 }
}`, f.admin, storageBlock, first.base, "synthetic-consul-companion-signing-key-0123456789", "synthetic-consul-companion-signing-key-0123456789", f.base, cert, key)
			f.write(t, source)
			f.start(t)
		}
		browser := first.browser(t)
		begin := persistentRequest(t, browser, "GET", first.base+"/auth/provider/application", nil, nil, http.StatusFound)
		location, err := url.Parse(begin.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		state := location.Query().Get("request")
		credential, err := issuer.Issue(t.Context(), state, &idp.LoginIdentity{Subject: "trusted-alice", Email: "alice@example.test", Name: "Alice", Roles: []string{"authp/user"}})
		if err != nil {
			t.Fatal(err)
		}
		second.restart(t)
		transport := first.client.Transport.(*http.Transport).Clone()
		peerAddress := strings.TrimPrefix(second.base, "https://")
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, peerAddress)
		}
		defer transport.CloseIdleConnections()
		peer := &http.Client{Transport: transport, Jar: browser.Jar, Timeout: first.client.Timeout, CheckRedirect: first.client.CheckRedirect}
		callback := first.base + "/auth/provider/application?" + (url.Values{"state": {state}, "ticket": {credential}}).Encode()
		response := persistentRequest(t, peer, "GET", callback, nil, nil, 303)
		token := strings.TrimPrefix(response.header.Get("Authorization"), "Bearer ")
		if token == "" {
			t.Fatal("ticket callback issued no access credential")
		}
		persistentRequest(t, first.client, "GET", first.base+"/resource", nil, http.Header{"Authorization": {"Bearer " + token}}, 200)
		persistentRequest(t, peer, "GET", callback, nil, nil, 401)
	})
}

func completeRefresh(t *testing.T, f *persistentCaddy, token string, status int) apiauth.AuthResponse {
	t.Helper()
	body, err := json.Marshal(map[string]string{"refresh_token": token})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.base+"/auth/api/refresh_token", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("refresh status %d, want %d with no-store", response.StatusCode, status)
	}
	var result apiauth.AuthResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		t.Fatal("invalid refresh response")
	}
	if status == http.StatusOK && (result.RefreshToken == "" || result.AccessToken == "") {
		t.Fatal("renewed credentials missing")
	}
	if status != http.StatusOK && (result.RefreshToken != "" || result.AccessToken != "") {
		t.Fatal("rejected refresh issued credentials")
	}
	return result
}
