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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-consul/internal/consulstorage"
	credentialmodule "github.com/greenpau/caddy-security-consul/plugins/credential-authenticators-consul"
	ticketmodule "github.com/greenpau/caddy-security-consul/plugins/identity-providers-consul"
	accountmodule "github.com/greenpau/caddy-security-consul/plugins/identity-stores-consul"
	oauthmodule "github.com/greenpau/caddy-security-consul/plugins/oauth-login-storage-consul"
	secretmodule "github.com/greenpau/caddy-security-consul/plugins/secrets-consul"
	refreshmodule "github.com/greenpau/caddy-security-consul/plugins/session-and-refresh-storage-consul"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch-consul/credentials"
	"github.com/greenpau/go-authcrunch-consul/identitystore"
	"github.com/greenpau/go-authcrunch-consul/oauthlogin"
	"github.com/greenpau/go-authcrunch-consul/refreshstore"
	"github.com/greenpau/go-authcrunch-consul/secrets"
	"github.com/greenpau/go-authcrunch-consul/ticket"
	"github.com/greenpau/go-authcrunch/pkg/identity/attachment"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
	consulapi "github.com/hashicorp/consul/api"
	storageconsul "github.com/pteich/caddy-tlsconsul"
)

type adapterModules struct {
	keys     *credentialmodule.ConsulCredentialAuthenticator
	accounts *accountmodule.ConsulIdentityStore
	tickets  *ticketmodule.ConsulTicketIdentityProvider
	logins   *oauthmodule.ConsulOAuthLoginStore
	sessions *refreshmodule.ConsulRefreshStore
	secrets  *secretmodule.ConsulSecretsManager
}

func newAdapterModules() adapterModules {
	return adapterModules{
		keys:     &credentialmodule.ConsulCredentialAuthenticator{Config: credentials.Config{Name: "keys", Realm: "staff"}},
		accounts: &accountmodule.ConsulIdentityStore{Config: identitystore.Config{Name: "accounts", Realm: "staff"}},
		tickets:  &ticketmodule.ConsulTicketIdentityProvider{Config: ticket.Config{Name: "tickets", Realm: "applications", PublicOrigin: "https://auth.example.test", IssuerURL: "https://issuer.example.test/login"}},
		logins:   &oauthmodule.ConsulOAuthLoginStore{Config: oauthlogin.Config{Name: "logins"}},
		sessions: &refreshmodule.ConsulRefreshStore{Config: refreshstore.Config{Name: "sessions"}},
		secrets:  &secretmodule.ConsulSecretsManager{Config: secrets.Config{Name: "signing", Record: "record"}},
	}
}

// Use the public Caddy loader so storage selection exercises the same boundary
// as an operator's native JSON. The optional socket lives only in the HTTP test.
func loadAdapterStorage(t *testing.T, address string, key []byte) caddy.Context {
	t.Helper()
	for _, name := range []string{storageconsul.EnvNameAESKey, storageconsul.EnvNamePrefix, storageconsul.EnvValuePrefix} {
		t.Setenv(name, "")
	}
	config := map[string]any{"admin": map[string]any{"disabled": true, "config": map[string]any{"persist": false}}}
	if address != "" {
		config["storage"] = map[string]any{"module": "consul", "address": address, "prefix": "fixture", "aes_key": key}
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(data, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})
	return caddy.ActiveContext()
}

// The adapter unit fixture implements the Consul wire subset used when preparing
// stores and seeding a secret. Backend transactions have separate real-daemon tests.
func consulAdapterEndpoint(t *testing.T) string {
	t.Helper()
	var mutex sync.Mutex
	var revision uint64
	rows := map[string]consulapi.KVPair{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/agent/self" {
			_ = json.NewEncoder(w).Encode(map[string]any{"Config": map[string]any{"NodeName": "local"}})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/status/peers" {
			_ = json.NewEncoder(w).Encode([]string{"local"})
			return
		}
		mutex.Lock()
		defer mutex.Unlock()
		key, ok := strings.CutPrefix(r.URL.Path, "/v1/kv/")
		switch {
		case r.Method == http.MethodGet && ok && key != "":
			pair, exists := rows[key]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("X-Consul-Index", strconv.FormatUint(pair.ModifyIndex, 10))
			_ = json.NewEncoder(w).Encode([]consulapi.KVPair{pair})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/txn":
			var ops consulapi.TxnOps
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&ops); err != nil || len(ops) != 1 || ops[0].KV == nil {
				http.Error(w, "invalid unit-fixture transaction", http.StatusBadRequest)
				return
			}
			op := ops[0].KV
			pair, exists := rows[op.Key]
			var matches bool
			switch op.Verb {
			case consulapi.KVCheckNotExists:
				matches = !exists
			case consulapi.KVCheckIndex:
				matches = exists && pair.ModifyIndex == op.Index
			case consulapi.KVCAS:
				matches = pair.ModifyIndex == op.Index
				if matches {
					revision++
					rows[op.Key] = consulapi.KVPair{Key: op.Key, Value: op.Value, CreateIndex: revision, ModifyIndex: revision}
				}
			default:
				http.Error(w, "unexpected unit-fixture transaction", http.StatusNotImplemented)
				return
			}
			var response consulapi.TxnResponse
			if !matches {
				w.WriteHeader(http.StatusConflict)
				response.Errors = consulapi.TxnErrors{&consulapi.TxnError{OpIndex: 0, What: "revision changed"}}
			}
			_ = json.NewEncoder(w).Encode(response)
		default:
			http.Error(w, "unexpected unit-fixture request", http.StatusNotImplemented)
		}
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://")
}

func TestConsulModulesAndParserBoundaries(t *testing.T) {
	types := newAdapterModules()
	cases := []struct {
		id     caddy.ModuleID
		module interface {
			caddy.Module
			caddy.Validator
			caddyfile.Unmarshaler
		}
		nilValue caddy.Validator
	}{
		{"security.credential_authenticators.consul", types.keys, (*credentialmodule.ConsulCredentialAuthenticator)(nil)},
		{"security.identity_stores.consul", types.accounts, (*accountmodule.ConsulIdentityStore)(nil)},
		{"security.identity_providers.consul", types.tickets, (*ticketmodule.ConsulTicketIdentityProvider)(nil)},
		{"security.oauth_login_stores.consul", types.logins, (*oauthmodule.ConsulOAuthLoginStore)(nil)},
		{"security.refresh_stores.consul", types.sessions, (*refreshmodule.ConsulRefreshStore)(nil)},
		{"security.secrets.consul", types.secrets, (*secretmodule.ConsulSecretsManager)(nil)},
	}
	for _, test := range cases {
		t.Run(string(test.id), func(t *testing.T) {
			info, err := caddy.GetModule(string(test.id))
			if err != nil || info.New().CaddyModule().ID != test.id || test.module.CaddyModule().ID != test.id {
				t.Fatal("unexpected Caddy registration", err)
			}
			if err := test.module.Validate(); err != nil {
				t.Fatal("valid declaration rejected", err)
			}
			if err := test.nilValue.Validate(); err == nil {
				t.Fatal("nil declaration accepted")
			}
			for _, input := range []string{"fixture unexpected", `fixture {
 unsupported value
}`} {
				before, _ := json.Marshal(test.module)
				if err := test.module.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
					t.Fatal("invalid module declaration accepted")
				}
				after, _ := json.Marshal(test.module)
				if string(after) != string(before) {
					t.Fatal("failed parse changed the declaration")
				}
			}
		})
	}
	if _, err := caddy.GetModule("caddy.storage.consul"); err != nil {
		t.Fatal("Consul storage driver was not linked", err)
	}
	if module, err := (*ticketmodule.ConsulTicketIdentityProvider)(nil).IdentityProviderConfig(); module != nil || err == nil {
		t.Fatal("nil ticket descriptor", err)
	}
	if module, err := (*accountmodule.ConsulIdentityStore)(nil).IdentityStoreConfig(); module != nil || err == nil {
		t.Fatal("nil account descriptor", err)
	}
	if factory, err := (*refreshmodule.ConsulRefreshStore)(nil).PrepareRefreshStore(); factory != nil || err == nil {
		t.Fatal("nil refresh factory", err)
	}
}

func TestConsulModulesRequireSupportedStorage(t *testing.T) {
	modules := newAdapterModules()
	ctx := loadAdapterStorage(t, "", nil)
	for _, module := range []caddy.Provisioner{modules.keys, modules.accounts, modules.tickets, modules.sessions, modules.secrets, modules.logins} {
		if err := module.Provision(ctx); err == nil {
			t.Fatal("accepted non-Consul storage")
		}
	}
	if backend, err := modules.keys.NewCredentialAuthenticator(t.Context()); backend != nil || err == nil {
		t.Fatal("unprepared credentials published a backend", err)
	}
	if backend, err := modules.accounts.NewIdentityStore(t.Context()); backend != nil || err == nil {
		t.Fatal("unprepared accounts published a store", err)
	}
	if backend, err := modules.tickets.NewIdentityProvider(t.Context()); backend != nil || err == nil {
		t.Fatal("unprepared tickets published a provider", err)
	}
	if backend, err := modules.sessions.PrepareRefreshStore(); backend != nil || err == nil {
		t.Fatal("unprovisioned refresh module prepared a backend", err)
	}
	if backend, err := modules.logins.PrepareOAuthLoginStore(); backend != nil || err == nil {
		t.Fatal("unprovisioned OAuth storage prepared a backend", err)
	}
}

func TestConsulStorageRejectsInvalidEncryptionKey(t *testing.T) {
	ctx := loadAdapterStorage(t, consulAdapterEndpoint(t), []byte("too short"))
	binding, address, err := consulstorage.Bind(ctx)
	if binding != nil || address != "" || err == nil {
		t.Fatal("invalid key admitted a binding", err)
	}
}

func TestConsulCredentialAndIdentityRuntime(t *testing.T) {
	modules := newAdapterModules()
	ctx := loadAdapterStorage(t, consulAdapterEndpoint(t), []byte(consulCompanionKey))
	if name, realm := modules.keys.CredentialIdentity(); name != "keys" || realm != "staff" {
		t.Fatal("declarative API-key identity changed")
	}
	for _, module := range []caddy.Provisioner{modules.keys, modules.accounts, modules.tickets} {
		if err := module.Provision(ctx); err != nil {
			t.Fatal("cannot provision module", err)
		}
	}
	accountDescriptor, err := modules.accounts.IdentityStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	ticketDescriptor, err := modules.tickets.IdentityProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	if selector, err := modules.tickets.AttachmentStoreName(); selector != "" || err != nil || !modules.tickets.SupportsLocalIdentityAttachment() {
		t.Fatal("implicit attachment unexpectedly selected a store", err)
	}
	modules.tickets.Attachment = &attachment.Config{LocalIdentityStore: "localdb"}
	if selector, err := modules.tickets.AttachmentStoreName(); selector != "localdb" || err != nil {
		t.Fatal("explicit attachment was lost", err)
	}
	modules.tickets.Name = "changed"
	modules.accounts.Name = "changed"
	modules.keys.Name = "changed"
	modules.keys.Realm = "changed"
	if name, realm := modules.keys.CredentialIdentity(); name != "keys" || realm != "staff" {
		t.Fatal("provisioned API-key identity changed")
	}
	if _, err := (*ticketmodule.ConsulTicketIdentityProvider)(nil).AttachmentStoreName(); err == nil {
		t.Fatal("nil attachment metadata was accepted")
	}
	keyBackend, err := modules.keys.NewCredentialAuthenticator(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer keyBackend.Close()
	accountBackend, err := modules.accounts.NewIdentityStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer accountBackend.(io.Closer).Close()
	ticketBackend, err := modules.tickets.NewIdentityProvider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer ticketBackend.(io.Closer).Close()
	if accountBackend.GetName() != accountDescriptor.Name || ticketBackend.GetName() != ticketDescriptor.Name {
		t.Fatal("runtime creation reread changed module settings")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if backend, err := modules.keys.NewCredentialAuthenticator(canceled); backend != nil || err == nil {
		t.Fatal("canceled credentials setup published a backend", err)
	}
	if backend, err := modules.accounts.NewIdentityStore(canceled); backend != nil || err == nil {
		t.Fatal("canceled account setup published a backend", err)
	}
	if backend, err := modules.tickets.NewIdentityProvider(canceled); backend != nil || err == nil {
		t.Fatal("canceled ticket setup published a backend", err)
	}
	modules.keys.Realm = ""
	if err := modules.keys.Provision(ctx); err == nil {
		t.Fatal("invalid realm accepted")
	}
	modules.accounts.Realm = ""
	if descriptor, err := modules.accounts.IdentityStoreConfig(); descriptor != nil || err == nil {
		t.Fatal("invalid account descriptor accepted", err)
	}
	modules.tickets.Realm = ""
	if descriptor, err := modules.tickets.IdentityProviderConfig(); descriptor != nil || err == nil {
		t.Fatal("invalid ticket descriptor accepted", err)
	}
}

func TestConsulRefreshAndOAuthFactories(t *testing.T) {
	modules := newAdapterModules()
	ctx := loadAdapterStorage(t, consulAdapterEndpoint(t), []byte(consulCompanionKey))
	for _, module := range []caddy.Provisioner{modules.sessions, modules.logins} {
		if err := module.Provision(ctx); err != nil {
			t.Fatal(err)
		}
	}
	refresh, err := modules.sessions.PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	login, err := modules.logins.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	refreshConfig, err := refresh.RefreshStoreConfig()
	if err != nil || refreshConfig.Name != "sessions" {
		t.Fatal("wrong refresh metadata", err)
	}
	loginConfig, err := login.OAuthLoginStoreConfig()
	if err != nil || loginConfig.Name != "logins" || loginConfig.Validate() != nil {
		t.Fatal("wrong OAuth metadata", err)
	}

	modules.sessions.Name = "changed"
	modules.logins.Name = "changed"
	refreshBackend, err := refresh.NewRefreshStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer refreshBackend.(io.Closer).Close()
	first, err := login.NewOAuthLoginStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := login.NewOAuthLoginStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.(io.Closer).Close()
	if err := first.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.OAuthLoginStoreConfig(); !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("closed OAuth handle remained ready", err)
	}
	if got, err := peer.OAuthLoginStoreConfig(); err != nil || got != loginConfig {
		t.Fatal("peer OAuth metadata changed", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if backend, err := refresh.NewRefreshStore(canceled); backend != nil || err == nil {
		t.Fatal("canceled refresh setup published a backend", err)
	}
	if backend, err := login.NewOAuthLoginStore(canceled); backend != nil || err == nil {
		t.Fatal("canceled OAuth setup published a backend", err)
	}
	modules.sessions.Name = ""
	if backend, err := modules.sessions.PrepareRefreshStore(); backend != nil || err == nil {
		t.Fatal("invalid refresh module prepared a factory", err)
	}
	modules.logins.Name = ""
	if backend, err := modules.logins.PrepareOAuthLoginStore(); backend != nil || err == nil {
		t.Fatal("invalid OAuth module prepared a factory", err)
	}
}

func TestConsulSecretCandidateOwnership(t *testing.T) {
	modules := newAdapterModules()
	ctx := loadAdapterStorage(t, consulAdapterEndpoint(t), []byte(consulCompanionKey))
	binding, _, err := consulstorage.Bind(ctx)
	if err != nil {
		t.Fatal(err)
	}
	manager := modules.secrets
	var unset *secretmodule.ConsulSecretsManager
	if _, err := unset.BackendConfig(); err == nil {
		t.Fatal("nil secret configuration was accepted")
	}
	if _, err := manager.GetSecret(t.Context()); err == nil {
		t.Fatal("unprovisioned manager returned a secret")
	}
	if metadata := manager.GetConfig(t.Context()); metadata["record"] != "record" {
		t.Fatal("missing pre-provision metadata")
	}
	manager.Record = ""
	if err := manager.Provision(ctx); err == nil {
		t.Fatal("invalid record was provisioned")
	}
	manager.Record = "record"
	if err := manager.Provision(ctx); !errors.Is(err, secrets.ErrNotFound) {
		t.Fatal("missing record was provisioned", err)
	}
	writer, err := secrets.New(t.Context(), &manager.Config, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := writer.Put(t.Context(), map[string]any{"key": "old", "empty": "", "nullable": nil, "nested": []any{map[string]any{"x": 42}}}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if err := manager.Provision(ctx); err == nil {
		t.Fatal("one candidate was reprovisioned")
	}
	original, err := manager.GetSecret(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	original["nested"].([]any)[0].(map[string]any)["x"] = nil
	if err := writer.Put(t.Context(), map[string]any{"key": "new"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := manager.GetSecret(t.Context())
	if err != nil || snapshot["key"] != "old" || snapshot["nested"].([]any)[0].(map[string]any)["x"] == nil {
		t.Fatal("candidate did not retain detached snapshot", err)
	}
	metadata := manager.GetConfig(t.Context())
	metadata["id"] = "changed"
	if manager.GetConfig(t.Context())["id"] != "signing" {
		t.Fatal("metadata escaped by alias")
	}
	if value, err := manager.GetSecretByKey(t.Context(), "nullable"); value != nil || err != nil {
		t.Fatal("present null was not distinguished from absence", err)
	}
	if value, err := manager.GetSecretByKey(t.Context(), "absent"); value != nil || !errors.Is(err, secrets.ErrNotFound) {
		t.Fatal("missing secret did not report absence", err)
	}
	if value, err := manager.GetSecretByKey(t.Context(), "empty"); value != nil || !errors.Is(err, consulkv.ErrInvalid) {
		t.Fatal("empty secret was accepted", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := manager.GetSecretByKey(canceled, "key"); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled secret read succeeded", err)
	}
	if err := manager.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.GetSecret(t.Context()); err == nil {
		t.Fatal("retired manager served its snapshot")
	}
	candidate := newAdapterModules().secrets
	if err := candidate.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	defer candidate.Cleanup()
	if val, err := candidate.GetSecretByKey(t.Context(), "key"); val != "new" || err != nil {
		t.Fatal("replacement manager did not observe rotation", err)
	}
}

var (
	_ plugin.OAuthLoginStoreBackendModule = (*oauthmodule.ConsulOAuthLoginStore)(nil)
	_ plugin.SecretsManager               = (*secretmodule.ConsulSecretsManager)(nil)
)
