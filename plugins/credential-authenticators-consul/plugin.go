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

// Package consul adapts realm-bound Consul API keys to Caddy.
package consul

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch-consul/credentials"
	"github.com/greenpau/go-authcrunch-consul/credentials/parser"

	"github.com/greenpau/caddy-security-consul/internal/caddyfileutil"
	"github.com/greenpau/caddy-security-consul/internal/consulstorage"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

// ConsulCredentialAuthenticator declares an API-key backend. Trusted callers
// provision API keys separately using the Go backend.
type ConsulCredentialAuthenticator struct {
	credentials.Config
	binding  *consulkv.Binding
	prepared *credentials.Config
}

func init() { caddy.RegisterModule(ConsulCredentialAuthenticator{}) }

// CaddyModule registers the Consul API-key module.
func (ConsulCredentialAuthenticator) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "security.credential_authenticators.consul", New: func() caddy.Module { return new(ConsulCredentialAuthenticator) }}
}

// Validate checks literal configuration without Consul I/O.
func (m *ConsulCredentialAuthenticator) Validate() error {
	if m == nil {
		return consulkv.ErrInvalid
	}
	return m.Config.Validate()
}

// Provision freezes configuration and borrows Caddy's configured client.
func (m *ConsulCredentialAuthenticator) Provision(ctx caddy.Context) error {
	config, err := m.Config.Normalize()
	if err != nil {
		return err
	}
	binding, _, err := consulstorage.Bind(ctx)
	if err != nil {
		return err
	}
	m.binding, m.prepared = binding, &config
	return nil
}

// CredentialIdentity returns the name and realm used for policy binding.
func (m *ConsulCredentialAuthenticator) CredentialIdentity() (string, string) {
	if m.prepared != nil {
		return m.prepared.Name, m.prepared.Realm
	}
	return m.Name, m.Realm
}

// NewCredentialAuthenticator transfers a fresh runtime handle to the app.
func (m *ConsulCredentialAuthenticator) NewCredentialAuthenticator(ctx context.Context) (plugin.CredentialAuthenticator, error) {
	if m == nil || m.prepared == nil {
		return nil, consulkv.ErrUnavailable
	}
	backend, err := credentials.New(ctx, m.prepared, m.binding)
	if err != nil {
		return nil, err
	}
	return backend, nil
}

// UnmarshalCaddyfile parses a named Consul credential authenticator declaration.
func (m *ConsulCredentialAuthenticator) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	name, body, err := caddyfileutil.Parse(d, "Consul backend")
	if err != nil {
		return err
	}
	config, err := parser.Parse(name, body)
	if err != nil {
		return d.Errf("%v", err)
	}
	*m = ConsulCredentialAuthenticator{Config: *config}
	return nil
}

var (
	_ caddy.Module                                = (*ConsulCredentialAuthenticator)(nil)
	_ caddy.Provisioner                           = (*ConsulCredentialAuthenticator)(nil)
	_ caddy.Validator                             = (*ConsulCredentialAuthenticator)(nil)
	_ caddyfile.Unmarshaler                       = (*ConsulCredentialAuthenticator)(nil)
	_ plugin.CredentialAuthenticatorBackendModule = (*ConsulCredentialAuthenticator)(nil)
)
