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

// Package consul adapts a Consul password account store to Caddy.
package consul

import (
	"context"
	"github.com/greenpau/go-authcrunch/pkg/ids"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch-consul/identitystore"
	"github.com/greenpau/go-authcrunch-consul/identitystore/parser"

	"github.com/greenpau/caddy-security-consul/internal/caddyfileutil"
	"github.com/greenpau/caddy-security-consul/internal/consulstorage"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

// ConsulIdentityStore declares a named Consul password account store.
type ConsulIdentityStore struct {
	identitystore.Config
	binding         *consulkv.Binding
	prepared        *identitystore.Config
	preparedBinding *consulkv.Binding
}

func init() { caddy.RegisterModule(ConsulIdentityStore{}) }

// CaddyModule registers the Consul password account store module.
func (ConsulIdentityStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "security.identity_stores.consul", New: func() caddy.Module { return new(ConsulIdentityStore) }}
}

// Validate checks literal configuration without Consul I/O.
func (m *ConsulIdentityStore) Validate() error {
	if m == nil {
		return consulkv.ErrInvalid
	}
	return m.Config.Validate()
}

// Provision captures Caddy-owned storage without opening a runtime handle.
func (m *ConsulIdentityStore) Provision(ctx caddy.Context) error {
	binding, _, err := consulstorage.Bind(ctx)
	m.binding = binding
	return err
}

// IdentityStoreConfig freezes normalized configuration for the descriptor and runtime.
func (m *ConsulIdentityStore) IdentityStoreConfig() (*ids.ExternalIdentityStoreConfig, error) {
	if m == nil {
		return nil, consulkv.ErrInvalid
	}
	config, err := m.Config.Normalize()
	if err != nil {
		return nil, err
	}
	descriptor, err := config.Descriptor(m.binding)
	if err == nil {
		m.prepared, m.preparedBinding = &config, m.binding
	}
	return descriptor, err
}

// NewIdentityStore transfers a new runtime handle to the app.
func (m *ConsulIdentityStore) NewIdentityStore(ctx context.Context) (ids.IdentityStore, error) {
	if m == nil || m.prepared == nil {
		return nil, consulkv.ErrUnavailable
	}
	backend, err := identitystore.New(ctx, m.prepared, m.preparedBinding)
	if err != nil {
		return nil, err
	}
	return backend, nil
}

// UnmarshalCaddyfile parses a named Consul password account store declaration.
func (m *ConsulIdentityStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	name, body, err := caddyfileutil.Parse(d, "Consul backend")
	if err != nil {
		return err
	}
	config, err := parser.Parse(name, body)
	if err != nil {
		return d.Errf("%v", err)
	}
	*m = ConsulIdentityStore{Config: *config}
	return nil
}

var (
	_ caddy.Module                      = (*ConsulIdentityStore)(nil)
	_ caddy.Provisioner                 = (*ConsulIdentityStore)(nil)
	_ caddy.Validator                   = (*ConsulIdentityStore)(nil)
	_ caddyfile.Unmarshaler             = (*ConsulIdentityStore)(nil)
	_ plugin.IdentityStoreBackendModule = (*ConsulIdentityStore)(nil)
)
