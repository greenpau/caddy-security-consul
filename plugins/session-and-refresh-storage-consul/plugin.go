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

// Package consul adapts Consul-managed refresh families to Caddy.
package consul

import (
	"context"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch-consul/refreshstore"
	"github.com/greenpau/go-authcrunch-consul/refreshstore/parser"

	"github.com/greenpau/caddy-security-consul/internal/caddyfileutil"
	"github.com/greenpau/caddy-security-consul/internal/consulstorage"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

// ConsulRefreshStore declares managed refresh storage. Root state still owns
// configuration generations and completed portal sessions.
type ConsulRefreshStore struct {
	refreshstore.Config
	binding *consulkv.Binding
}

func init() { caddy.RegisterModule(ConsulRefreshStore{}) }

// CaddyModule registers the Consul refresh storage module.
func (ConsulRefreshStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "security.refresh_stores.consul", New: func() caddy.Module { return new(ConsulRefreshStore) }}
}

// Validate checks literal configuration without Consul I/O.
func (m *ConsulRefreshStore) Validate() error {
	if m == nil {
		return consulkv.ErrInvalid
	}
	return m.Config.Validate()
}

// Provision captures Caddy-owned storage without opening a runtime handle.
func (m *ConsulRefreshStore) Provision(ctx caddy.Context) error {
	binding, _, err := consulstorage.Bind(ctx)
	m.binding = binding
	return err
}

type factory struct {
	config     refreshstore.Config
	descriptor tokenrefresh.ExternalStoreConfig
	binding    *consulkv.Binding
}

// PrepareRefreshStore captures immutable configuration and borrowed storage.
func (m *ConsulRefreshStore) PrepareRefreshStore() (plugin.RefreshStoreFactory, error) {
	if m == nil {
		return nil, consulkv.ErrInvalid
	}
	config, err := m.Config.Normalize()
	if err != nil {
		return nil, err
	}
	if m.binding == nil {
		return nil, consulkv.ErrUnavailable
	}
	descriptor, err := config.Descriptor(m.binding)
	if err != nil {
		return nil, err
	}
	return &factory{config: config, descriptor: *descriptor, binding: m.binding}, nil
}

func (f *factory) RefreshStoreConfig() (tokenrefresh.ExternalStoreConfig, error) {
	return f.descriptor, nil
}

func (f *factory) NewRefreshStore(ctx context.Context) (tokenrefresh.ManagedStore, error) {
	backend, err := refreshstore.New(ctx, &f.config, f.binding)
	if err != nil {
		return nil, err
	}
	return backend, nil
}

// UnmarshalCaddyfile parses a named Consul refresh store declaration.
func (m *ConsulRefreshStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	name, body, err := caddyfileutil.Parse(d, "Consul backend")
	if err != nil {
		return err
	}
	config, err := parser.Parse(name, body)
	if err != nil {
		return d.Errf("%v", err)
	}
	*m = ConsulRefreshStore{Config: *config}
	return nil
}

var (
	_ caddy.Module                     = (*ConsulRefreshStore)(nil)
	_ caddy.Provisioner                = (*ConsulRefreshStore)(nil)
	_ caddy.Validator                  = (*ConsulRefreshStore)(nil)
	_ caddyfile.Unmarshaler            = (*ConsulRefreshStore)(nil)
	_ plugin.RefreshStoreBackendModule = (*ConsulRefreshStore)(nil)
	_ plugin.RefreshStoreFactory       = (*factory)(nil)
)
