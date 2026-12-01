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

// Package consul adapts Consul-backed pending OAuth transactions to Caddy.
package consul

import (
	"context"
	"errors"
	"io"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch-consul/oauthlogin"
	"github.com/greenpau/go-authcrunch-consul/oauthlogin/parser"

	"github.com/greenpau/caddy-security-consul/internal/caddyfileutil"
	"github.com/greenpau/caddy-security-consul/internal/consulstorage"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

// ConsulOAuthLoginStore borrows the configured client. The app owns each
// returned transaction handle, and Caddy owns its shared client.
type ConsulOAuthLoginStore struct {
	oauthlogin.Config
	binding *consulkv.Binding
	address string
}

func init() { caddy.RegisterModule(ConsulOAuthLoginStore{}) }

// CaddyModule registers the Consul OAuth login storage module.
func (ConsulOAuthLoginStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "security.oauth_login_stores.consul", New: func() caddy.Module { return new(ConsulOAuthLoginStore) }}
}

// Validate checks literal configuration without Consul I/O.
func (m *ConsulOAuthLoginStore) Validate() error {
	if m == nil {
		return errors.New("invalid Consul OAuth login storage configuration")
	}
	return m.Config.Validate()
}

// Provision captures Caddy-owned storage without opening a runtime handle.
func (m *ConsulOAuthLoginStore) Provision(ctx caddy.Context) error {
	binding, address, err := consulstorage.Bind(ctx)
	m.binding, m.address = binding, address
	return err
}

type factory struct {
	backend    *oauthlogin.Factory
	descriptor plugin.OAuthLoginStoreConfig
}

// PrepareOAuthLoginStore freezes immutable factory inputs.
func (m *ConsulOAuthLoginStore) PrepareOAuthLoginStore() (plugin.OAuthLoginStoreFactory, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.binding == nil {
		return nil, errors.New("Consul OAuth login storage has not been provisioned")
	}
	backend, err := oauthlogin.Prepare(&m.Config, m.binding, m.address)
	if err != nil {
		return nil, err
	}
	descriptor := plugin.OAuthLoginStoreConfig{Name: m.Name, Driver: "consul", ConfigHash: backend.ConfigHash()}
	return &factory{backend: backend, descriptor: descriptor}, nil
}

func (f *factory) OAuthLoginStoreConfig() (plugin.OAuthLoginStoreConfig, error) {
	return f.descriptor, nil
}

func (f *factory) NewOAuthLoginStore(ctx context.Context) (plugin.OAuthLoginStore, error) {
	backend, err := f.backend.New(ctx)
	if err != nil {
		return nil, err
	}
	return &store{Store: backend, descriptor: f.descriptor}, nil
}

type store struct {
	*oauthlogin.Store
	descriptor plugin.OAuthLoginStoreConfig
}

func (s *store) OAuthLoginStoreConfig() (plugin.OAuthLoginStoreConfig, error) {
	if _, err := s.Store.ConfigHash(); err != nil {
		return plugin.OAuthLoginStoreConfig{}, err
	}
	return s.descriptor, nil
}

// UnmarshalCaddyfile parses a named Consul OAuth login store declaration.
func (m *ConsulOAuthLoginStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	name, body, err := caddyfileutil.Parse(d, "Consul OAuth login storage")
	if err != nil {
		return err
	}
	config, err := parser.Parse(name, body)
	if err != nil {
		return d.Errf("%v", err)
	}
	*m = ConsulOAuthLoginStore{Config: *config}
	return nil
}

var (
	_ caddy.Module                        = (*ConsulOAuthLoginStore)(nil)
	_ caddy.Provisioner                   = (*ConsulOAuthLoginStore)(nil)
	_ caddy.Validator                     = (*ConsulOAuthLoginStore)(nil)
	_ caddyfile.Unmarshaler               = (*ConsulOAuthLoginStore)(nil)
	_ plugin.OAuthLoginStoreBackendModule = (*ConsulOAuthLoginStore)(nil)
	_ plugin.OAuthLoginStoreFactory       = (*factory)(nil)
	_ plugin.OAuthLoginStore              = (*store)(nil)
	_ io.Closer                           = (*store)(nil)
)
