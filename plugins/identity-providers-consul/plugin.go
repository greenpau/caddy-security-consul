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

// Package consul adapts a Consul single-use ticket provider to Caddy.
package consul

import (
	"context"
	"github.com/greenpau/go-authcrunch/pkg/idp"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	"github.com/greenpau/go-authcrunch-consul/ticket"
	"github.com/greenpau/go-authcrunch-consul/ticket/parser"

	"github.com/greenpau/caddy-security-consul/internal/caddyfileutil"
	"github.com/greenpau/caddy-security-consul/internal/consulstorage"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

// ConsulTicketIdentityProvider declares a named Consul single-use ticket provider.
type ConsulTicketIdentityProvider struct {
	ticket.Config
	binding         *consulkv.Binding
	prepared        *ticket.Config
	preparedBinding *consulkv.Binding
}

func init() { caddy.RegisterModule(ConsulTicketIdentityProvider{}) }

// CaddyModule registers the Consul single-use ticket provider module.
func (ConsulTicketIdentityProvider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "security.identity_providers.consul", New: func() caddy.Module { return new(ConsulTicketIdentityProvider) }}
}

// Validate checks literal configuration without Consul I/O.
func (m *ConsulTicketIdentityProvider) Validate() error {
	if m == nil {
		return consulkv.ErrInvalid
	}
	return m.Config.Validate()
}

// Provision captures Caddy-owned storage without opening a runtime handle.
func (m *ConsulTicketIdentityProvider) Provision(ctx caddy.Context) error {
	binding, _, err := consulstorage.Bind(ctx)
	m.binding = binding
	return err
}

// IdentityProviderConfig freezes normalized configuration for the descriptor and runtime.
func (m *ConsulTicketIdentityProvider) IdentityProviderConfig() (*idp.ExternalIdentityProviderConfig, error) {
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

// NewIdentityProvider transfers a new runtime handle to the app.
func (m *ConsulTicketIdentityProvider) NewIdentityProvider(ctx context.Context) (idp.IdentityProvider, error) {
	if m == nil || m.prepared == nil {
		return nil, consulkv.ErrUnavailable
	}
	backend, err := ticket.New(ctx, m.prepared, m.preparedBinding)
	if err != nil {
		return nil, err
	}
	return backend, nil
}

// AttachmentStoreName returns the explicit root-owned local store selector.
func (m *ConsulTicketIdentityProvider) AttachmentStoreName() (string, error) {
	if m == nil {
		return "", consulkv.ErrInvalid
	}
	config, err := m.Config.Normalize()
	if err != nil || config.Attachment == nil {
		return "", err
	}
	return config.Attachment.LocalIdentityStore, nil
}

// SupportsLocalIdentityAttachment opts into host-owned local identity binding.
func (*ConsulTicketIdentityProvider) SupportsLocalIdentityAttachment() bool { return true }

// UnmarshalCaddyfile parses a named Consul single-use ticket provider declaration.
func (m *ConsulTicketIdentityProvider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	name, body, err := caddyfileutil.Parse(d, "Consul backend")
	if err != nil {
		return err
	}
	config, err := parser.Parse(name, body)
	if err != nil {
		return d.Errf("%v", err)
	}
	*m = ConsulTicketIdentityProvider{Config: *config}
	return nil
}

var (
	_ caddy.Module                         = (*ConsulTicketIdentityProvider)(nil)
	_ caddy.Provisioner                    = (*ConsulTicketIdentityProvider)(nil)
	_ caddy.Validator                      = (*ConsulTicketIdentityProvider)(nil)
	_ caddyfile.Unmarshaler                = (*ConsulTicketIdentityProvider)(nil)
	_ plugin.IdentityProviderBackendModule = (*ConsulTicketIdentityProvider)(nil)
	_ interface {
		plugin.IdentityProviderAttachmentMetadata
		SupportsLocalIdentityAttachment() bool
	} = (*ConsulTicketIdentityProvider)(nil)
)
