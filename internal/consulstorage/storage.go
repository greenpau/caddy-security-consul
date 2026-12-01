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

// Package consulstorage adapts Caddy-owned Consul client resources.
package consulstorage

import (
	"errors"

	"github.com/caddyserver/caddy/v2"
	"github.com/greenpau/go-authcrunch-consul/consulkv"
	storageconsul "github.com/pteich/caddy-tlsconsul"
)

// Bind snapshots the global Consul namespace and key, and borrows its client.
// The address is used only by the OAuth factory's configuration digest.
func Bind(ctx caddy.Context) (*consulkv.Binding, string, error) {
	storage, ok := ctx.Storage().(*storageconsul.ConsulStorage)
	if !ok || storage == nil {
		return nil, "", errors.New("Consul backend requires configured pteich/caddy-tlsconsul storage")
	}
	binding, err := consulkv.NewBinding(storage.ConsulClient, storage.Prefix, storage.AESKey)
	if err != nil {
		return nil, "", err
	}
	return binding, storage.Address, nil
}
