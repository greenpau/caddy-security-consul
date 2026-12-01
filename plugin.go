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

// Package consul registers the AuthCrunch Consul integrations for Caddy.
package consul

import (
	_ "github.com/greenpau/caddy-security-consul/plugins/credential-authenticators-consul"
	_ "github.com/greenpau/caddy-security-consul/plugins/identity-providers-consul"
	_ "github.com/greenpau/caddy-security-consul/plugins/identity-stores-consul"
	_ "github.com/greenpau/caddy-security-consul/plugins/oauth-login-storage-consul"
	_ "github.com/greenpau/caddy-security-consul/plugins/secrets-consul"
	_ "github.com/greenpau/caddy-security-consul/plugins/session-and-refresh-storage-consul"
)
