# Caddy Security with Consul

The companion registers Consul backends for password accounts, login tickets,
API keys, upstream OAuth login transactions, managed refresh and secrets.
Build Caddy with the security app and this bundle:

```sh
xcaddy build v2.11.7 \
    --with github.com/greenpau/caddy-security@v1.8.0 \
    --with github.com/greenpau/caddy-security-consul@v1.1.0
```

Select compatible release versions for production builds. A Go main package can
import both modules to register the same bundle. The bundle includes
`github.com/pteich/caddy-tlsconsul`, which supplies the global Consul storage
module. Select that implementation as the provider of `caddy.storage.consul`.

## Upgrade an existing deployment

Replace the old `github.com/greenpau/caddy-security/plugins/*-consul` build
selections with the companion bundle and keep the existing module declarations.
Keep the Consul KV domain, global and backend prefixes, names, AES key,
capacities, and refresh root state. During the upgrade, preserve the storage
configuration, ACL/TLS settings, provider namespaces and ticket browser
bindings. Back up the corresponding KV subtrees and root state together.

Each declaration inside `security` explicitly selects its backend. Each one
borrows the ready client, global prefix and AES key from `storage consul`.
Configure the module's Consul access and encryption settings before declaring
security consumers. Keep the AES key in private configuration. For example:

```caddyfile
{
    storage consul {
        address {$CONSUL_ADDRESS}
        prefix caddy/example
        aes_key {$CONSUL_AES_KEY}
    }
    security {
        identity store consul accounts {
            realm staff
        }
        authentication portal staff {
            enable identity store accounts
        }
    }
}

login.example.com {
    route /auth/* {
        authenticate with staff
    }
}
```

Configure HTTPS and trust for a deployed portal. Give Caddy's Consul ACL token
read and write access to the required prefixes. The backend declarations use
literal fields after Caddy's lexical `{$ENV}` expansion. Where `prefix` is
included, give it a canonical relative path. `timeout` defaults to `3s` and
accepts `1ms` through `30s`.

| Declaration inside `security` | Caddy module ID | Native app list | Default prefix |
| --- | --- | --- | --- |
| `identity store consul NAME` | `security.identity_stores.consul` | `identity_stores` | `security/identities` |
| `credential authenticator consul NAME` | `security.credential_authenticators.consul` | `credential_authenticators` | `security/credentials` |
| `identity provider consul NAME` | `security.identity_providers.consul` | `identity_providers` | `security/tickets` |
| `oauth login store consul NAME` | `security.oauth_login_stores.consul` | `oauth_login_stores` | `security/oauth-logins` |
| `token refresh store consul NAME` | `security.refresh_stores.consul` | `refresh_stores` | `security/refresh` |
| `secrets consul NAME` | `security.secrets.consul` | `secrets_managers` | `security/secrets` |

For native JSON, set `driver` to `"consul"` in the corresponding app list and
include `name` with the existing snake_case settings.

## Password accounts

Give the identity store a `realm` and select it with `enable identity store
NAME`. The default capacity is 1000 with a permitted range of 1 through
10000. Provision accounts through the trusted
[Go identity store API](https://github.com/greenpau/go-authcrunch-consul/blob/main/USER_GUIDE.md#provision-a-password-account).

## API keys

```caddyfile
credential authenticator consul keys {
    realm staff
    capacity 1000
}
authorization policy api {
    crypto key verify {env.JWT_SHARED_KEY}
    with api key auth portal keys realm staff
    allow roles viewer
    disable auth redirect
    enable strip token
}
```

Mount `authorize with api` on the protected route. Clients send
`X-Api-Key` and `X-Auth-Realm` over TLS. Remove the API-key header from
both global diagnostics and site access logs, including every custom key
header. Configure the log filter with `request>headers>X-Api-Key delete`.
Use the [trusted Go API](https://github.com/greenpau/go-authcrunch-consul/blob/main/USER_GUIDE.md#issue-api-keys-and-login-tickets)
to issue and revoke keys. Each permission check observes current Consul state.
The default capacity is 1000 and the permitted range is 1 through 10000.

## Application-issued tickets

```caddyfile
identity provider consul tickets {
    realm application
    public_origin https://login.example.com
    issuer_url https://issuer.example.com/signin
    base_path /auth
}
```

Attach it with `enable identity provider tickets`. Align the HTTPS origin
and mount with the portal route. `capacity` defaults to 1024 and
`cookie_name` defaults to `AUTHP_PROVIDER_SESSION_ID`. Specify
`attach to local identity store NAME` to select an eligible local
attachment store. Use [trusted Go issuance](https://github.com/greenpau/go-authcrunch-consul/blob/main/USER_GUIDE.md#issue-api-keys-and-login-tickets)
to return a ticket to the browser that supplied the request ID.

## Pending OAuth login transactions

Declare `oauth login store consul shared` in `security`. In the selected
upstream OAuth provider block, add `login store shared namespace production`.
A bare declaration uses the defaults. Keep provider trust settings and
namespace identical across compatible replicas. `capacity` defaults to
1000 and accepts 1 through 1000. Route completed sessions and MFA
checkpoints according to their separate runtime owners.

## Managed refresh families

```caddyfile
state {
    directory /var/lib/authcrunch/runtime
}
token refresh store consul sessions {
    max sessions 1000
    max rotations 128
}
authentication portal staff {
    enable identity store accounts
    crypto key sign-verify {env.JWT_SHARED_KEY}
    token refresh {
        store sessions
        realms staff
        public origin https://login.example.com
        base path /auth
        max sessions 1000
        max rotations 128
    }
}
```

Add these fragments inside `security`, replacing an existing `staff`
portal declaration as appropriate. Set the limits on both the store and the
portal. Keep exclusive persistent root state for the lifetime of the deployment.
Restart the same root with its state directory to continue existing refresh
families. Each independent root has its own generation and namespace identity.

## Secrets

```caddyfile
secrets consul signing {
    record access
}
```

Provision the `access` record with the
[trusted Go secrets API](https://github.com/greenpau/go-authcrunch-consul/blob/main/USER_GUIDE.md#secrets).
Use references such as `crypto key sign-verify secrets:signing:key`.
Configure the Consul token and AES key independently of the records they unlock.
One manager reads one coherent snapshot for a configuration candidate.
Reload Caddy to adopt a new record. An unsuccessful reload leaves the
serving configuration and its snapshot active.
