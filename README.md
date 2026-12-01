# Caddy Security plugins for Consul

Link the Consul companion into Caddy Security to use Consul KV for API keys,
password accounts, application-issued tickets, pending upstream OAuth logins,
managed refresh tokens, and configuration secrets. The modules share the
client and encryption key from the configured Caddy Consul storage.

- [User guide](USER_GUIDE.md) for building Caddy, migrating, and configuring Consul.
- [Developer guide](DEVELOPER.md) for tests, coverage, and releases.
- [Go backends](https://github.com/greenpau/go-authcrunch-consul) for non-Caddy hosts.

Submit issues in the [Caddy Security issue tracker](https://github.com/greenpau/caddy-security/issues).
