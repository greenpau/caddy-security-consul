# Repository Guidelines

This module owns Caddy module registration, Caddyfile and native JSON
configuration, runtime factories, and assembled Caddy tests. Backend
configuration and persistent Consul formats belong to the Go Consul module.

Use [consul-companion](.codex/skills/consul-companion/SKILL.md) to maintain Consul adapter registration, configuration, borrowed storage, and Caddy acceptance tests.
Use [skill-authoring](.codex/skills/skill-authoring/SKILL.md) to create, route, or validate local skills.
Use [source-code-management](.codex/skills/source-code-management/SKILL.md) to prepare commit messages.

Use the [Caddy host integration guidance](https://github.com/greenpau/caddy-security/blob/v1.8.0/.codex/skills/coding-directives/references/host-plugins.md) to design host wiring and validate module ownership.
Use the [AuthCrunch plugin-development skill](https://github.com/greenpau/go-authcrunch/blob/v1.7.1/.codex/skills/plugin-development/SKILL.md) to verify core backend contracts.
Resolve source-relative links in the copied skills against that AuthCrunch revision.
Use [DEVELOPER.md](DEVELOPER.md) for testing and release procedures and
[USER_GUIDE.md](USER_GUIDE.md) for installation and configuration.
