# Security

## Reporting a problem

Please report security issues privately through GitHub's
[private vulnerability reporting](https://github.com/moosesystems/kaseya-siem-mcp/security/advisories/new),
not in a public issue. Include the version, what you saw and how to reproduce it.

## Using this server safely

- Keep writes off unless a task needs them, and turn them on per task, not in a shared config.
- Set `SAAS_ALERTS_PROTECTED_ACCOUNTS` to the admin accounts you use in client tenants.
- Never commit your API key. `set-credentials.sh` stores it in `~/.config/saas-alerts/credentials.json` (mode 600), outside the repo.
- Event text from client tenants is attacker-controllable. The server labels it as data, but your MCP client should still treat it that way.
