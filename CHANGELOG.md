# Changelog

## 1.0.0 (2026-12-01)

First public release.

- 26 tools across the Kaseya SIEM / SaaS Alerts Report, Respond and Manage APIs.
- Read-only by default; writes need `SAAS_ALERTS_ALLOW_WRITES=1`.
- `SAAS_ALERTS_PROTECTED_ACCOUNTS` keeps response actions away from your own admin accounts.
- `SAAS_ALERTS_TIMEZONE` sets the zone for date-only suppression windows (default UTC).
- Suppression writes use the Manage API's real write format (see [docs/EXAMPLES.md](docs/EXAMPLES.md)).
