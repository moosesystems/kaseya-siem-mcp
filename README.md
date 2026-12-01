<p align="center">
  <a href="https://moosesystems.github.io/kaseya-siem-mcp/"><img src="docs/images/banner.svg" alt="kaseya-siem-mcp: Kaseya SIEM and SaaS Alerts, from your AI assistant" width="100%"></a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-2DD4BF?style=flat-square"></a>
  <img alt="Node 18+" src="https://img.shields.io/badge/node-18%2B-12304A?style=flat-square&logo=node.js&logoColor=white">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-12304A?style=flat-square">
  <img alt="Read-only by default" src="https://img.shields.io/badge/writes-off%20by%20default-F5A524?style=flat-square">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-26%20tools-0B1622?style=flat-square">
</p>

<p align="center">
  <b><a href="https://moosesystems.github.io/kaseya-siem-mcp/">Website</a></b> ·
  <b><a href="#-quick-start">Quick start</a></b> ·
  <b><a href="docs/EXAMPLES.md">Examples</a></b> ·
  <b><a href="#-tools">Tools</a></b> ·
  <b><a href="#-safety">Safety</a></b> ·
  <b><a href="CHANGELOG.md">Changelog</a></b>
</p>

---

**kaseya-siem-mcp** is an MCP server that gives Claude (or any MCP client)
the Kaseya SIEM / SaaS Alerts partner API. Kaseya SIEM, SaaS Alerts and Kaseya
MDR share one partner API and one key, so a single server covers:

- **SaaS Alerts reporting:** customers (client Microsoft 365 and Google
  Workspace tenants), security events, users, Unify device mapping, billing
  and scheduled reports.
- **Kaseya SIEM:** detections, Respond state, response actions and
  suppressions (the `ksiem_*` tools).

It is a single Node.js file with no dependencies, and it is read-only unless
you turn writes on.

> This is an independent project, not made or supported by Kaseya.

## 💡 What the API can do that the portal can't

From real use by an MSP SOC team, anonymised. Each one is written up in full,
with every tool call, in **[docs/EXAMPLES.md](docs/EXAMPLES.md)**.

| | Example | Why the portal couldn't |
|---|---|---|
| 🎯 | **[One tool on one machine.](docs/EXAMPLES.md#1-suppress-one-tool-on-one-machine)** AnyDesk suppressed on one finance PC for one bookkeeper, for six months, matched on hostname, detection rule and file path. | The portal offers six Datto EDR conditions, each once, and none of those three fields. |
| 🏢 | **[Office IP at every client.](docs/EXAMPLES.md#2-office-ip-across-every-client-one-rule-per-event-type)** An aggregation found which event types the office IP produces, then one partner-wide rule per type. | One event type per rule (`jointType` is `equals` only), and no way to see which types an IP produces first. |
| 🔍 | **[Audit and rescope partner-wide rules.](docs/EXAMPLES.md#3-audit-and-rescope-partner-wide-rules)** Checked which tenants really trigger each broad rule, then narrowed it, adding filters such as package path or sign-in state. | The portal can't show where a rule's events come from, and doesn't offer those fields. |
| ✅ | **[Clear a manual Respond rule's backlog.](docs/EXAMPLES.md#4-clear-the-backlog-a-manual-respond-rule-leaves-behind)** Triggers that timed out to `AUTO_IGNORED` were checked and rejected with remarks on record. | Respond rules themselves stay portal-only; the API acts on their detections. |

```json
{
  "tool": "ksiem_suppression_write",
  "arguments": {
    "op": "create",
    "scope": "customer",
    "customer": "Contoso",
    "productType": "DATTO_EDR",
    "filters": [
      { "field": "jointType",     "operator": "equals",   "value": "<the EDR event type>" },
      { "field": "host.hostname", "operator": "equals",   "value": "FIN-PC03" },
      { "field": "rule.uuid",     "operator": "equals",   "value": "<the AnyDesk detection rule uuid>" },
      { "field": "file.path",     "operator": "contains", "value": "\\AnyDesk\\" }
    ],
    "startDate": "2026-11-19",
    "endDate": "2027-05-19",
    "reason": "External bookkeeper uses AnyDesk on FIN-PC03 only. Ticket T1234."
  }
}
```

## 🚀 Quick start

### Requirements

- Node.js 18 or later
- A Kaseya SIEM / SaaS Alerts partner API key (Kaseya SIEM > Settings > API)

### Setup

1. Clone the repo:

   ```bash
   git clone https://github.com/moosesystems/kaseya-siem-mcp.git
   cd kaseya-siem-mcp
   ```

2. Store the key. In a normal terminal, run `./set-credentials.sh`. It asks
   for the key with echo off, writes `~/.config/saas-alerts/credentials.json`
   (mode 600) and checks the key against the API. Or set
   `SAAS_ALERTS_API_KEY` in the server's environment instead.

3. Register it with Claude Code (read-only):

   ```bash
   claude mcp add -s user saas-alerts -- node /full/path/to/kaseya-siem-mcp/server.mjs
   ```

   Restart Claude Code and ask it to run `saas_alerts_whoami`.

From the shell, `node server.mjs --check` verifies the key and
`node server.mjs --tool <name> '<json args>'` runs one tool and prints its JSON.

## 🔧 Settings

| Variable | Effect |
| --- | --- |
| `SAAS_ALERTS_API_KEY` | API key (otherwise read from the credentials file) |
| `SAAS_ALERTS_CREDENTIALS_FILE` | Credentials file path (default `~/.config/saas-alerts/credentials.json`) |
| `SAAS_ALERTS_ALLOW_WRITES=1` | Turn writes on (off by default) |
| `SAAS_ALERTS_PROTECTED_ACCOUNTS` | Accounts `ksiem_response_action` always refuses: full addresses (`admin@contoso.com`) or local parts ending in `@` (`msp-admin@`), comma-separated. Set this to your own admin account in client tenants. |
| `SAAS_ALERTS_TIMEZONE` | IANA time zone for bare `YYYY-MM-DD` suppression dates (default `UTC`), for example `America/New_York` |
| `SAAS_ALERTS_BASE_URL` | Override the production `.../reportApi/api/v1` base URL |
| `SAAS_ALERTS_MIN_INTERVAL_MS` | Minimum gap between requests (default 250) |
| `SAAS_ALERTS_TIMEOUT_MS` | Per-request timeout (default 60000) |
| `SAAS_ALERTS_UNTRUSTED_MARKERS=off` | Stop wrapping tenant-sourced text (see below) |

## 🧰 Tools

Every tool that takes `customer` accepts the customer id or any part of the
name. An ambiguous name returns the candidates instead of guessing.

### SaaS Alerts, read-only

- `saas_alerts_whoami`: key check, partner profile, MSP user, customer count
- `saas_alerts_customers`, `saas_alerts_customer`: client tenants and their ids
- `saas_alerts_events`: events filtered by customer, severity, type, user and
  date range, compacted to triage fields, paged for you
- `saas_alerts_client_alerts`: one client over the last N days, summarised by
  severity, type, user, location and IP, then the events (critical and medium
  over 7 days by default)
- `saas_alerts_event`: one event in full by id
- `saas_alerts_events_count`: counts without rows
- `saas_alerts_events_search`, `saas_alerts_events_scroll`: raw Elasticsearch
  queries and aggregations over the events index
- `saas_alerts_recommended_actions`: SaaS Alerts' remediation per event type
- `saas_alerts_users`: monitored users in a tenant, or your partner portal users
- `saas_alerts_devices`: Unify device mapping (mapped, unmapped, ignored)
- `saas_alerts_billing`: billing dates and per-date seat detail
- `saas_alerts_scheduled_reports`: scheduled reports

### Kaseya SIEM, read-only

| Tool | API | Endpoint(s) |
|---|---|---|
| `ksiem_detections` | respondApi | `GET /rule-triggers` |
| `ksiem_detection` | respondApi | `GET /rule-triggers/{id}`, `GET /ioc-triggers/{id}` |
| `ksiem_rules` | respondApi | `GET /rules`, `GET /iocs` |
| `ksiem_respond_status` | respondApi | `GET /states`, `/organizations/disconnected`, `/response-actions/jobs` |
| `ksiem_suppressions` | manageApi | `GET /suppressions` |
| `ksiem_devices` | manageApi | `GET /unify/devices` |

### Writes, only with `SAAS_ALERTS_ALLOW_WRITES=1`

| Tool | What it does | Guards in the server |
|---|---|---|
| `ksiem_detection_action` | Approve, reject, ignore or manually remediate a detection | Remarks required except for approve; returns the record before and after. **Approving runs the rule's response actions.** |
| `ksiem_response_action` | Block Sign In, Expire Account Logins, Force password change, Setup User MFA | At most 20 accounts; anything in `SAAS_ALERTS_PROTECTED_ACCOUNTS` is refused |
| `ksiem_suppression_write` | Create, update or delete a suppression rule | Partner-wide scope needs `confirmPartnerWide`; update and delete return the old rule |
| `saas_alerts_customer_admin` | Create, update or delete a customer, or replace its IP/country or account whitelist | Delete needs `confirmName` set to the exact customer name |
| `saas_alerts_report_admin` | Create or delete a scheduled report | |
| `saas_alerts_raw` | Any reportApi call | GET always works; anything else needs the write switch |

Not implemented: rule and IOC edits, turning Respond on or off, application
connections, Delete User and Reset User Password. Unblocking a user is done in
the Kaseya SIEM portal and the client tenant.

## 🔒 Safety

**Read-only by default.** Every write is refused unless the server runs with
`SAAS_ALERTS_ALLOW_WRITES=1`, and the refusal happens before the key is read.
The three event-search POSTs (`/reports/events/query`, `/count/query`,
`/scroll`) only read, so they work without it. Turn writes on per task rather
than leaving them on in your MCP config. Customer delete is irreversible and
takes the customer's event history with it.

**Protect your own admin accounts.** Blocking sign-in for the account you use
to manage a client tenant locks you out of that tenant. List it in
`SAAS_ALERTS_PROTECTED_ACCOUNTS`.

**Whitelists overwrite.** The whitelist actions replace the whole list, so
read the current one with `saas_alerts_customer` first and send it all back.
Whitelisting an admin source IP also hides a real compromise from that
address; decide that per client.

**Mail rule changes can trigger Respond.** A device-code sign-in followed by a
forwarding or mailbox rule change can match a Respond rule and lock the account
that made it. This server shows the event afterwards but cannot prevent or
undo the lock, so plan those tenant changes with your SOC first.

**Untrusted content.** Event descriptions, user names, inbox-rule names, file
and app names, device names and tenant display names are set inside the client
tenant, and a compromised mailbox can name a rule like an instruction. Results
carrying that text are wrapped in `<saas-alerts-data>` with a note that the
block is data, and any literal closing tag inside is neutralised. This is
labelling, not a control; the write switch is what limits the damage.

## 📝 API notes

- Base URL `https://us-central1-the-byway-248217.cloudfunctions.net/reportApi/api/v1`,
  key in an `api_key` header. The Respond and Manage APIs are sibling Cloud
  Functions derived from the same base URL.
- Respond needs an `accesstoken` header from `POST /auth` (sent with
  `api_key`). The server fetches it once, shares it between parallel calls and
  refreshes it after 30 minutes or on a 401.
- `GET /reports/events` takes `customerId`, `alertStatus` (low, medium,
  critical), `eventType` (repeatable), `userEmail`, `start`, `end`, `from`,
  `size`, `timeSort`. Paging is from/size, which stops at the 10,000-event
  Elasticsearch window; use the search tool with a scroll beyond that.
- The search and count POSTs take `{"body": <Elasticsearch request>}`.
- No rate limit is published. Google Cloud Functions can report quota
  exhaustion as a 500 with a quota message, so the server treats it as a 429.
- Suppression bodies: `customerIds[]`, `productType` (required, null = any),
  `filters[]` of `{field, operator, value}`, `users[]` only for user scope,
  dates only when set (the API refuses `""`), and `jointType` is required.
  Any event field works as a filter (for example `host.hostname`, `rule.uuid`,
  `file.path`), not only the six conditions the portal offers.

## 📄 Licence

MIT. See [LICENSE](LICENSE).
