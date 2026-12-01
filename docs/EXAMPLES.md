# Examples: what the API can do that the portal can't

These come from real use of this server by an MSP SOC team. Customer names,
hostnames, users, IPs and rule ids are replaced with example values. Each
example shows the plain-language request to the AI assistant, the tool call it
made, and why the Kaseya SIEM portal could not do the same job.

All writes here ran with `SAAS_ALERTS_ALLOW_WRITES=1`, were confirmed by a
person before they were sent, and were read back afterwards with
`ksiem_suppressions`.

- [1. Suppress one tool on one machine](#1-suppress-one-tool-on-one-machine)
- [2. Office IP across every client, one rule per event type](#2-office-ip-across-every-client-one-rule-per-event-type)
- [3. Audit and rescope partner-wide rules](#3-audit-and-rescope-partner-wide-rules)
- [4. Clear the backlog a manual Respond rule leaves behind](#4-clear-the-backlog-a-manual-respond-rule-leaves-behind)
- [What still needs the portal](#what-still-needs-the-portal)

---

## 1. Suppress one tool on one machine

**The situation.** A client's external bookkeeper connects to one finance PC
with AnyDesk. Datto EDR flagged every session as a remote access tool, and
each one opened a ticket. The SOC wanted AnyDesk suppressed on that one PC
only, so AnyDesk anywhere else at the client would still alert.

**Why the portal couldn't do it.** For Datto EDR the portal offers six
conditions (event type, additional description, country, IP, user agent,
Unify status), and each can be used once. None of them is the hostname, the
detection rule or the file path. The closest portal rule would have hidden
AnyDesk across the whole client.

**What the API accepts.** Any field on the event. We matched on four:

> "Suppress the AnyDesk detection on FIN-PC03 at Contoso for six months.
> Reason: bookkeeper remote access, ticket T1234."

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
    "rules": { "showInAnalysis": true, "createPSATicket": false, "processInRespond": false, "processInIOC": false, "processOAL": true },
    "startDate": "2026-11-19",
    "endDate": "2027-05-19",
    "reason": "External bookkeeper uses AnyDesk on FIN-PC03 only. Ticket T1234. Review at expiry."
  }
}
```

The event type, rule uuid and path were copied from a real detection first
(with `saas_alerts_events_search`), so the rule matches what EDR actually sends.

**It took three tries,** because the Manage API's write format is not
published and differs from what `GET /suppressions` returns. Each 422 said
what to change, and the server now builds the body correctly:

| Sent | API said | Fix in the server |
|---|---|---|
| `customerId`, `filters` as an object, no `productType` | `"customerIds" is required. "productType" is required. "filters" must be an array.` | `customerIds: [id]`, `productType`, `filters: [{field, operator, value}]` |
| `users: []` and `startDate: ""`, exactly as `GET` returns them | `"startDate" is not allowed to be empty. "users" is not allowed.` | Send `users` only for user scope; leave out unset dates |
| `endDate` with no `startDate` | `"startDate" is required when "endDate" is provided.` | Send both (pass `startDate` yourself) |

---

## 2. Office IP across every client, one rule per event type

**The situation.** Technicians sign in to client tenants from the MSP office,
and those sign-ins raised the same alerts at every client. The SOC wanted the
office's public IP suppressed for those event types at all clients: still
visible in analysis, but no tickets.

**Why the portal didn't fit.** A rule matches one event type. Our first try
was a single rule with `jointType` `contains` `"."` to match every type, and
the API refused it with a 422: `jointType` only accepts `equals`. So "every
event type from this IP" can't be one rule. In the portal that meant building the
same partner-wide rule by hand once per event type, without an easy way to see
which event types the IP produces.

**What we did.** First, found the event types the office IP actually produces,
with an Elasticsearch aggregation over the last 30 days:

```json
{
  "tool": "saas_alerts_events_search",
  "arguments": {
    "search": {
      "size": 0,
      "query": { "bool": { "filter": [
        { "term":  { "ip": "203.0.113.10" } },
        { "range": { "time": { "gte": "now-30d" } } }
      ] } },
      "aggs": { "types": { "terms": { "field": "jointType", "size": 50 } } }
    }
  }
}
```

Then created one partner-wide rule for each event type it returned
(`login.success`, `login.failure` and two more, in our case):

```json
{
  "tool": "ksiem_suppression_write",
  "arguments": {
    "op": "create",
    "scope": "partner",
    "confirmPartnerWide": true,
    "productType": "MS",
    "filters": [
      { "field": "jointType", "operator": "equals", "value": "login.success" },
      { "field": "ip",        "operator": "equals", "value": "203.0.113.10" }
    ],
    "rules": { "showInAnalysis": true, "createPSATicket": false, "processInRespond": false, "processInIOC": false, "processOAL": false },
    "reason": "MSP office egress IP. Technician admin activity. Review quarterly."
  }
}
```

Partner-wide rules hide events at every client, so the server refuses
`scope: "partner"` unless `confirmPartnerWide` is set.

---

## 3. Audit and rescope partner-wide rules

**The situation.** Some suppressions had been created partner-wide when they
were only meant for the MSP's own machines. A partner-wide rule hides matching
events at every client, so a rule wider than it needs to be is a blind spot.

**Why the portal didn't fit.** The portal lists rules, but it can't tell you
which tenants a rule's events actually come from. Answering that means
querying the events index.

**What we did.**

1. Listed the broad rules:

   ```json
   { "tool": "ksiem_suppressions", "arguments": { "broad_only": true } }
   ```

2. For each one, aggregated its matching events by customer to see who really
   triggers it (aggregate on `customer.id`, not `customer.name`):

   ```json
   {
     "tool": "saas_alerts_events_search",
     "arguments": {
       "search": {
         "size": 0,
         "query": { "bool": { "filter": [
           { "term":  { "jointType": "<the rule's event type>" } },
           { "range": { "time": { "gte": "now-90d" } } }
         ] } },
         "aggs": { "customers": { "terms": { "field": "customer.id", "size": 100 } } }
       }
     }
   }
   ```

3. Narrowed each rule to where it belongs, and tightened its filters while we
   were there. An update returns the rule as it was, so the old version is on
   record.

   A partner-wide "suppress Wireshark" rule only ever fired on our own
   engineers' machines. It became a rule for our own tenant that matches one
   package at one install path:

   ```json
   {
     "tool": "ksiem_suppression_write",
     "arguments": {
       "op": "update",
       "id": "<rule id>",
       "scope": "customer",
       "customer": "Fabrikam IT (our own tenant)",
       "filters": [
         { "field": "jointType",    "operator": "equals", "value": "endpoint.ttp.event" },
         { "field": "package.name", "operator": "equals", "value": "Wireshark 4.4.2 x64" },
         { "field": "package.path", "operator": "equals", "value": "C:\\Program Files\\Wireshark" }
       ],
       "reason": "Rescoped from partner-wide: 90 days of hits all came from our own machines."
     }
   }
   ```

   A partner-wide rule for sign-ins from one province only applied to one
   client with staff there. It became a rule for that client, limited to the
   "outside own location" event and matching the sign-in log's state field,
   which the portal does not offer:

   ```json
   {
     "tool": "ksiem_suppression_write",
     "arguments": {
       "op": "update",
       "id": "<rule id>",
       "scope": "customer",
       "customer": "Contoso",
       "filters": [
         { "field": "jointType",                     "operator": "equals",   "value": "outside.own.location" },
         { "field": "ms.signinlogs.location.state",  "operator": "contains", "value": "Ontario" }
       ],
       "reason": "Rescoped from partner-wide: Contoso has staff in Ontario; no other client does."
     }
   }
   ```

One limit we hit: rules migrated from an older product with no `jointType`
filter can't be updated through the API, because it requires an event type.
Those were rescoped in the portal.

---

## 4. Clear the backlog a manual Respond rule leaves behind

Respond rules themselves can't be created or edited through the partner API.
This server only reads them (`ksiem_rules`) and acts on their detections.

**The situation.** A Respond rule for "MFA disabled by user" was set to manual
approval. Technicians worked the matching PSA ticket instead of the Respond
console, so every trigger timed out to `AUTO_IGNORED` after about 45 minutes.
That reads like "reviewed and safe" when it means "nobody clicked". Most were
phone replacements.

**What we did.** Pulled the timed-out triggers, checked each user's MFA methods
and the ticket, and closed the confirmed ones with a reason on record:

```json
{ "tool": "ksiem_detections", "arguments": { "status": ["AUTO_IGNORED"], "days": 30 } }
```

```json
{
  "tool": "ksiem_detection_action",
  "arguments": {
    "id": "<rule trigger id>",
    "action": "reject",
    "remarks": "Phone replacement confirmed with the user; new authenticator registered. Ticket T5678."
  }
}
```

`reject`, `ignore` and `manually-remediate` need remarks, and the server
returns the trigger before and after so the change is easy to check.
**Approve is different:** it runs the rule's response actions (for example,
block sign-in), so treat it like running the action yourself.

---

## What still needs the portal

- Creating, editing or deleting Respond rules and IOCs
- Turning Respond on or off for a customer
- Connecting applications (Microsoft 365, Google Workspace)
- Unblocking a user, Delete User, Reset User Password
- Updating migrated suppressions that have no `jointType` filter
- Clearing the end date on an existing suppression (the API refuses `""`, and
  we haven't found the supported way)
