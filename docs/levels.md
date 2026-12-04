# Collection Levels

The `level` config key sets how much detail the collector writes. The levels are cumulative: each one holds everything the level below it holds.

| Level | What `artifacts/cloudflare.details.json` holds |
|-------|------------------------------------------------|
| `trust` (the default) | The account's name, and flags and percentages for every part: members and admins, dashboard SSO, account API tokens, audit-log events, Zero Trust, zones, logging and alerting, DNS, and scanning. Also each SSO connector's email domain, and one row per zone with its name, status, plan, TLS settings, DNSSEC status and firewall flags. No IDs, counts, member or token rows, or email addresses. |
| `audit` | Adds the account's ID, the count behind each percentage, and the rows behind each count: every member with their roles, every account API token with its permission groups, every counted audit-log event, every identity provider, Access application with its policies, Access group, seat, service token and request for temporary access, every tunnel with its ingress rules, every infrastructure target, each zone's ID and rule counts, every Logpush job, notification policy, R2 bucket, DNS record, Workers script, KV namespace and D1 database, and every Security Insights finding with its check, kind, severity and status. People appear by ID. |
| `internal` | Adds what identifies a person or a host: member, seat holder, requester and approver email addresses, member and seat holder names, the email address that created each token, the email address and IP address behind each audit-log event, the addresses of infrastructure targets, the email addresses and webhook names notification policies send to, the contents of DNS records, each Security Insights finding's ID and subject, which can name a person or an address, and the account's name when it holds an email address. |

The level the collector ran at is `run.level` in `artifacts/cloudflare.collector-result.json`.

`artifacts/cloudflare.access-posture.json` holds its present flags and percentages at every level. Its counts appear from the `audit` level.

The collector makes the same calls at every level, with one exception: below `audit` it does not list Workers scripts, KV namespaces, D1 databases, infrastructure targets or the requests for temporary access, since nothing is written from them.
