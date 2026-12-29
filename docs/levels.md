# Collection levels

The `level` config key sets how much detail the collector writes. Each level includes everything from the level below it.

| Level | What `artifacts/cloudflare.details.json` contains |
|-------|---------------------------------------------------|
| `trust` (the default) | The account's name, and flags and percentages for every part: members and admins, dashboard SSO, account API tokens, audit-log events, Zero Trust, zones, logging and alerting, DNS, and scanning. Also each SSO connector's email domain, and one row per zone with its name, status, plan, TLS settings, DNSSEC status and firewall flags. It has no IDs, counts, member or token rows, or email addresses. |
| `audit` | Adds the account's ID, the count behind each percentage, and the rows behind each count. There is a row for every member with their name, email address and roles, every account API token with its permission groups, and every counted audit-log event. Zero Trust adds rows for identity providers, Access applications with their policies, Access groups, seats with the name and email address of each holder, service tokens, requests for temporary access, tunnels with their ingress rules, and infrastructure targets. Zones add their IDs and rule counts. There are also rows for Logpush jobs, notification policies, R2 buckets, DNS records, Workers scripts, KV namespaces and D1 databases, and for every Security Insights finding with its check, kind, severity and status. The people who request and approve temporary access, create tokens, or make the changes in the audit log are not named. An audit-log event about a member can have the member's ID, which is also in the member's row. |
| `internal` | Adds the email addresses of the people who request and approve temporary access and who created each token, and the email address and IP address of each audit-log event. It also adds the addresses of infrastructure targets, the email addresses and webhook names notification policies send to, the contents of DNS records, each Security Insights finding's ID and subject, which can name a person or an address, and the account's name when it contains an email address. |

The level the collector ran at is `run.level` in `artifacts/cloudflare.collector-result.json`.

`artifacts/cloudflare.access-posture.json` has its flags and percentages at every level. Its counts are added at the `audit` level.

The collector makes the same API calls at every level, with one exception. Below `audit` it does not list Workers scripts, KV namespaces, D1 databases, infrastructure targets or requests for temporary access, because nothing from them is written at `trust`.
