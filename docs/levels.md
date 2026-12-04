# Collection levels

The `level` config key sets how much detail the collector writes. Each level includes everything from the level below it.

| Level | What `artifacts/cloudflare.details.json` contains |
|-------|---------------------------------------------------|
| `trust` (the default) | The account's name, and flags and percentages for every part: members and admins, dashboard SSO, account API tokens, audit-log events, Zero Trust, zones, logging and alerting, DNS, and scanning. Also each SSO connector's email domain, and one row per zone with its name, status, plan, TLS settings, DNSSEC status and firewall flags. It has no IDs, counts, member or token rows, or email addresses. |
| `audit` | Adds the account's ID, the count behind each percentage, and the rows behind each count. There is a row for every member with their roles, every account API token with its permission groups, and every counted audit-log event. Zero Trust adds rows for identity providers, Access applications with their policies, Access groups, seats, service tokens, requests for temporary access, tunnels with their ingress rules, and infrastructure targets. Zones add their IDs and rule counts. There are also rows for Logpush jobs, notification policies, R2 buckets, DNS records, Workers scripts, KV namespaces and D1 databases, and for every Security Insights finding with its check, kind, severity and status. People appear by ID. |
| `internal` | Adds what identifies a person or a host. For people, that is the email addresses of members, seat holders, requesters and approvers, the names of members and seat holders, the email address that created each token, and the email address and IP address behind each audit-log event. For hosts and resources, it is the addresses of infrastructure targets, the email addresses and webhook names notification policies send to, and the contents of DNS records. It also adds each Security Insights finding's ID and subject, which can name a person or an address, and the account's name when it contains an email address. |

The level the collector ran at is `run.level` in `artifacts/cloudflare.collector-result.json`.

`artifacts/cloudflare.access-posture.json` has its flags and percentages at every level. Its counts are added at the `audit` level.

The collector makes the same API calls at every level, with one exception. Below `audit` it does not list Workers scripts, KV namespaces, D1 databases, infrastructure targets or requests for temporary access, because nothing from them is written at `trust`.
