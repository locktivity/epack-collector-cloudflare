epack-collector-cloudflare collects evidence of how a Cloudflare account is secured: who can sign in to it and with what, how Zero Trust Access protects the applications behind it, how each zone's traffic is encrypted and filtered, where its logs and alerts go, and what it holds.

## What it collects

Everything comes from Cloudflare's API at `api.cloudflare.com`, read with one API token. Every call is a read.

**Who can sign in to the account**

- **The account**: its name, and whether every member must use two-factor authentication. A name that holds an email address is written only at the `internal` level.
- **Members**: each member's roles, whether they are an admin or a Super Administrator, whether their access is limited to chosen zones or resources, whether two-factor authentication is on, and whether they sign in through SSO. Invitations nobody has accepted are counted apart.
- **Dashboard SSO**: each SSO connector, its email domain, and whether Cloudflare has verified the domain.
- **Account API tokens**: each token the account owns, with its status, when it was issued, expires and was last used, whether it works only from chosen addresses, and whether any of its permission groups can change something.
- **Audit-log events** over the last 90 days, or the window you set: member role changes, members added and removed, token changes, revoked Access sessions, the share of changes made by hand in the dashboard, and whether anyone used a Global API Key.

**Zero Trust**

- **The organization**: default session lengths, whether Access asks for a second factor on every application, the second factors it accepts, whether requests to hostnames with no application are refused, whether the dashboard is read-only, and when an unused seat is released.
- **Identity providers**: their kinds, whether one-time PIN sign-in is on, and which external providers use SCIM and remove a user's sessions when the provider removes the user.
- **Access applications, policies and groups**: for each application, whether everyone who gets in has used a second factor, whether a bypass policy lets requests through with no sign-in, whether an allow policy admits anyone who can sign in, which identity providers it accepts, its session length, and whether it needs an approver. For each Access group, whether it picks people by a group at an identity provider.
- **Seats, service tokens and requests for temporary access**: who holds a seat and who has not signed in for 90 days, service tokens with no expiry or no recent use, and what approvers decided in the audit-log window.
- **Tunnels and infrastructure targets**: each Cloudflare Tunnel, whether Cloudflare holds its configuration, and whether each public hostname on it is forwarded only with a valid Access token. Also the hosts registered as infrastructure targets.

**Zones**

For each zone Cloudflare serves, the collector reads the SSL mode, the minimum TLS version, the HSTS setting, Always Use HTTPS, TLS 1.3, the DNSSEC status, and four firewall entry points: whether a managed ruleset is deployed, how many custom rules and rate limiting rules are enabled, and whether the HTTP DDoS ruleset is overridden to something weaker. A zone that is not active is listed with its status, and its settings are not read.

The values over zones count the zones the token can read, so give the token every zone of the account.

**Logging, alerting and inventory**

- **Logpush**: the jobs on the account and on each zone, the datasets the enabled ones export, and whether the account's audit log is exported. Listing them needs an optional permission (see [configuration.md](configuration.md#permission-groups)).
- **R2 buckets**: each bucket, and whether it has an enabled lock rule that keeps its objects from being deleted early.
- **Notification policies**: the kinds of alert the enabled policies send, and whether they go to email, a webhook or PagerDuty.
- **DNS records** on the active zones, and the share of proxiable records that go through Cloudflare.
- **Workers scripts, KV namespaces and D1 databases**, listed by name.

**Scanning**

- **Security Insights**: the findings Cloudflare's scanner has raised and nobody has archived. The collector reports whether any is open, whether an open one is rated critical, how old the oldest is, and each finding's check, kind, severity and status. A finding is open while the last scan still finds it. The account's list leaves out some findings about a zone, so the collector reads each zone's list too and counts a finding in both once.
- **Client-side security**: whether script monitoring is on for each zone, and how many scripts it has seen.
- **API Shield**: how many API endpoints each zone has saved to Endpoint Management.

## Not Collected

Cloudflare offers the following through its API, and the collector does not read them.

- **Gateway, devices and data loss prevention.** Zero Trust Gateway policies, enrolled devices and device posture, Data Loss Prevention, SaaS scanning and user risk scores. Of Zero Trust, the collector reads the organization's settings, identity providers, Access applications, policies and groups, seats, service tokens, requests for temporary access, tunnels and infrastructure targets.
- **Firewall rules deployed for the whole account.** Rulesets deployed at the account level, which can run managed rules on every zone at once, and every kind of firewall rule besides managed rules, custom rules, rate limiting and HTTP DDoS overrides on each zone. A zone that only an account-level ruleset protects reads as having no managed ruleset.
- **Certificates.** Edge, custom and client certificates, Authenticated Origin Pulls and custom hostnames. The collector reads five TLS settings on each zone: the SSL mode, the minimum TLS version, HSTS, Always Use HTTPS and TLS 1.3.
- **API tokens that members own.** The API tokens each member owns, and whether a member has a Global API Key. Cloudflare shows these only to the member. The collector reads the tokens the account owns, and reports whether anyone used a Global API Key in the audit-log window.
- **Public buckets and developer platform settings.** Whether an R2 bucket is public, its CORS and lifecycle rules, and each Worker's settings, bindings and routes. The collector lists Workers scripts, R2 buckets, KV namespaces and D1 databases, and reads each bucket's lock rules.
- **Email security and other products.** Email Security, network services such as Magic Transit, load balancing, AI Gateway and Cloudflare Registrar.

The coverage reference lists what the collector reads of the Cloudflare API, and everything else the API offers with why it is left out, checked against Cloudflare's published API description: https://github.com/locktivity/epack-collector-cloudflare/blob/main/docs/coverage.md

## What it never collects

- API token values, Access service token secrets, tunnel tokens, identity provider secrets and Global API Keys.
- The destination of a Logpush job beyond its scheme, such as `s3` or `https`, since a destination can carry a credential.
- The reason a person types when asking for temporary access.
- Member, seat holder and approver names and email addresses, the addresses of infrastructure targets, the addresses audit-log events came from, the contents of DNS records, and what each Security Insights finding is about, below the `internal` level.
- The account's name, below the `internal` level, when it holds an email address. Cloudflare names a new account after its owner's address until someone renames it.
- The contents of logs, the objects in a bucket, the keys in a KV namespace and the rows of a database.

## Access posture

`artifacts/cloudflare.access-posture.json` holds the account's members, admins and API tokens in the `evidencepack/access-posture@v1` form.

- A member is someone who has accepted an invitation to the account. Pending invitations are not members.
- An admin holds Administrator or Super Administrator on the whole account. A role on chosen zones or resources does not make an admin.
- A member signs in through SSO when their email address is on a domain with an enabled SSO connector that Cloudflare has verified. Every other member is local.
- A local member's MFA is what Cloudflare's member list reports as two-factor authentication. Cloudflare does not say which method, and counts a code sent by email. It switches that on for a new user by itself, so most members read as having MFA until someone turns it off.
- MFA is required when the account enforces two-factor authentication for every member.
- A Cloudflare account has no root account, so the root values read as none.
- The credentials are the active API tokens the account owns. A token never expires when it has no expiry date. It is unused when it was never used or was last used more than 90 days before the run. It has write access when one of its permission groups has a name ending in Write. It is overdue for rotation when it was issued more than 90 days before the run.

## Values Cloudflare does not report

The access-posture file leaves out these values, each with an `unsupported` gap:

- Whether SSO is required. A connector applies to an email domain, and Cloudflare has no setting that forces every member through it.
- Whether SCIM provisions the dashboard's members. The API gives no account setting for it.
- Members from outside the organization. The member list does not mark them.
- Connected apps, since the API does not list the apps with access to the account.

The API tokens that members own, and whether a member has a Global API Key, are visible only to that member. No value counts them. The audit-log events say whether a Global API Key was used in the window.

## Values the collector does not read

These are left out with a `not_read` gap, which does not make the run partial:

- **Inactive members.** Member sign-ins are in the audit log, and the collector does not read it for them.
- **Unrestricted credentials.** Every token names its permission groups, and the collector does not yet compare them with the full list to tell a token that holds all of them.

Four more limits follow from how Cloudflare stores and lists things:

- A tunnel configured on the machine it runs on has no ingress rules for Cloudflare to return, so its hostnames are not counted.
- A zone on the Free plan has no managed ruleset entry point of its own, so it reads as having no managed ruleset deployed, though Cloudflare applies its Free Managed Ruleset to it.
- The Security Insights values cover the zones the token can read. When a zone's findings cannot be listed, the values that zone could change are left out with a gap, since it may hold an open finding or a critical one.
- Cloudflare answers a token that lacks a permission group with an empty or shorter list of tunnels, Workers scripts or findings, and no error. The collector takes such an answer as complete only from a token it can see holds the group, which means an account-owned one (see [configuration.md](configuration.md#when-a-permission-group-is-missing)). Otherwise it leaves the value out with a gap.

## Artifacts

- `artifacts/cloudflare.details.json`, described by [docs/schema/v1.0.0.json](schema/v1.0.0.json).
- `artifacts/cloudflare.access-posture.json`, described by epack's `evidencepack/access-posture@v1` schema, with the collector's methods from [docs/schema/methods.json](schema/methods.json).
- `artifacts/cloudflare.collector-result.json`, which records each value left out and why, the run's steps, and its calls.

See [levels.md](levels.md) for what each collection level adds and [examples.md](examples.md) for sample output.
