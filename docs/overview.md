epack-collector-cloudflare collects evidence of how a Cloudflare account is secured. It covers who can sign in to the account and how, how Zero Trust Access protects applications, how each zone encrypts and filters traffic, where logs and alerts are sent, and what resources the account has.

## What it collects

The collector reads everything from Cloudflare's API at `api.cloudflare.com` with one API token. It only makes read requests.

### Who can sign in to the account

- The account's name, and whether two-factor authentication is required for every member. A name that contains an email address is only included at the `internal` level.
- Each member's roles, and whether the member is an admin or a Super Administrator. The collector also reports whether the member's access is limited to specific zones or resources, whether two-factor authentication is on, and whether they sign in through SSO. Invitations that have not been accepted are counted separately.
- Each dashboard SSO connector, with its email domain and whether Cloudflare has verified the domain.
- Each API token the account owns, with its status and when it was issued, expires and was last used. The collector also reports whether the token only works from specific IP addresses, and whether any of its permission groups allows changes.
- Audit-log events from the last 90 days, or the window you set. The collector counts member role changes, members added and removed, token changes, and revoked Access sessions. It also reports the share of changes made by hand in the dashboard, and whether anyone used a Global API Key.

### Zero Trust

- The organization's settings: default session lengths, whether Access requires a second factor for every application, which second factors it accepts, whether it blocks requests to hostnames that have no application, whether the dashboard is read-only, and when an unused seat is released.
- Identity providers and their types, whether one-time PIN sign-in is on, and which external providers use SCIM and end a user's sessions when the provider removes the user.
- Access applications, with their policies. For each application, the collector reports:
  - whether everyone who is allowed in has used a second factor
  - whether a bypass policy lets requests through without sign-in
  - whether an allow policy admits anyone who can sign in
  - which identity providers it accepts
  - its session length
  - whether it needs an approver
- Access groups, and whether each one selects people by a group at an identity provider.
- Seats, including who has one and who has not signed in for 90 days.
- Service tokens that have no expiry or no recent use.
- Requests for temporary access, and what approvers decided during the audit-log window.
- Cloudflare Tunnels. For each tunnel, the collector reports whether Cloudflare stores its configuration, and whether each public hostname on it is only forwarded with a valid Access token.
- Hosts registered as infrastructure targets.

### Zones

For each active zone, the collector reads the SSL mode, the minimum TLS version, the HSTS setting, Always Use HTTPS, TLS 1.3, and the DNSSEC status. It also reads four firewall entry points: whether a managed ruleset is deployed, how many custom rules are enabled, how many rate limiting rules are enabled, and whether an override weakens the HTTP DDoS ruleset. A zone that is not active is listed with its status, and its settings are not read.

Zone values only cover the zones the token can read, so give the token access to every zone in the account.

### Logging, alerting and inventory

- Logpush jobs on the account and on each zone, the datasets the enabled jobs export, and whether the account's audit log is exported. Listing Logpush jobs needs an optional permission (see [configuration.md](configuration.md#permission-groups)).
- R2 buckets, and whether each one has an enabled lock rule that stops its objects from being deleted early.
- Notification policies, with the types of alert the enabled policies send and whether they go to email, a webhook or PagerDuty.
- DNS records on the active zones, and the share of proxiable records that are proxied through Cloudflare.
- Workers scripts, KV namespaces and D1 databases, listed by name.

### Scanning

- Security Insights findings that nobody has archived. The collector reports whether any finding is open, whether an open finding is rated critical, and how old the oldest open finding is. It also lists each finding's check, kind, severity and status. A finding is open while the latest scan still detects it. The account's list does not include every finding about a zone, so the collector also reads each zone's list. A finding that appears in both lists is counted once.
- Whether client-side script monitoring is on for each zone, and how many scripts it has detected.
- The number of API endpoints each zone has saved in API Shield Endpoint Management.

## Not Collected

Cloudflare offers the following through its API, and the collector does not read them.

- **Gateway, devices and data loss prevention.** Zero Trust Gateway policies, enrolled devices and device posture, Data Loss Prevention, SaaS scanning and user risk scores. Of Zero Trust, the collector reads the organization's settings, identity providers, Access applications, policies and groups, seats, service tokens, requests for temporary access, tunnels and infrastructure targets.
- **Firewall rules deployed for the whole account.** Rulesets deployed at the account level, which can run managed rules on every zone at once. Also every kind of zone firewall rule other than managed rules, custom rules, rate limiting and HTTP DDoS overrides. A zone that is protected only by an account-level ruleset is reported as having no managed ruleset.
- **Certificates.** Edge, custom and client certificates, Authenticated Origin Pulls and custom hostnames. The collector reads five TLS settings on each zone: the SSL mode, the minimum TLS version, HSTS, Always Use HTTPS and TLS 1.3.
- **API tokens that members own.** The API tokens each member owns, and whether a member has a Global API Key. Only the member can see these. The collector reads the tokens the account owns, and reports whether anyone used a Global API Key in the audit-log window.
- **Public buckets and developer platform settings.** Whether an R2 bucket is public, its CORS and lifecycle rules, and each Worker's settings, bindings and routes. The collector lists Workers scripts, R2 buckets, KV namespaces and D1 databases, and reads each bucket's lock rules.
- **Email security and other products.** Email Security, network services such as Magic Transit, load balancing, AI Gateway and Cloudflare Registrar.

The coverage reference lists what the collector reads of the Cloudflare API, and everything else the API offers with why it is left out, checked against Cloudflare's published API description: https://github.com/locktivity/epack-collector-cloudflare/blob/main/docs/coverage.md

## What it never collects

- API token values, Access service token secrets, tunnel tokens, identity provider secrets and Global API Keys.
- A Logpush job's destination, apart from its scheme, such as `s3` or `https`. A destination can contain a credential.
- The reason a person gives when asking for temporary access.
- The contents of logs, the objects in a bucket, the keys in a KV namespace and the rows of a database.

The names and email addresses of members and seat holders are collected from the `audit` level, so that a reviewer can check who has access. These are collected only at the `internal` level:

- The email addresses of the people who request and approve temporary access, who created each API token, and who made the changes in the audit log.
- The addresses of infrastructure targets, and the addresses audit-log events came from.
- The contents of DNS records.
- What each Security Insights finding is about.
- The account's name, when it contains an email address. Cloudflare names a new account after its owner's email address until someone renames it.

## Access posture

`artifacts/cloudflare.access-posture.json` has the account's members, admins and API tokens in the `evidencepack/access-posture@v1` format.

- A member is someone who has accepted an invitation to the account. Pending invitations are not counted.
- An admin has the Administrator or Super Administrator role on the whole account. A role that only applies to specific zones or resources does not count.
- A member signs in through SSO when their email address is on a domain with an enabled SSO connector that Cloudflare has verified. All other members are local.
- A local member has MFA when Cloudflare's member list reports two-factor authentication for them. The list does not include the method, and a code sent by email counts. Cloudflare turns on email codes for new users by default, so most members are reported as having MFA until someone turns it off.
- MFA is required when the account enforces two-factor authentication for every member.
- A Cloudflare account has no root account, so the root values are reported as none.
- The credentials are the active API tokens the account owns.
  - A token never expires when it has no expiry date.
  - A token is unused when it was never used, or was last used more than 90 days before the run.
  - A token has write access when one of its permission groups has a name ending in Write.
  - A token is overdue for rotation when it was issued more than 90 days before the run.

## Values Cloudflare does not report

The access-posture file leaves out these values, each with an `unsupported` gap:

- Whether SSO is required. An SSO connector applies to one email domain, and Cloudflare has no setting that requires every member to use SSO.
- Whether SCIM provisions the dashboard's members. The API has no account setting for it.
- Members from outside the organization. The member list does not identify them.
- Connected apps. The API does not list the apps that have access to the account.

The API tokens that members own, and whether a member has a Global API Key, are visible only to that member, so no value counts them. The audit-log events show whether a Global API Key was used in the window.

## Values the collector does not read

These are left out with a `not_read` gap, which does not make the run partial:

- Inactive members. Member sign-ins are in the audit log, but the collector does not read them.
- Unrestricted credentials. Each token lists its permission groups, but the collector does not yet compare them with the full list to find a token that has all of them.

The collector also has these limits:

- A tunnel that is configured on the machine it runs on has no ingress rules in Cloudflare's API, so its hostnames are not counted.
- A zone on the Free plan has no managed ruleset entry point of its own. It is reported as having no managed ruleset deployed, even though Cloudflare applies its Free Managed Ruleset to it.
- The Security Insights values only cover the zones the token can read. When a zone's findings cannot be listed, the values that zone could change are left out with a gap, because the zone could have an open finding or a critical one.
- When a token lacks a permission group, Cloudflare can return an empty or shorter list of tunnels, Workers scripts or findings without an error. The collector treats such a list as complete only when it can confirm the token has the group, which requires an account-owned token (see [configuration.md](configuration.md#when-a-permission-group-is-missing)). Otherwise it leaves the value out with a gap.

## Artifacts

- `artifacts/cloudflare.details.json`, described by [docs/schema/v1.0.0.json](schema/v1.0.0.json).
- `artifacts/cloudflare.access-posture.json`, described by epack's `evidencepack/access-posture@v1` schema, with the collector's methods from [docs/schema/methods.json](schema/methods.json).
- `artifacts/cloudflare.collector-result.json`, which records each value that was left out and why, the run's steps, and its API calls.

See [levels.md](levels.md) for what each collection level adds and [examples.md](examples.md) for sample output.
