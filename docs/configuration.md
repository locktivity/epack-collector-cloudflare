## Configuration

Add to your `epack.yaml`:

```yaml
collectors:
  cloudflare:
    source: locktivity/epack-collector-cloudflare@^0.1
    config:
      account_id: your-account-id
    secrets:
      - CLOUDFLARE_API_TOKEN
```

## Options

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `account_id` | string | Yes | The ID of the Cloudflare account to collect from. The dashboard shows it on the account's overview page. |
| `events_days` | integer | No | How many days of the account's audit log to read, ending when the collector runs. The default is 90. One run reads up to 100,000 audit-log entries. If the window has more than that, the event counts get a `too_large` gap. Set a shorter window to fix it. |
| `level` | string | No | `trust` (the default), `audit`, or `internal`. See [levels.md](levels.md). |

## Environment variables

| Variable | Description |
|----------|-------------|
| `CLOUDFLARE_API_TOKEN` | A Cloudflare API token for the one account, with the permission groups below. |

The collector sends the token only to `api.cloudflare.com`, which is the only host it contacts.

## Create the API token

Use a token the account owns. It is not tied to a person, so it keeps working when the person who created it leaves.

A token that a user owns also works, with the same permission groups. The collector cannot check which groups a user-owned token has, so it leaves out a few values (see [When a permission group is missing](#when-a-permission-group-is-missing)). The Global API Key is not supported.

1. In the Cloudflare dashboard, open the account, then go to **Manage Account** and **Account API Tokens**. You need the Super Administrator role to create a token there.
2. Select **Create Token**, then create a custom token.
3. Add each permission group from the table below. All of them are Read groups except `Logs Write`, which is optional.
4. Under **Account Resources**, include only the account you are collecting from.
5. Under **Zone Resources**, include all zones of that account. The zone values only cover the zones the token can read.
6. Leave the client IP address filter and the expiry unset, or set them to match where and for how long the collector will run.
7. Create the token and copy it. You cannot view it again later. Store it as the `CLOUDFLARE_API_TOKEN` secret where your pipeline runs.

## Permission groups

Give the token these permission groups. The names are the ones Cloudflare shows when you create the token.

| Permission group | Applies to | Reads |
|------------------|------------|-------|
| `Account Settings Read` | Account | The account's members, its audit log and its notification policies |
| `Account API Tokens Read` | Account | The tokens the account owns |
| `SSO Connector Read` | Account | The dashboard's SSO connectors |
| `Zero Trust Read` | Account | The Zero Trust organization, identity providers, Access applications, policies and groups, seats, service tokens, requests for temporary access, and infrastructure targets |
| `Cloudflare Tunnel Read` | Account | Tunnels and their configuration |
| `Account Security Center Insights Read` | Account | Security Insights findings about the account |
| `Workers Scripts Read` | Account | Workers scripts |
| `Workers R2 Storage Read` | Account | R2 buckets and their lock rules |
| `Workers KV Storage Read` | Account | KV namespaces |
| `D1 Read` | Account | D1 databases |
| `Zone Settings Read` | Zone | Each zone's TLS settings and client-side security |
| `DNS Read` | Zone | Each zone's DNSSEC status and DNS records |
| `Zone WAF Read` | Zone | Each zone's managed rules, custom rules and rate limiting rules |
| `HTTP DDoS Managed Ruleset Read` | Zone | Each zone's HTTP DDoS ruleset overrides |
| `Domain API Gateway Read` | Zone | API Shield saved endpoints |
| `Zone Security Center Insights Read` | Zone | Security Insights findings about each zone. With only the account group, Cloudflare returns some of a zone's findings and gives no sign that others are missing. |
| `Logs Write` (optional) | Account and zone | Logpush jobs. Cloudflare has no read-only group for them. The collector only lists jobs. |

Any zone group lets the collector list the token's zones, and any group lets it read the account. The token does not need `Zone Read`, `Account Rulesets Read`, `Notifications Read` or `Page Shield Read`, because the groups above already cover those reads.

## When a permission group is missing

The run still completes. For most groups, Cloudflare returns an error for the calls that group covers. The collector leaves out the values those calls feed and records a `permission_denied` gap for each in `artifacts/cloudflare.collector-result.json`.

For these groups, Cloudflare returns an empty or shorter list and no error:

| Without | Cloudflare returns |
|---------|--------------------|
| `Cloudflare Tunnel Read` | An empty list of tunnels |
| `Workers Scripts Read` | An empty list of Workers scripts |
| `Zone Security Center Insights Read` | Only some of a zone's findings |
| `Zero Trust Read` | Empty lists of identity providers, Access policies, Access applications and service tokens |

So that an empty list is not reported as zero, the collector reads its own token's permission groups from the account's token list. When the token lacks one of the first three groups, the collector leaves the values out with a `permission_denied` gap. Without `Zero Trust Read`, Cloudflare returns an error for the Zero Trust organization, and the collector leaves the whole Zero Trust block out.

That check needs an account-owned token with `Account API Tokens Read`. With a user-owned token, or a token that cannot list the account's tokens, the collector cannot see the token's groups. It keeps the tunnels, Workers scripts and findings that Cloudflare returns, because a returned item shows the token could read it. It leaves out an empty list of tunnels or Workers scripts, and the counts over the findings, each with a gap. An empty or short list could mean the token was not allowed to see the rest.

Without `Logs Write`, only the Logpush values are left out, with a `permission_denied` gap.

A token that Cloudflare rejects fails the run with exit code 3, and no evidence is written.
