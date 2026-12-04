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
| `events_days` | integer | No | How many days of the account's audit log to read, ending when the collector runs. The default is 90. One run reads up to 100,000 audit-log entries. An account with more than that in the window gets a `too_large` gap on the event counts, and a shorter window fixes it. |
| `level` | string | No | `trust` (the default), `audit`, or `internal`. See [levels.md](levels.md). |

## Environment Variables

| Variable | Description |
|----------|-------------|
| `CLOUDFLARE_API_TOKEN` | A Cloudflare API token for the one account, with the permission groups below. |

The token is sent only to `api.cloudflare.com`, the one host the collector contacts.

## Create the API token

Use a token the account owns. It belongs to the account and not to a person, so it keeps working when the person who made it leaves. A token a user owns works too, with the same permission groups, for most values. The collector cannot check which groups such a token holds, so it leaves out the few values Cloudflare can withhold without saying so (see [When a permission group is missing](#when-a-permission-group-is-missing)). The Global API Key is not supported.

1. In the Cloudflare dashboard, open the account, then go to **Manage Account** and **Account API Tokens**. Creating a token there takes the Super Administrator role.
2. Select **Create Token**, then create a custom token.
3. Add each permission group from the table below. Every one is a Read group except `Logs Write`, which is optional.
4. Under **Account Resources**, include only the account you are collecting from.
5. Under **Zone Resources**, include all zones of that account. The zone values cover only the zones the token can read, so a token limited to some zones reports on those alone.
6. Leave the client IP address filter and the expiry unset, or set them to match where and for how long the collector will run.
7. Create the token and copy it. Cloudflare shows it once. Store it as the `CLOUDFLARE_API_TOKEN` secret where your pipeline runs.

## Permission groups

Give the token these permission groups, by the names Cloudflare shows when you create it. The collector has been run with a token that holds exactly these, and each is here because a read changed when a token was made without it.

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
| `Zone Security Center Insights Read` | Zone | Security Insights findings about each zone. With the account group alone, Cloudflare lists only some of them and does not say the rest are left out. |
| `Logs Write` (optional) | Account and zone | Logpush jobs. Cloudflare has no read-only group for them. The collector only lists jobs and never changes one. |

The collector lists the zones the token holds any zone group on, and reads the account itself with any group. It does not need `Zone Read`, `Account Rulesets Read`, `Notifications Read` or `Page Shield Read`: the groups above already allow the reads those would.

## When a permission group is missing

The run does not fail. For most groups Cloudflare refuses the calls that group covers, the collector leaves out the values they feed, and `artifacts/cloudflare.collector-result.json` records a `permission_denied` gap for each. Everything else is collected.

Cloudflare does not refuse every such call. Without one of these groups it answers with an empty or shorter list and no error:

| Without | Cloudflare answers with |
|---------|-------------------------|
| `Cloudflare Tunnel Read` | An empty list of tunnels |
| `Workers Scripts Read` | An empty list of Workers scripts |
| `Zone Security Center Insights Read` | Only some of a zone's findings |
| `Zero Trust Read` | Empty lists of identity providers, Access policies, Access applications and service tokens |

The collector does not report those as none. It reads its own token's permission groups from the account's token list, and when the token lacks one of the first three groups it leaves the values out with a `permission_denied` gap. Without `Zero Trust Read`, Cloudflare refuses the read of the Zero Trust organization, and the collector leaves the whole Zero Trust block out.

That check needs an account-owned token with `Account API Tokens Read`. The collector cannot see the groups of a token a user owns, or of one that cannot list the account's tokens. With such a token it keeps the tunnels, Workers scripts and findings Cloudflare lists it, since a row is proof it was shown. It leaves out an empty list of tunnels or of Workers scripts, and the counts over the findings, each with a gap, since it cannot tell none from not shown.

Without `Logs Write`, the Logpush values are left out with a `permission_denied` gap and nothing else changes.

A token that Cloudflare does not accept fails the run with exit code 3 and writes no evidence.
