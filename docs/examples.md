## Basic usage

The default `trust` level collects flags and percentages for the whole account:

```yaml
collectors:
  cloudflare:
    source: locktivity/epack-collector-cloudflare@^0.1
    config:
      account_id: your-account-id
    secrets:
      - CLOUDFLARE_API_TOKEN
```

## With inventories

The `audit` level adds the count behind each percentage and a row for each member, token, application, zone and other item. The member and seat rows have each person's name and email address:

```yaml
collectors:
  cloudflare:
    source: locktivity/epack-collector-cloudflare@^0.1
    config:
      account_id: your-account-id
      level: audit
    secrets:
      - CLOUDFLARE_API_TOKEN
```

## With a shorter audit log window

To count the last 30 days of audit-log events instead of 90:

```yaml
collectors:
  cloudflare:
    source: locktivity/epack-collector-cloudflare@^0.1
    config:
      account_id: your-account-id
      events_days: 30
    secrets:
      - CLOUDFLARE_API_TOKEN
```

## Example output

For an account with one zone, `artifacts/cloudflare.details.json` at the `trust` level looks like this:

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-12-04T16:13:48Z",
  "account": {"name": "Example Account", "two_factor_required": false},
  "members": {
    "members_present": true,
    "local_present": true,
    "sso_pct": 20,
    "two_factor_enabled_pct": 50,
    "admins_present": true,
    "admin_share_pct": 40,
    "local_admins_present": true,
    "local_admin_two_factor_pct": 100,
    "scoped_pct": 20
  },
  "sso": {
    "configured": true,
    "connectors": [
      {"email_domain": "example.com", "enabled": true, "verification_status": "verified"}
    ]
  },
  "api_tokens": {
    "active_present": true,
    "never_expiring_pct": 86,
    "unused_pct": 72,
    "ip_limited_pct": 14,
    "write_access_pct": 58,
    "rotation_overdue_pct": 0
  },
  "events": {"window_days": 90, "global_api_key_used": true, "changes_present": true, "dashboard_change_pct": 15},
  "zero_trust": {
    "enabled": true,
    "organization": {
      "session_duration_min": 720,
      "device_client_session_duration_min": 1440,
      "mfa_required_for_all_apps": false,
      "mfa_methods": ["security_key", "totp"],
      "deny_unmatched_requests": false,
      "dashboard_read_only": false,
      "seat_expiration_days": 365
    },
    "identity_providers": {
      "types": ["cloudflare", "oidc", "onetimepin", "saml"],
      "one_time_pin_enabled": true,
      "external_present": true,
      "scim_enabled_present": true,
      "scim_enabled_pct": 50,
      "scim_deprovision_pct": 100
    },
    "applications": {
      "sign_in_present": true,
      "mfa_required_pct": 12,
      "bypass_present": true,
      "open_to_everyone_present": false,
      "identity_provider_limited_pct": 50,
      "session_duration_max_min": 1440
    },
    "groups": {"groups_present": true, "identity_provider_mapped_pct": 66},
    "seats": {"seats_present": true, "inactive_pct": 0},
    "service_tokens": {"service_tokens_present": true, "never_expiring_pct": 50, "unused_pct": 50},
    "tunnels": {"tunnels_present": true, "remotely_managed_pct": 50, "hostnames_present": true, "access_required_pct": 50}
  },
  "zones": {
    "zones_present": true,
    "active_present": true,
    "tls": {"strict_pct": 100, "min_version_1_2_pct": 100, "hsts_pct": 100, "always_https_pct": 100, "tls_1_3_pct": 100},
    "dnssec_pct": 100,
    "firewall": {"managed_ruleset_pct": 0, "custom_rules_pct": 100, "rate_limiting_pct": 100, "ddos_weakened_present": true},
    "inventory": [
      {
        "name": "example.com",
        "status": "active",
        "plan": "Free Website",
        "ssl_mode": "strict",
        "min_tls_version": "1.2",
        "hsts": {"enabled": true, "max_age_seconds": 15552000, "include_subdomains": false, "preload": false},
        "always_use_https": true,
        "tls_1_3": true,
        "dnssec_status": "active",
        "managed_rulesets": false,
        "custom_rules": true,
        "rate_limiting": true,
        "ddos_override": true
      }
    ]
  },
  "logging": {
    "logpush": {"datasets": ["audit_logs"], "audit_logs_exported": true},
    "bucket_locks": {"buckets_present": true, "locked_pct": 50},
    "notifications": {
      "alert_types": ["billing_budget_alert", "expiring_service_token_alert", "leaked_service_token_alert", "universal_ssl_event_type"],
      "destination_kinds": ["email", "webhook"]
    }
  },
  "inventory": {
    "dns": {"proxiable_present": true, "proxied_pct": 87}
  },
  "scanning": {
    "insights": {"open_present": true, "critical_open_present": false, "oldest_open_days": 0},
    "client_side": {"enabled_pct": 100},
    "api_shield": {"zones_with_endpoints_pct": 100}
  }
}
```

`artifacts/cloudflare.access-posture.json` has the same members, admins and tokens in the normalized form:

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-12-04T16:13:48Z",
  "provider": "cloudflare",
  "system_type": "platform",
  "sign_in": {"sso_configured": true, "mfa_required": false},
  "members": {"members_present": true, "sso_coverage_pct": 20, "local_members_present": true, "local_mfa_coverage_pct": 50},
  "admins": {
    "admins_present": true,
    "admin_share_pct": 40,
    "local_admins_present": true,
    "local_admin_mfa_coverage_pct": 100
  },
  "root": {"root_accounts_present": false, "root_mfa_coverage_pct": null, "root_access_keys_present": false},
  "credentials": {
    "credentials_present": true,
    "never_expiring_pct": 86,
    "unused_pct": 72,
    "write_access_pct": 58,
    "rotation_overdue_pct": 0
  }
}
```

`artifacts/cloudflare.collector-result.json` records each value the collector left out and why. This is one of its gaps:

```json
{
  "schema": "evidencepack/access-posture@v1",
  "path": "artifacts/cloudflare.access-posture.json",
  "pointer": "/members/inactive_pct",
  "status": "not_collected",
  "code": "not_read",
  "owner": "publisher"
}
```
