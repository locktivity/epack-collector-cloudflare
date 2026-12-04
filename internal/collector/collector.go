package collector

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// collect signs in, then reads each part of the account in a step of its
// own, which the collector result lists with its calls. It fails only when
// the sign-in fails. A value it cannot read after that is left out of the
// output with a gap, never written as zero or false.
func collect(ctx componentsdk.CollectorContext, client *cloudflare.Client, cfg Config) (*Output, *AccessPosture, error) {
	signIn, step := componentsdk.StartCollectorStep(ctx, "sign_in", "Signing in")
	token, err := client.VerifyToken(signIn.Context())
	step.End()
	if err != nil {
		return nil, nil, fmt.Errorf("signing in: %w", err)
	}
	kind := "user_api_token"
	if token.AccountOwned {
		kind = "account_api_token"
	}
	rec := componentsdk.Records(ctx)
	rec.SignedInAs(componentsdk.Principal{
		Provider:   "cloudflare",
		Kind:       kind,
		TenantID:   cfg.AccountID,
		ID:         token.ID,
		AuthMethod: componentsdk.AuthAPIToken,
	})
	rec.Targets(componentsdk.TargetAccount, location("/account"), "/name").
		ChosenBy(componentsdk.ChosenByConfig, "account_id")
	gaps := gapLog{rec: rec}

	// The account's token list holds the collector's own token when the
	// account owns it, and so the permission groups it holds.
	listed, step := componentsdk.StartCollectorStep(ctx, "permissions", "Reading the token's permission groups")
	tokens, tokensErr := client.ListTokens(listed.Context())
	step.End()
	granted := ownGrants(token, tokens, tokensErr)

	now := componentsdk.Now(ctx).UTC()
	out := &Output{SchemaVersion: SchemaVersion, CollectedAt: now.Format(time.RFC3339)}

	account, step := componentsdk.StartCollectorStep(ctx, "account", "Reading the account")
	out.Account = readAccount(account.Context(), ctx.Level(), client, cfg, gaps)
	step.End()

	zeroTrust, step := componentsdk.StartCollectorStep(ctx, "zero_trust", "Reading Zero Trust")
	out.ZeroTrust = readZeroTrust(zeroTrust.Context(), client, gaps)
	if out.ZeroTrust != nil {
		out.ZeroTrust.IdentityProviders = readIdentityProviders(zeroTrust.Context(), ctx.Level(), client, gaps)
	}
	step.End()

	if out.ZeroTrust != nil {
		access, step := componentsdk.StartCollectorStep(ctx, "access", "Reading Access applications, policies and groups")
		readAccess(access.Context(), ctx.Level(), client, gaps, &out.ZeroTrust.Organization.MFARequiredForAllApps, out.ZeroTrust)
		step.End()
	}

	since := now.AddDate(0, 0, -cfg.EventsDays)
	if out.ZeroTrust != nil {
		people, step := componentsdk.StartCollectorStep(ctx, "seats", "Reading seats, service tokens and access requests")
		out.ZeroTrust.Seats = readSeats(people.Context(), ctx.Level(), client, gaps, now)
		out.ZeroTrust.ServiceTokens = readServiceTokens(people.Context(), ctx.Level(), client, gaps, now)
		out.ZeroTrust.Approvals = readApprovals(people.Context(), ctx.Level(), client, gaps, since, now)
		step.End()
	}

	if out.ZeroTrust != nil {
		network, step := componentsdk.StartCollectorStep(ctx, "tunnels", "Reading tunnels and infrastructure targets")
		out.ZeroTrust.Tunnels = readTunnels(network.Context(), ctx.Level(), client, gaps, granted)
		out.ZeroTrust.InfrastructureTargets = readTargets(network.Context(), ctx.Level(), client, gaps)
		step.End()
	}

	people, step := componentsdk.StartCollectorStep(ctx, "members", "Reading members, SSO connectors and account tokens")
	var domains ssoDomains
	out.SSO, domains = readSSO(people.Context(), ctx.Level(), client, gaps)
	out.Members, _ = readMembers(people.Context(), ctx.Level(), client, gaps, cfg.AccountID, domains)
	out.APITokens, _ = readTokens(ctx.Level(), tokens, tokensErr, gaps, now, token.AccountOwned)
	step.End()

	events, step := componentsdk.StartCollectorStep(ctx, "events", "Reading the audit log")
	out.Events = readEvents(events.Context(), ctx.Level(), client, gaps, since, now, cfg.EventsDays)
	step.End()

	perZone, step := componentsdk.StartCollectorStep(ctx, "zones", "Reading zones")
	var zones zoneSet
	out.Zones, zones = readZones(perZone, ctx.Level(), client, gaps)
	step.End()

	logs, step := componentsdk.StartCollectorStep(ctx, "logging", "Reading Logpush jobs, bucket locks and notification policies")
	out.Logging = &Logging{
		Logpush:       readLogpush(logs.Context(), ctx.Level(), client, gaps, zones),
		Notifications: readNotifications(logs.Context(), ctx.Level(), client, gaps),
	}
	out.Inventory = &Inventory{}
	out.Logging.BucketLocks, out.Inventory.R2 = readBuckets(logs.Context(), ctx.Level(), client, gaps)
	step.End()

	holdings, step := componentsdk.StartCollectorStep(ctx, "inventory", "Reading DNS records, Workers scripts, KV namespaces and D1 databases")
	out.Inventory.DNS = readDNS(holdings.Context(), ctx.Level(), client, gaps, zones)
	// Nothing below the audit level is written from these three lists.
	if ctx.Level().AtLeast(componentsdk.LevelAudit) {
		out.Inventory.Workers = readWorkers(holdings.Context(), client, gaps, granted)
		out.Inventory.KV = readKV(holdings.Context(), client, gaps)
		out.Inventory.D1 = readD1(holdings.Context(), client, gaps)
	}
	step.End()

	scans, step := componentsdk.StartCollectorStep(ctx, "scanning", "Reading Security Insights, client-side security and API Shield")
	out.Scanning = &Scanning{Insights: readInsights(scans.Context(), ctx.Level(), client, gaps, now, zones, granted)}
	out.Scanning.ClientSide, out.Scanning.APIShield, out.Scanning.Zones = readZoneScanning(scans.Context(), ctx.Level(), client, gaps, zones)
	step.End()

	var posture *AccessPosture
	if componentsdk.Selected(ctx, componentsdk.Location{Schema: accessSchema, Path: accessPath}) {
		posture = accessPosture(gaps, ctx.Level(), now, out)
	}

	return out, posture, nil
}

// readAccount reads the account's name and whether its members must use
// two-factor authentication. The ID is the configured one, which the answer
// repeats.
func readAccount(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, cfg Config, gaps gapLog) *Account {
	account, err := client.GetAccount(ctx)
	if err != nil {
		gaps.notCollected(err, "/account")
		return nil
	}
	out := &Account{Name: account.Name}
	if level.AtLeast(componentsdk.LevelAudit) {
		out.ID = cfg.AccountID
	}
	switch {
	case account.Name == nil:
		gaps.notCollected(account.Missing("name"), "/account/name")
	case !level.AtLeast(componentsdk.LevelInternal) && emailAddress.MatchString(*account.Name):
		// Cloudflare names a new account after its owner's email address,
		// and an address is written only at the internal level.
		out.Name = nil
	}
	if account.Settings == nil || account.Settings.EnforceTwoFactor == nil {
		gaps.notCollected(account.Missing("settings.enforce_twofactor"), "/account/two_factor_required")
	} else {
		out.TwoFactorRequired = account.Settings.EnforceTwoFactor
	}
	return out
}

// emailAddress matches an email address inside a longer text.
var emailAddress = regexp.MustCompile(`[^\s@<>"']+@[^\s@<>"']+\.[A-Za-z]{2,}`)

// readZeroTrust reads the account's Zero Trust organization. What Cloudflare
// answers for an account that has none is not known, so any failure leaves
// the whole block out with a gap.
func readZeroTrust(ctx context.Context, client *cloudflare.Client, gaps gapLog) *ZeroTrust {
	org, err := client.GetAccessOrganization(ctx)
	if err != nil {
		gaps.notCollected(err, "/zero_trust")
		return nil
	}
	const at = "/zero_trust/organization"
	out := &Organization{
		SessionDurationMin:             duration(org, gaps, "session_duration", org.SessionDuration, time.Minute, at+"/session_duration_min"),
		DeviceClientSessionDurationMin: duration(org, gaps, "warp_auth_session_duration", org.WARPAuthSessionDuration, time.Minute, at+"/device_client_session_duration_min"),
		// Cloudflare leaves the key out while the setting is off.
		MFARequiredForAllApps: org.MFARequiredForAllApps != nil && *org.MFARequiredForAllApps,
		MFAMethods:            []string{},
		DenyUnmatchedRequests: org.DenyUnmatchedRequests,
		DashboardReadOnly:     org.IsUIReadOnly,
		SeatExpirationDays:    duration(org, gaps, "user_seat_expiration_inactive_time", org.UserSeatExpirationInactiveTime, 24*time.Hour, at+"/seat_expiration_days"),
	}
	// An organization with no independent MFA set up has no mfa_config.
	if org.MFAConfig != nil {
		out.MFAMethods = append(out.MFAMethods, org.MFAConfig.AllowedAuthenticators...)
		slices.Sort(out.MFAMethods)
	}
	if org.DenyUnmatchedRequests == nil {
		gaps.notCollected(org.Missing("deny_unmatched_requests"), at+"/deny_unmatched_requests")
	}
	if org.IsUIReadOnly == nil {
		gaps.notCollected(org.Missing("is_ui_read_only"), at+"/dashboard_read_only")
	}
	return &ZeroTrust{Enabled: true, Organization: out}
}

// duration reads one of the organization's durations, such as 12h, as a
// whole number of unit, rounded down. A setting nobody has made is missing
// from the answer and reads as nil. One the collector cannot parse is left
// out with a gap.
func duration(org *cloudflare.AccessOrganization, gaps gapLog, field string, raw *string, unit time.Duration, pointer string) *int {
	if raw == nil {
		return nil
	}
	d, err := time.ParseDuration(*raw)
	if err != nil || d < 0 {
		gaps.notCollected(org.Invalid(field, "is not a duration"), pointer)
		return nil
	}
	whole := int(d / unit)
	return &whole
}

// builtInProviders are the two sign-ins Cloudflare builds in to every Zero
// Trust organization. Neither can use SCIM. Every other kind is external.
var builtInProviders = []string{"onetimepin", "cloudflare"}

// readIdentityProviders reads the identity providers Access signs users in
// with. A provider whose answer lacks its type or a SCIM setting is not
// counted either way: each rollup it could change is left out with a gap
// that says how many providers went unmeasured.
func readIdentityProviders(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog) *IdentityProviders {
	const at = "/zero_trust/identity_providers"
	list, err := client.ListIdentityProviders(ctx)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}

	rows := make([]IdentityProvider, len(list.Items))
	types := []string{}
	var untyped, external, scimUnknown, scimEnabled, deprovisionUnknown, deprovision int
	oneTimePIN := false
	for i, p := range list.Items {
		row := IdentityProvider{ID: p.ID, Name: p.Name, Type: p.Type}
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
		if p.Type == "" {
			untyped++
			if level.AtLeast(componentsdk.LevelAudit) {
				gaps.notCollected(list.Missing("type"), rowAt+"/external")
				gaps.notCollected(list.Missing("type"), rowAt+"/scim_enabled")
				gaps.notCollected(list.Missing("type"), rowAt+"/scim_user_deprovision")
				gaps.notCollected(list.Missing("type"), rowAt+"/scim_seat_deprovision")
			}
			rows[i] = row
			continue
		}
		if !slices.Contains(types, p.Type) {
			types = append(types, p.Type)
		}
		oneTimePIN = oneTimePIN || p.Type == "onetimepin"
		isExternal := !slices.Contains(builtInProviders, p.Type)
		row.External = &isExternal
		if p.SCIM != nil {
			row.SCIMEnabled, row.SCIMUserDeprovision, row.SCIMSeatDeprovision = p.SCIM.Enabled, p.SCIM.UserDeprovision, p.SCIM.SeatDeprovision
		}
		if level.AtLeast(componentsdk.LevelAudit) {
			if row.SCIMEnabled == nil {
				gaps.notCollected(list.Missing("scim_config.enabled"), rowAt+"/scim_enabled")
			}
			if row.SCIMUserDeprovision == nil {
				gaps.notCollected(list.Missing("scim_config.user_deprovision"), rowAt+"/scim_user_deprovision")
			}
			if row.SCIMSeatDeprovision == nil {
				gaps.notCollected(list.Missing("scim_config.seat_deprovision"), rowAt+"/scim_seat_deprovision")
			}
		}
		rows[i] = row
		if !isExternal {
			continue
		}
		external++
		switch {
		case row.SCIMEnabled == nil:
			scimUnknown++
		case *row.SCIMEnabled:
			scimEnabled++
			switch {
			case row.SCIMUserDeprovision == nil:
				deprovisionUnknown++
			case *row.SCIMUserDeprovision:
				deprovision++
			}
		}
	}
	slices.Sort(types)

	out := &IdentityProviders{Types: types}
	audit := level.AtLeast(componentsdk.LevelAudit)
	if audit {
		total := len(rows)
		out.TotalCount = &total
		out.Inventory = rows
	}

	// One provider of unknown kind could be the one-time PIN, or an external
	// one, so a value it could change is known only when a provider of
	// known kind already settles it.
	yes := true
	no := false
	switch {
	case oneTimePIN:
		out.OneTimePINEnabled = &yes
	case untyped == 0:
		out.OneTimePINEnabled = &no
	default:
		gaps.notCollected(list.Missing("type"), at+"/one_time_pin_enabled")
	}
	switch {
	case external > 0:
		out.ExternalPresent = &yes
	case untyped == 0:
		out.ExternalPresent = &no
	default:
		gaps.notCollected(list.Missing("type"), at+"/external_present")
	}
	if untyped > 0 {
		gaps.partial(at+"/external_count", untyped, list.Missing("type"))
		gaps.partial(at+"/scim_enabled_count", untyped, list.Missing("type"))
		gaps.partial(at+"/scim_enabled_pct", untyped, list.Missing("type"))
		gaps.partial(at+"/scim_deprovision_count", untyped, list.Missing("type"))
		gaps.partial(at+"/scim_deprovision_pct", untyped, list.Missing("type"))
		if scimEnabled > 0 {
			out.SCIMEnabledPresent = &yes
		} else {
			gaps.notCollected(list.Missing("type"), at+"/scim_enabled_present")
		}
		return out
	}
	if audit {
		out.ExternalCount = &external
	}

	if scimUnknown > 0 {
		gaps.partial(at+"/scim_enabled_count", scimUnknown, list.Missing("scim_config.enabled"))
		gaps.partial(at+"/scim_enabled_pct", scimUnknown, list.Missing("scim_config.enabled"))
		gaps.partial(at+"/scim_deprovision_count", scimUnknown, list.Missing("scim_config.enabled"))
		gaps.partial(at+"/scim_deprovision_pct", scimUnknown, list.Missing("scim_config.enabled"))
		if scimEnabled > 0 {
			out.SCIMEnabledPresent = &yes
		} else {
			gaps.notCollected(list.Missing("scim_config.enabled"), at+"/scim_enabled_present")
		}
		return out
	}
	enabledPresent := scimEnabled > 0
	out.SCIMEnabledPresent = &enabledPresent
	out.SCIMEnabledPct = componentsdk.Percent(scimEnabled, external, componentsdk.RoundDown)
	if audit {
		out.SCIMEnabledCount = &scimEnabled
	}

	if deprovisionUnknown > 0 {
		gaps.partial(at+"/scim_deprovision_count", deprovisionUnknown, list.Missing("scim_config.user_deprovision"))
		gaps.partial(at+"/scim_deprovision_pct", deprovisionUnknown, list.Missing("scim_config.user_deprovision"))
		return out
	}
	out.SCIMDeprovisionPct = componentsdk.Percent(deprovision, scimEnabled, componentsdk.RoundDown)
	if audit {
		out.SCIMDeprovisionCount = &deprovision
	}
	return out
}
