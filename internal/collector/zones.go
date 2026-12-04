package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// zoneActive is the status of a zone Cloudflare serves.
const zoneActive = "active"

// ruleExecute is the action of a rule that runs a managed ruleset.
const ruleExecute = "execute"

// zoneValues are the row's values read only for an active zone, and the two
// more that audit evidence adds.
var (
	zoneValues      = []string{"ssl_mode", "min_tls_version", "hsts", "always_use_https", "tls_1_3", "dnssec_status", "managed_rulesets", "custom_rules", "rate_limiting", "ddos_override"}
	zoneAuditValues = []string{"custom_rule_count", "rate_limit_rule_count"}
)

// dnssecStates are the DNSSEC states Cloudflare documents. Only active means
// the zone's answers are signed and the parent zone holds its DS record.
var dnssecStates = []string{"active", "pending", "disabled", "pending-disabled", "error"}

// zoneFacts is what one active zone's answers settle.
type zoneFacts struct {
	strict, minTLS12, hsts, alwaysHTTPS, tls13, dnssec, managed, custom, rateLimited, ddosWeakened verdict
}

// oneOf reads a setting whose value is a word, such as on or strict, and
// settles it as yes or no from the words the collector knows for each. Any
// other word leaves it unsettled, since Cloudflare can add one later. The
// word comes back as read either way, and nil when it could not be read.
func oneOf(ctx context.Context, client *cloudflare.Client, zoneID, name string, yes, no []string) (verdict, *string) {
	setting, err := client.GetZoneSetting(ctx, zoneID, name)
	if err != nil {
		return unsettled(err), nil
	}
	var value string
	if missing(setting.Value) || json.Unmarshal(setting.Value, &value) != nil || value == "" {
		return unsettled(setting.Missing("value")), nil
	}
	switch {
	case slices.Contains(yes, value):
		return settled(true), &value
	case slices.Contains(no, value):
		return settled(false), &value
	}
	return unsettled(setting.Unread("a value of the " + name + " setting the collector does not recognize")), &value
}

// readHSTS reads a zone's HSTS header setting.
func readHSTS(ctx context.Context, client *cloudflare.Client, zoneID string) (verdict, *ZoneHSTS, *cloudflare.ZoneSetting) {
	setting, err := client.GetZoneSetting(ctx, zoneID, "security_header")
	if err != nil {
		return unsettled(err), nil, nil
	}
	var value struct {
		HSTS *struct {
			Enabled           *bool `json:"enabled"`
			MaxAge            *int  `json:"max_age"`
			IncludeSubdomains *bool `json:"include_subdomains"`
			Preload           *bool `json:"preload"`
		} `json:"strict_transport_security"`
	}
	if missing(setting.Value) || json.Unmarshal(setting.Value, &value) != nil || value.HSTS == nil || value.HSTS.Enabled == nil {
		return unsettled(setting.Missing("value.strict_transport_security.enabled")), nil, nil
	}
	return settled(*value.HSTS.Enabled), &ZoneHSTS{
		Enabled:           *value.HSTS.Enabled,
		MaxAgeSeconds:     value.HSTS.MaxAge,
		IncludeSubdomains: value.HSTS.IncludeSubdomains,
		Preload:           value.HSTS.Preload,
	}, setting
}

// enabledRules counts a phase's enabled rules, or with action given, those
// with that action, and says whether there is any. A phase with no entry
// point has none, and neither has an entry point whose answer carries no
// rules, which Cloudflare's API description does not require of it.
func enabledRules(rs *cloudflare.Ruleset, action string) (verdict, int) {
	count := 0
	for _, rule := range rs.Rules {
		switch {
		case rule.Enabled == nil:
			return unsettled(rs.Missing("a rule's enabled")), 0
		case !*rule.Enabled:
		case action == "":
			count++
		case rule.Action == "":
			return unsettled(rs.Missing("a rule's action")), 0
		case rule.Action == action:
			count++
		}
	}
	return settled(count > 0), count
}

// ddosOverride is what a rule can change about the HTTP DDoS managed
// ruleset: for the whole ruleset, for a category of its rules, or for one
// rule.
type ddosOverride struct {
	SensitivityLevel string `json:"sensitivity_level"`
	Action           string `json:"action"`
	Enabled          *bool  `json:"enabled"`
}

// weakens says whether an override makes the ruleset catch or stop less: a
// lower sensitivity, logging in place of blocking, or a rule turned off. An
// action other than block or log cannot be ranked against the rule's own
// default, which the answer does not carry, so it leaves this unsettled.
func (o ddosOverride) weakens(rs *cloudflare.Ruleset) verdict {
	if o.Enabled != nil && !*o.Enabled {
		return settled(true)
	}
	switch o.SensitivityLevel {
	case "medium", "low", "eoff":
		return settled(true)
	case "", "default":
	default:
		return unsettled(rs.Unread("a DDoS sensitivity level the collector does not recognize"))
	}
	switch o.Action {
	case "log":
		return settled(true)
	case "", "block":
	default:
		return unsettled(rs.Unread("a DDoS override action the collector cannot rank against the rule's default"))
	}
	return settled(false)
}

// ddosWeakened says whether a zone overrides the HTTP DDoS managed ruleset
// to a weaker action or sensitivity.
func ddosWeakened(rs *cloudflare.Ruleset) verdict {
	var doubt error
	for _, rule := range rs.Rules {
		if rule.Enabled == nil {
			doubt = rs.Missing("a rule's enabled")
			continue
		}
		if *rule.Enabled && rule.Action == "" {
			doubt = rs.Missing("a rule's action")
			continue
		}
		if !*rule.Enabled || rule.Action != ruleExecute || rule.ActionParameters == nil || missing(rule.ActionParameters.Overrides) {
			continue
		}
		var overrides struct {
			ddosOverride
			Categories []ddosOverride `json:"categories"`
			Rules      []ddosOverride `json:"rules"`
		}
		if json.Unmarshal(rule.ActionParameters.Overrides, &overrides) != nil {
			doubt = rs.Invalid("rule's overrides", "is not an object")
			continue
		}
		for _, o := range slices.Concat([]ddosOverride{overrides.ddosOverride}, overrides.Categories, overrides.Rules) {
			v := o.weakens(rs)
			if v.is(true) {
				return v
			}
			if !v.known() {
				doubt = v.cause
			}
		}
	}
	if doubt != nil {
		return unsettled(doubt)
	}
	return settled(false)
}

// readZone reads one active zone's TLS settings, DNSSEC state and firewall
// rulesets into its row, and returns what they settle. A part of the HSTS
// setting the answer lacks is left out of the row with a gap.
func readZone(ctx context.Context, client *cloudflare.Client, gaps gapLog, zoneID string, audit bool, row *Zone, rowAt string) zoneFacts {
	var f zoneFacts
	f.strict, row.SSLMode = oneOf(ctx, client, zoneID, "ssl", []string{"strict"}, []string{"off", "flexible", "full"})
	f.minTLS12, row.MinTLSVersion = oneOf(ctx, client, zoneID, "min_tls_version", []string{"1.2", "1.3"}, []string{"1.0", "1.1"})
	var header *cloudflare.ZoneSetting
	f.hsts, row.HSTS, header = readHSTS(ctx, client, zoneID)
	if row.HSTS != nil {
		if row.HSTS.MaxAgeSeconds == nil {
			gaps.notCollected(header.Missing("value.strict_transport_security.max_age"), rowAt+"/hsts/max_age_seconds")
		}
		if row.HSTS.IncludeSubdomains == nil {
			gaps.notCollected(header.Missing("value.strict_transport_security.include_subdomains"), rowAt+"/hsts/include_subdomains")
		}
		if row.HSTS.Preload == nil {
			gaps.notCollected(header.Missing("value.strict_transport_security.preload"), rowAt+"/hsts/preload")
		}
	}
	f.alwaysHTTPS, _ = oneOf(ctx, client, zoneID, "always_use_https", []string{"on"}, []string{"off"})
	// zrt is TLS 1.3 with 0-RTT.
	f.tls13, _ = oneOf(ctx, client, zoneID, "tls_1_3", []string{"on", "zrt"}, []string{"off"})
	row.AlwaysUseHTTPS, row.TLS13 = f.alwaysHTTPS.value(), f.tls13.value()

	switch state, err := client.GetDNSSEC(ctx, zoneID); {
	case err != nil:
		f.dnssec = unsettled(err)
	case state.Status == "":
		f.dnssec = unsettled(state.Missing("status"))
	default:
		row.DNSSECStatus = &state.Status
		if slices.Contains(dnssecStates, state.Status) {
			f.dnssec = settled(state.Status == "active")
		} else {
			f.dnssec = unsettled(state.Unread("a DNSSEC status the collector does not recognize"))
		}
	}

	if rs, err := client.GetZoneRuleset(ctx, zoneID, "http_request_firewall_managed"); err != nil {
		f.managed = unsettled(err)
	} else {
		f.managed, _ = enabledRules(rs, ruleExecute)
	}
	if rs, err := client.GetZoneRuleset(ctx, zoneID, "http_request_firewall_custom"); err != nil {
		f.custom = unsettled(err)
	} else {
		var n int
		if f.custom, n = enabledRules(rs, ""); f.custom.known() && audit {
			row.CustomRuleCount = &n
		}
	}
	if rs, err := client.GetZoneRuleset(ctx, zoneID, "http_ratelimit"); err != nil {
		f.rateLimited = unsettled(err)
	} else {
		var n int
		if f.rateLimited, n = enabledRules(rs, ""); f.rateLimited.known() && audit {
			row.RateLimitRuleCount = &n
		}
	}
	if rs, err := client.GetZoneRuleset(ctx, zoneID, "ddos_l7"); err != nil {
		f.ddosWeakened = unsettled(err)
	} else {
		f.ddosWeakened = ddosWeakened(rs)
	}
	row.ManagedRulesets, row.CustomRules, row.RateLimiting, row.DDoSOverride = f.managed.value(), f.custom.value(), f.rateLimited.value(), f.ddosWeakened.value()
	return f
}

// readZones reads the account's zones and, for each one Cloudflare serves,
// its TLS settings, its DNSSEC state and its firewall rulesets. It returns
// the zones too, for the parts of the run that read each one.
func readZones(ctx componentsdk.CollectorContext, level componentsdk.Level, client *cloudflare.Client, gaps gapLog) (*Zones, zoneSet) {
	const at = "/zones"
	c := ctx.Context()
	list, err := client.ListZones(c)
	if err != nil {
		gaps.notCollected(err, at)
		return nil, zoneSet{listErr: err}
	}
	audit := level.AtLeast(componentsdk.LevelAudit)
	set := zoneSet{all: list.Items}

	rows := make([]Zone, len(list.Items))
	var active, strict, minTLS, hsts, https, tls13, dnssec, managed, custom, rate, weakened tally
	for i, z := range list.Items {
		ctx.Progress(int64(i+1), int64(len(list.Items)), "Reading zones")
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
		row := &rows[i]
		if audit {
			row.ID = z.ID
		}
		if z.Name == "" {
			gaps.notCollected(list.Missing("a zone's name"), rowAt+"/name")
		} else {
			row.Name = &z.Name
		}
		if z.Plan == nil || z.Plan.Name == "" {
			gaps.notCollected(list.Missing("a zone's plan.name"), rowAt+"/plan")
		} else {
			row.Plan = &z.Plan.Name
		}
		if z.Status == "" {
			// The zone may be one Cloudflare serves, so its settings are
			// values the run did not read, not ones that do not apply.
			doubt := list.Missing("a zone's status")
			active.add(unsettled(doubt))
			set.unsettled++
			set.doubt = doubt
			gaps.notCollected(doubt, rowAt+"/status")
			for _, name := range zoneValues {
				gaps.notCollected(doubt, rowAt+"/"+name)
			}
			if audit {
				for _, name := range zoneAuditValues {
					gaps.notCollected(doubt, rowAt+"/"+name)
				}
			}
			continue
		}
		row.Status = &z.Status
		active.add(settled(z.Status == zoneActive))
		if z.Status != zoneActive {
			continue
		}
		set.active = append(set.active, z)

		f := readZone(c, client, gaps, z.ID, audit, row, rowAt)
		for _, fact := range []struct {
			verdict
			into *tally
			name string
			gap  bool
		}{
			// A word the collector does not recognize is still written to
			// the row, and only the rollup it could change is left out.
			{f.strict, &strict, "ssl_mode", row.SSLMode == nil},
			{f.minTLS12, &minTLS, "min_tls_version", row.MinTLSVersion == nil},
			{f.hsts, &hsts, "hsts", true},
			{f.alwaysHTTPS, &https, "always_use_https", true},
			{f.tls13, &tls13, "tls_1_3", true},
			{f.dnssec, &dnssec, "dnssec_status", row.DNSSECStatus == nil},
			{f.managed, &managed, "managed_rulesets", true},
			{f.custom, &custom, "custom_rules", true},
			{f.rateLimited, &rate, "rate_limiting", true},
			{f.ddosWeakened, &weakened, "ddos_override", true},
		} {
			fact.into.add(fact.verdict)
			if !fact.known() && fact.gap {
				gaps.notCollected(fact.cause, rowAt+"/"+fact.name)
			}
		}
		if audit && !f.custom.known() {
			gaps.notCollected(f.custom.cause, rowAt+"/custom_rule_count")
		}
		if audit && !f.rateLimited.known() {
			gaps.notCollected(f.rateLimited.cause, rowAt+"/rate_limit_rule_count")
		}
	}

	total := len(rows)
	out := &Zones{ZonesPresent: total > 0, Inventory: rows}
	if audit {
		out.TotalCount = &total
	}
	out.ActivePresent = gaps.present(active, at+"/active_present")
	if active.unknown > 0 {
		// A zone that may or may not be active could change every value
		// taken over the active ones.
		names := []string{"tls/strict_pct", "tls/min_version_1_2_pct", "tls/hsts_pct", "tls/always_https_pct", "tls/tls_1_3_pct", "dnssec_pct", "firewall/managed_ruleset_pct", "firewall/custom_rules_pct", "firewall/rate_limiting_pct"}
		if audit {
			names = append(names, "active_count", "tls/strict_count", "tls/min_version_1_2_count", "tls/hsts_count", "tls/always_https_count", "tls/tls_1_3_count", "dnssec_count", "firewall/managed_ruleset_count", "firewall/custom_rules_count", "firewall/rate_limiting_count")
		}
		for _, name := range names {
			gaps.partial(at+"/"+name, active.unknown, active.doubt)
		}
		weakened.unknown += active.unknown
		weakened.doubt = active.doubt
		out.Firewall.DDoSWeakenedPresent = gaps.present(weakened, at+"/firewall/ddos_weakened_present")
		return out, set
	}

	n := active.yes
	if audit {
		out.ActiveCount = &n
	}
	down := componentsdk.RoundDown
	out.TLS.StrictCount, out.TLS.StrictPct = gaps.share(strict, n, down, audit, at+"/tls", "strict_count", "strict_pct")
	out.TLS.MinVersion12Count, out.TLS.MinVersion12Pct = gaps.share(minTLS, n, down, audit, at+"/tls", "min_version_1_2_count", "min_version_1_2_pct")
	out.TLS.HSTSCount, out.TLS.HSTSPct = gaps.share(hsts, n, down, audit, at+"/tls", "hsts_count", "hsts_pct")
	out.TLS.AlwaysHTTPSCount, out.TLS.AlwaysHTTPSPct = gaps.share(https, n, down, audit, at+"/tls", "always_https_count", "always_https_pct")
	out.TLS.TLS13Count, out.TLS.TLS13Pct = gaps.share(tls13, n, down, audit, at+"/tls", "tls_1_3_count", "tls_1_3_pct")
	out.DNSSECCount, out.DNSSECPct = gaps.share(dnssec, n, down, audit, at, "dnssec_count", "dnssec_pct")
	out.Firewall.ManagedRulesetCount, out.Firewall.ManagedRulesetPct = gaps.share(managed, n, down, audit, at+"/firewall", "managed_ruleset_count", "managed_ruleset_pct")
	out.Firewall.CustomRulesCount, out.Firewall.CustomRulesPct = gaps.share(custom, n, down, audit, at+"/firewall", "custom_rules_count", "custom_rules_pct")
	out.Firewall.RateLimitingCount, out.Firewall.RateLimitingPct = gaps.share(rate, n, down, audit, at+"/firewall", "rate_limiting_count", "rate_limiting_pct")
	out.Firewall.DDoSWeakenedPresent = gaps.present(weakened, at+"/firewall/ddos_weakened_present")
	return out, set
}
