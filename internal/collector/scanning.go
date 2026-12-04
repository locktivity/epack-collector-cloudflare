package collector

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// severities are the ratings Cloudflare gives a finding, in lower case.
var severities = []string{"low", "moderate", "critical"}

// findingFacts is what one finding's answer settles.
type findingFacts struct {
	// open is whether the last scan still found it.
	open verdict
	// severity is its rating in lower case, and severityDoubt why that is
	// not known.
	severity      string
	severityDoubt error
	// since is when Cloudflare first found it, and sinceDoubt why that is
	// not known.
	since      time.Time
	sinceDoubt error
}

func weighFinding(list *cloudflare.Insights, item cloudflare.Insight) findingFacts {
	var f findingFacts
	switch item.Status {
	case "active":
		f.open = settled(true)
	case "resolved":
		f.open = settled(false)
	case "":
		f.open = unsettled(list.Missing("a finding's status"))
	default:
		f.open = unsettled(list.Unread("a finding status the collector does not recognize"))
	}

	switch severity := strings.ToLower(item.Severity); {
	case severity == "":
		f.severityDoubt = list.Missing("a finding's severity")
	case slices.Contains(severities, severity):
		f.severity = severity
	default:
		f.severityDoubt = list.Unread("a finding severity the collector does not recognize")
	}

	if item.Since == nil {
		f.sinceDoubt = list.Missing("a finding's since")
	} else if since, ok := instant(*item.Since); ok {
		f.since = since
	} else {
		f.sinceDoubt = list.Invalid("since", "is not a time")
	}
	return f
}

// listedFinding is a finding with the list it came from.
type listedFinding struct {
	cloudflare.Insight
	from *cloudflare.Insights
}

// listFindings reads the account's list of findings and each zone's, and
// returns every finding once. Cloudflare leaves out of the account's list
// some findings about a zone, and nothing in that answer says so, which is
// why each zone's own list is read too. A zone's list is short in the same
// way for a token without the zone group, so unless the token is seen to
// hold it each zone's list counts as one that could not be read, and its
// findings are kept. It also returns how many lists were read and how many
// could not be, with the last reason why.
func listFindings(ctx context.Context, client *cloudflare.Client, zones zoneSet, granted grants) (findings []listedFinding, read, unread int, cause error) {
	findings = []listedFinding{}
	seen := map[string]bool{}
	add := func(list *cloudflare.Insights, err error) {
		if err != nil {
			unread, cause = unread+1, err
			return
		}
		read++
		for _, item := range list.Items {
			if !seen[item.ID] {
				seen[item.ID] = true
				findings = append(findings, listedFinding{Insight: item, from: list})
			}
		}
	}
	add(client.ListInsights(ctx))
	if zones.listErr != nil {
		// With no list of zones, no zone's findings can be asked for.
		unread, cause = unread+1, zones.listErr
	}
	before := read
	for _, z := range zones.all {
		add(client.ListZoneInsights(ctx, z.ID))
	}
	if short := read - before; short > 0 {
		if why := granted.withheld(cloudflare.PermissionZoneInsightsRead, "some findings about a zone"); why != nil {
			unread, cause = unread+short, why
		}
	}
	return findings, read, unread, cause
}

// readInsights reads the Security Insights findings nobody has archived. A
// finding is open when the last scan still found it. It returns whether any
// is open, whether an open one is critical, the age of the oldest open one
// and, at the audit level, a row per finding. A list that could not be read
// may hold an open finding, a critical one or the oldest, so it leaves out
// every value it could change.
func readInsights(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, now time.Time, zones zoneSet, granted grants) *Insights {
	const at = "/scanning/insights"
	findings, read, unread, cause := listFindings(ctx, client, zones, granted)
	if read == 0 {
		// Neither the account's list nor any zone's was read.
		gaps.notCollected(cause, at)
		return nil
	}
	audit, internal := level.AtLeast(componentsdk.LevelAudit), level.AtLeast(componentsdk.LevelInternal)

	rows := make([]Finding, len(findings))
	var open, critical, aged tally
	oldest := 0
	for i, item := range findings {
		f := weighFinding(item.from, item.Insight)
		row := Finding{IssueClass: item.IssueClass, IssueType: item.IssueType, Since: rfc3339(item.Since)}
		if item.Status != "" {
			row.Status = &item.Status
		}
		if f.severityDoubt == nil {
			row.Severity = &f.severity
		}
		if internal {
			row.ID, row.Subject = item.ID, item.Subject
		}
		rows[i] = row
		if audit {
			rowAt := fmt.Sprintf("%s/findings/%d", at, i)
			if item.Status == "" {
				gaps.notCollected(f.open.cause, rowAt+"/status")
			}
			if f.severityDoubt != nil {
				gaps.notCollected(f.severityDoubt, rowAt+"/severity")
			}
			if f.sinceDoubt != nil {
				gaps.notCollected(f.sinceDoubt, rowAt+"/since")
			}
		}

		open.add(f.open)
		if !f.open.is(true) {
			continue
		}
		if f.severityDoubt != nil {
			critical.add(unsettled(f.severityDoubt))
		} else {
			critical.add(settled(f.severity == "critical"))
		}
		if f.sinceDoubt != nil {
			aged.add(unsettled(f.sinceDoubt))
		} else {
			oldest = max(oldest, int(now.Sub(f.since)/(24*time.Hour)))
		}
	}
	if unread > 0 {
		open.unknown, open.doubt = open.unknown+unread, cause
	}

	out := &Insights{OpenPresent: gaps.present(open, at+"/open_present")}
	if audit {
		out.Findings = rows
		if unread > 0 {
			gaps.partial(at+"/findings", unread, cause)
		}
		if open.unknown > 0 {
			gaps.partial(at+"/open_count", open.unknown, open.doubt)
		} else {
			out.OpenCount = &open.yes
		}
	}

	// A finding that may or may not be open could be the critical one, or
	// the oldest.
	if open.unknown > 0 {
		critical.unknown, critical.doubt = critical.unknown+open.unknown, open.doubt
		aged.unknown, aged.doubt = aged.unknown+open.unknown, open.doubt
	}
	out.CriticalOpenPresent = gaps.present(critical, at+"/critical_open_present")
	switch {
	case aged.unknown > 0:
		gaps.partial(at+"/oldest_open_days", aged.unknown, aged.doubt)
	case open.yes > 0:
		out.OldestOpenDays = &oldest
	}
	return out
}

// readZoneScanning reads, for each zone Cloudflare serves, whether
// client-side script monitoring is on, how many scripts it has seen, and how
// many API endpoints are saved to Endpoint Management. It returns the two
// rollups and, at the audit level, a row per zone.
func readZoneScanning(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, zones zoneSet) (*ClientSide, *APIShield, []ScannedZone) {
	const clientAt, apiAt, rowsAt = "/scanning/client_side", "/scanning/api_shield", "/scanning/zones"
	audit := level.AtLeast(componentsdk.LevelAudit)
	if zones.listErr != nil {
		gaps.notCollected(zones.listErr, clientAt)
		gaps.notCollected(zones.listErr, apiAt)
		if audit {
			gaps.notCollected(zones.listErr, rowsAt)
		}
		return nil, nil, nil
	}

	rows := make([]ScannedZone, len(zones.active))
	// A zone whose status the list lacks may be served too, so it counts as
	// unread in every value here.
	unsettledZones := tally{unknown: zones.unsettled, doubt: zones.doubt}
	enabled, counted, withEndpoints := unsettledZones, unsettledZones, unsettledZones
	scripts, endpoints := 0, 0
	for i, z := range zones.active {
		rowAt := fmt.Sprintf("%s/%d", rowsAt, i)
		row := ScannedZone{ZoneID: z.ID}

		var on verdict
		switch settings, err := client.GetClientSideSettings(ctx, z.ID); {
		case err != nil:
			on = unsettled(err)
		case settings.Enabled == nil:
			on = unsettled(settings.Missing("enabled"))
		default:
			on = settled(*settings.Enabled)
		}
		enabled.add(on)
		if row.ClientSideEnabled = on.value(); !on.known() && audit {
			gaps.notCollected(on.cause, rowAt+"/client_side_enabled")
		}

		if seen, err := client.ListClientSideScripts(ctx, z.ID); err != nil {
			counted.add(unsettled(err))
			if audit {
				gaps.notCollected(err, rowAt+"/client_side_script_count")
			}
		} else {
			row.ClientSideScriptCount = &seen.Count
			scripts += seen.Count
		}

		if saved, err := client.ListAPIOperations(ctx, z.ID); err != nil {
			withEndpoints.add(unsettled(err))
			if audit {
				gaps.notCollected(err, rowAt+"/saved_endpoint_count")
			}
		} else {
			row.SavedEndpointCount = &saved.Count
			endpoints += saved.Count
			withEndpoints.add(settled(saved.Count > 0))
		}
		rows[i] = row
	}

	total := len(zones.active)
	down := componentsdk.RoundDown
	clientSide, apiShield := &ClientSide{}, &APIShield{}
	clientSide.EnabledCount, clientSide.EnabledPct = gaps.share(enabled, total, down, audit, clientAt, "enabled_count", "enabled_pct")
	apiShield.ZonesWithEndpointsCount, apiShield.ZonesWithEndpointsPct = gaps.share(withEndpoints, total, down, audit, apiAt, "zones_with_endpoints_count", "zones_with_endpoints_pct")
	if !audit {
		return clientSide, apiShield, nil
	}
	if counted.unknown > 0 {
		gaps.partial(clientAt+"/script_count", counted.unknown, counted.doubt)
	} else {
		clientSide.ScriptCount = &scripts
	}
	if withEndpoints.unknown > 0 {
		gaps.partial(apiAt+"/saved_endpoint_count", withEndpoints.unknown, withEndpoints.doubt)
	} else {
		apiShield.SavedEndpointCount = &endpoints
	}
	if zones.unsettled > 0 {
		gaps.partial(rowsAt, zones.unsettled, zones.doubt)
	}
	return clientSide, apiShield, rows
}
