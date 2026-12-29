package collector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// replayChanged runs the collector at the audit level against the sandbox's
// recording with one call's answers rewritten, and returns the detailed
// artifact and the gaps recorded on it, by pointer. It covers the cases the
// sandbox does not hold, which the kit's faults cannot make from it.
func replayChanged(t *testing.T, operation string, rewrite func(envelope map[string]any)) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	return replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		operation: func(_ *collectortest.Response, envelope map[string]any) { rewrite(envelope) },
	})
}

// replayRewritten is replayChanged for several calls at once. Each rewrite
// can change its answer's body, and its status too.
func replayRewritten(t *testing.T, rewrites map[string]func(*collectortest.Response, map[string]any)) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	return replayRewrittenAt(t, "audit", rewrites)
}

// replayRewrittenAt is replayRewritten at the collection level given.
func replayRewrittenAt(t *testing.T, level string, rewrites map[string]func(*collectortest.Response, map[string]any)) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	_, responses, recordedAt := simRecording(t)
	changed := map[string]bool{}
	for i := range responses {
		rewrite, ok := rewrites[responses[i].Operation]
		if !ok {
			continue
		}
		var envelope map[string]any
		if err := json.Unmarshal([]byte(responses[i].Body), &envelope); err != nil {
			t.Fatal(err)
		}
		rewrite(&responses[i], envelope)
		body, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		responses[i].Body = string(body)
		changed[responses[i].Operation] = true
	}
	for operation := range rewrites {
		if !changed[operation] {
			t.Fatalf("the recording holds no answer to %s", operation)
		}
	}
	return replayAt(t, level, responses, recordedAt)
}

// replayResponses runs the collector at the audit level against the answers
// given, at the moment given, and returns the detailed artifact and the gaps
// recorded on it, by pointer.
func replayResponses(t *testing.T, responses []collectortest.Response, recordedAt time.Time) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	return replayAt(t, "audit", responses, recordedAt)
}

func replayAt(t *testing.T, level string, responses []collectortest.Response, recordedAt time.Time) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	config := kitConfig()
	config["level"] = level
	res := simulate.InProcess(t, Spec("test", "replayed"), Run, componentsdk.InProcessOptions{
		Config: config, Secrets: kitSecrets(), Clock: func() time.Time { return recordedAt },
	}, responses)
	if res.Result == nil {
		t.Fatalf("the run wrote no result and exited %d", res.ExitCode)
	}
	for _, finding := range res.Result.Checks {
		t.Errorf("output check: %+v", finding)
	}

	var details map[string]any
	for _, a := range res.Artifacts {
		if a.Path != artifactPath {
			continue
		}
		if err := json.Unmarshal(a.Data, &details); err != nil {
			t.Fatal(err)
		}
	}
	if details == nil {
		t.Fatal("the run wrote no detailed artifact")
	}
	gaps := map[string]componentsdk.Gap{}
	for _, gap := range res.Result.Gaps {
		if gap.Path == artifactPath {
			gaps[gap.Pointer] = gap
		}
	}
	return details, gaps
}

func at(t *testing.T, doc map[string]any, path ...string) any {
	t.Helper()
	var value any = doc
	for _, key := range path {
		object, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("/%s is not an object", strings.Join(path, "/"))
		}
		value = object[key]
	}
	return value
}

// finding is a Security Insights finding as Cloudflare lists one, found the
// given number of days before the recording.
func finding(t *testing.T, id, severity, status string, daysAgo int) map[string]any {
	t.Helper()
	_, _, recordedAt := simRecording(t)
	return map[string]any{
		"id": id, "issue_class": "example_check", "issue_type": "configuration_suggestion", "severity": severity, "status": status,
		"subject": "example.com", "dismissed": false, "since": recordedAt.AddDate(0, 0, -daysAgo).Format(time.RFC3339Nano),
	}
}

// withFindings replays the recording with the account's list of findings
// and the zone's rewritten to hold the ones given.
func withFindings(t *testing.T, account, zone []any) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	holding := func(findings []any) func(*collectortest.Response, map[string]any) {
		return func(_ *collectortest.Response, envelope map[string]any) {
			result := envelope["result"].(map[string]any)
			result["issues"] = append([]any{}, findings...)
			result["count"] = len(findings)
		}
	}
	return replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListInsights:     holding(account),
		cloudflare.OpListZoneInsights: holding(zone),
	})
}

// A finding is open while the last scan still finds it. The critical flag
// and the age come from the open ones, and every finding gets a row, with
// its ID and subject kept for the internal level.
func TestOpenFindingsGiveSeverityAndAge(t *testing.T) {
	details, gaps := withFindings(t, []any{
		finding(t, "one", "Critical", "active", 10),
		finding(t, "two", "Low", "active", 3),
		finding(t, "three", "Critical", "resolved", 400),
	}, nil)
	for pointer := range gaps {
		if strings.HasPrefix(pointer, "/scanning/insights") {
			t.Errorf("a gap at %s, want none", pointer)
		}
	}
	for name, want := range map[string]any{"open_present": true, "open_count": float64(2), "critical_open_present": true, "oldest_open_days": float64(10)} {
		if got := at(t, details, "scanning", "insights", name); got != want {
			t.Errorf("%s is %v, want %v", name, got, want)
		}
	}
	rows, _ := at(t, details, "scanning", "insights", "findings").([]any)
	if len(rows) != 3 {
		t.Fatalf("findings has %d rows, want 3", len(rows))
	}
	row := rows[2].(map[string]any)
	if row["severity"] != "critical" || row["status"] != "resolved" || row["issue_class"] != "example_check" {
		t.Errorf("the resolved finding's row is %v, want its severity, status and check", row)
	}
	if _, ok := row["id"]; ok {
		t.Errorf("the row holds an id at the audit level: %v", row)
	}
	if _, ok := row["subject"]; ok {
		t.Errorf("the row holds a subject at the audit level: %v", row)
	}
}

// An open finding whose severity the collector does not recognize could be
// a critical one, so the flag is left out and not answered no.
func TestFindingWithAnUnknownSeverityLeavesTheFlagOut(t *testing.T) {
	details, gaps := withFindings(t, []any{
		finding(t, "one", "Low", "active", 3),
		finding(t, "two", "Severe", "active", 5),
	}, nil)
	if got := at(t, details, "scanning", "insights", "critical_open_present"); got != nil {
		t.Errorf("critical_open_present is %v, want it left out", got)
	}
	for _, pointer := range []string{"/scanning/insights/critical_open_present", "/scanning/insights/findings/1/severity"} {
		if gap, ok := gaps[pointer]; !ok || gap.Code != componentsdk.CodeNotRead {
			t.Errorf("%s has gap %+v, want one coded not_read", pointer, gap)
		}
	}
	if got := at(t, details, "scanning", "insights", "open_count"); got != float64(2) {
		t.Errorf("open_count is %v, want 2", got)
	}
	if got := at(t, details, "scanning", "insights", "oldest_open_days"); got != float64(5) {
		t.Errorf("oldest_open_days is %v, want 5", got)
	}
}

// A finding whose status the collector does not recognize may or may not be
// open, so every value over the open ones is left out.
func TestFindingWithAnUnknownStatusLeavesTheRollupsOut(t *testing.T) {
	details, gaps := withFindings(t, []any{finding(t, "one", "Low", "muted", 3)}, nil)
	for _, name := range []string{"open_present", "open_count", "critical_open_present", "oldest_open_days"} {
		if got := at(t, details, "scanning", "insights", name); got != nil {
			t.Errorf("%s is %v, want it left out", name, got)
		}
		if gap, ok := gaps["/scanning/insights/"+name]; !ok || gap.Code != componentsdk.CodeNotRead {
			t.Errorf("%s has gap %+v, want one coded not_read", name, gap)
		}
	}
	rows, _ := at(t, details, "scanning", "insights", "findings").([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["status"] != "muted" {
		t.Errorf("findings is %v, want the one row with Cloudflare's own status", rows)
	}
}

// Cloudflare leaves out of the account's list some findings about a zone,
// which the zone's own list holds. A finding in both is counted once.
func TestFindingInBothListsIsCountedOnce(t *testing.T) {
	both := finding(t, "both", "Low", "active", 3)
	details, gaps := withFindings(t, []any{both}, []any{both, finding(t, "zone-only", "Critical", "active", 20)})
	for pointer := range gaps {
		if strings.HasPrefix(pointer, "/scanning/insights") {
			t.Errorf("a gap at %s, want none", pointer)
		}
	}
	for name, want := range map[string]any{"open_count": float64(2), "critical_open_present": true, "oldest_open_days": float64(20)} {
		if got := at(t, details, "scanning", "insights", name); got != want {
			t.Errorf("%s is %v, want %v", name, got, want)
		}
	}
	if rows, _ := at(t, details, "scanning", "insights", "findings").([]any); len(rows) != 2 {
		t.Errorf("findings has %d rows, want 2", len(rows))
	}
}

// A zone whose findings the token cannot list may hold an open finding, a
// critical one or the oldest. What the account's list shows still stands
// where it settles a value, and the rest is left out.
func TestZoneFindingsRefusedLeaveTheRollupsOut(t *testing.T) {
	details, gaps := replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListInsights: func(_ *collectortest.Response, envelope map[string]any) {
			result := envelope["result"].(map[string]any)
			result["issues"], result["count"] = []any{finding(t, "one", "Low", "active", 3)}, 1
		},
		cloudflare.OpListZoneInsights: func(resp *collectortest.Response, envelope map[string]any) {
			resp.Status = 403
			envelope["success"], envelope["result"] = false, nil
			envelope["errors"] = []any{map[string]any{"code": 10000, "message": "Authentication error"}}
		},
	})
	if got := at(t, details, "scanning", "insights", "open_present"); got != true {
		t.Errorf("open_present is %v, want true: the account's list holds an open finding", got)
	}
	for _, name := range []string{"open_count", "critical_open_present", "oldest_open_days", "findings"} {
		gap, ok := gaps["/scanning/insights/"+name]
		if !ok || gap.Operation != cloudflare.OpListZoneInsights {
			t.Errorf("%s has gap %+v, want one from %s", name, gap, cloudflare.OpListZoneInsights)
		}
	}
	for _, name := range []string{"open_count", "critical_open_present", "oldest_open_days"} {
		if got := at(t, details, "scanning", "insights", name); got != nil {
			t.Errorf("%s is %v, want it left out", name, got)
		}
	}
	if rows, _ := at(t, details, "scanning", "insights", "findings").([]any); len(rows) != 1 {
		t.Errorf("findings has %d rows, want the one the account's list holds", len(rows))
	}
}

// An application with no policy is one nobody signs in to, so it is listed
// and stays out of every value over the applications people sign in to.
func TestApplicationWithNoPolicyIsNotSignedInTo(t *testing.T) {
	details, gaps := replayChanged(t, cloudflare.OpListAccessApps, func(envelope map[string]any) {
		for _, app := range envelope["result"].([]any) {
			app.(map[string]any)["policies"] = []any{}
		}
	})
	for pointer := range gaps {
		if strings.HasPrefix(pointer, "/zero_trust/applications") {
			t.Errorf("a gap at %s, want none: an empty list is an answer", pointer)
		}
	}
	for name, want := range map[string]any{"sign_in_present": false, "sign_in_count": float64(0), "bypass_present": false, "open_to_everyone_present": false, "mfa_required_pct": nil, "session_duration_max_min": nil} {
		if got := at(t, details, "zero_trust", "applications", name); got != want {
			t.Errorf("%s is %v, want %v", name, got, want)
		}
	}
	row := at(t, details, "zero_trust", "applications", "inventory").([]any)[0].(map[string]any)
	if policies, ok := row["policies"].([]any); !ok || len(policies) != 0 || row["sign_in"] != false || row["mfa_required"] != nil {
		t.Errorf("the application's row is %v, want no policies, sign_in false and no mfa_required", row)
	}
}

// A zone Cloudflare does not serve yet is listed and not read: its settings
// are null with no gap, and every value taken over the active zones has
// nothing to count.
func TestZoneThatIsNotActiveIsListedAndNotRead(t *testing.T) {
	details, gaps := replayChanged(t, cloudflare.OpListZones, func(envelope map[string]any) {
		envelope["result"].([]any)[0].(map[string]any)["status"] = "pending"
	})
	for pointer := range gaps {
		if strings.HasPrefix(pointer, "/zones") || strings.HasPrefix(pointer, "/inventory/dns") || strings.HasPrefix(pointer, "/scanning") {
			t.Errorf("a gap at %s, want none: the zone is known not to be active", pointer)
		}
	}
	if got := at(t, details, "zones", "active_present"); got != false {
		t.Errorf("active_present is %v, want false", got)
	}
	if got := at(t, details, "zones", "total_count"); got != float64(1) {
		t.Errorf("total_count is %v, want 1", got)
	}
	for _, path := range [][]string{
		{"zones", "tls", "strict_pct"}, {"zones", "dnssec_pct"}, {"zones", "firewall", "managed_ruleset_pct"},
		{"inventory", "dns", "proxied_pct"}, {"scanning", "client_side", "enabled_pct"}, {"scanning", "api_shield", "zones_with_endpoints_pct"},
	} {
		if got := at(t, details, path...); got != nil {
			t.Errorf("/%s is %v, want null: no zone is active", strings.Join(path, "/"), got)
		}
	}
	if got := at(t, details, "zones", "firewall", "ddos_weakened_present"); got != false {
		t.Errorf("ddos_weakened_present is %v, want false", got)
	}
	row := at(t, details, "zones", "inventory").([]any)[0].(map[string]any)
	if row["status"] != "pending" || row["ssl_mode"] != nil || row["managed_rulesets"] != nil {
		t.Errorf("the zone's row is %v, want its status and no settings", row)
	}
}

// A job on a zone is listed with the zone it sits on, and its dataset counts
// among those exported, while only the account's job can export the audit
// log.
func TestLogpushJobOnAZone(t *testing.T) {
	details, _ := replayChanged(t, cloudflare.OpListLogpushJobs, func(envelope map[string]any) {
		// The recording holds the account's one job, and none on the zone.
		if jobs := envelope["result"].([]any); len(jobs) > 0 {
			jobs[0].(map[string]any)["enabled"] = false
			return
		}
		envelope["result"] = []any{map[string]any{"id": 7, "dataset": "http_requests", "enabled": true, "destination_conf": "r2://logs/http?account-id=abc"}}
	})
	if got := at(t, details, "logging", "logpush", "audit_logs_exported"); got != false {
		t.Errorf("audit_logs_exported is %v, want false: the account's job is switched off", got)
	}
	datasets, _ := at(t, details, "logging", "logpush", "datasets").([]any)
	if len(datasets) != 1 || datasets[0] != "http_requests" {
		t.Errorf("datasets is %v, want only http_requests", datasets)
	}
	rows := at(t, details, "logging", "logpush", "inventory").([]any)
	if len(rows) != 2 {
		t.Fatalf("the inventory has %d rows, want 2", len(rows))
	}
	job := rows[1].(map[string]any)
	if job["scope"] != "zone" || job["zone_id"] == nil || job["destination_kind"] != "r2" {
		t.Errorf("the zone's job is %v, want scope zone, its zone_id and destination_kind r2", job)
	}
}

// withoutGroup takes a permission group away from every token the account's
// list holds, the collector's own among them.
func withoutGroup(name string) func(*collectortest.Response, map[string]any) {
	return func(_ *collectortest.Response, envelope map[string]any) {
		for _, token := range envelope["result"].([]any) {
			for _, policy := range token.(map[string]any)["policies"].([]any) {
				held := policy.(map[string]any)["permission_groups"].([]any)
				kept := []any{}
				for _, group := range held {
					if group.(map[string]any)["name"] != name {
						kept = append(kept, group)
					}
				}
				policy.(map[string]any)["permission_groups"] = kept
			}
		}
	}
}

func emptied(_ *collectortest.Response, envelope map[string]any) {
	envelope["result"] = []any{}
}

// Cloudflare answers a token without Cloudflare Tunnel Read with an empty
// list of tunnels and no error, as the sandbox's probe showed. The collector
// can see its own token lacks the group, so it does not read that as an
// account with no tunnel.
func TestEmptyTunnelListFromATokenWithoutTheGroupIsNotRead(t *testing.T) {
	details, gaps := replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListTokens:  withoutGroup(cloudflare.PermissionTunnelRead),
		cloudflare.OpListTunnels: emptied,
	})
	if got := at(t, details, "zero_trust", "tunnels"); got != nil {
		t.Errorf("tunnels is %v, want it left out", got)
	}
	if gap, ok := gaps["/zero_trust/tunnels"]; !ok || gap.Code != componentsdk.CodePermissionDenied || gap.Operation != cloudflare.OpListTokens {
		t.Errorf("tunnels has gap %+v, want permission_denied from the token list", gap)
	}

	// With the group, an empty list is an account with no tunnel.
	details, gaps = replayChanged(t, cloudflare.OpListTunnels, func(envelope map[string]any) { envelope["result"] = []any{} })
	if got := at(t, details, "zero_trust", "tunnels", "tunnels_present"); got != false {
		t.Errorf("tunnels_present is %v, want false", got)
	}
	if gap, ok := gaps["/zero_trust/tunnels"]; ok {
		t.Errorf("tunnels has gap %+v, want none", gap)
	}
}

// The list of Workers scripts is empty in the same way for a token without
// Workers Scripts Read.
func TestEmptyWorkersListFromATokenWithoutTheGroupIsNotRead(t *testing.T) {
	details, gaps := replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListTokens:         withoutGroup(cloudflare.PermissionWorkersScriptsRead),
		cloudflare.OpListWorkersScripts: emptied,
	})
	if got := at(t, details, "inventory", "workers"); got != nil {
		t.Errorf("workers is %v, want it left out", got)
	}
	if gap, ok := gaps["/inventory/workers"]; !ok || gap.Code != componentsdk.CodePermissionDenied {
		t.Errorf("workers has gap %+v, want permission_denied", gap)
	}
}

// A zone's list of findings is short, with no error, for a token without
// Zone Security Center Insights Read: the probe's token was listed 2 of 4.
// The findings it was listed are kept, and every value a hidden finding
// could change is left out.
func TestZoneFindingsFromATokenWithoutTheGroupLeaveTheRollupsOut(t *testing.T) {
	details, gaps := replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListTokens: withoutGroup(cloudflare.PermissionZoneInsightsRead),
		cloudflare.OpListZoneInsights: func(_ *collectortest.Response, envelope map[string]any) {
			result := envelope["result"].(map[string]any)
			result["issues"] = result["issues"].([]any)[:2]
			result["count"] = 2
		},
	})
	if got := at(t, details, "scanning", "insights", "open_present"); got != true {
		t.Errorf("open_present is %v, want true: the token was listed open findings", got)
	}
	for _, name := range []string{"open_count", "critical_open_present", "oldest_open_days"} {
		if got := at(t, details, "scanning", "insights", name); got != nil {
			t.Errorf("%s is %v, want it left out", name, got)
		}
		if gap, ok := gaps["/scanning/insights/"+name]; !ok || gap.Code != componentsdk.CodePermissionDenied {
			t.Errorf("%s has gap %+v, want permission_denied", name, gap)
		}
	}
	if rows, _ := at(t, details, "scanning", "insights", "findings").([]any); len(rows) != 2 {
		t.Errorf("findings has %d rows, want the 2 the token was listed", len(rows))
	}
}

// Cloudflare answers three calls 401, and not 403, to a token that lacks
// their permission group, as the probe showed: KV namespaces, D1 databases
// and a tunnel's configuration. Their gaps say a permission is missing and
// not that the token was rejected.
func TestUnauthorizedFromACallThatMeansAMissingPermission(t *testing.T) {
	unauthorized := func(code int) func(*collectortest.Response, map[string]any) {
		return func(resp *collectortest.Response, envelope map[string]any) {
			resp.Status = 401
			envelope["success"], envelope["result"] = false, nil
			envelope["errors"] = []any{map[string]any{"code": code, "message": "Authentication error"}}
		}
	}
	_, gaps := replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListKVNamespaces: unauthorized(10000),
		cloudflare.OpListD1Databases:  unauthorized(10000),
		cloudflare.OpGetTunnelConfig:  unauthorized(1001),
	})
	for _, pointer := range []string{"/inventory/kv", "/inventory/d1", "/zero_trust/tunnels/hostnames_present"} {
		if gap, ok := gaps[pointer]; !ok || gap.Code != componentsdk.CodePermissionDenied {
			t.Errorf("%s has gap %+v, want permission_denied", pointer, gap)
		}
	}
}

// asUserToken rewrites the recording so the sign-in finds a token a user
// owns: Cloudflare refuses to verify it as the account's, and verifies it as
// a user's. The other answers stay as recorded.
func asUserToken(t *testing.T, rewrites map[string]func(*collectortest.Response, map[string]any)) (map[string]any, map[string]componentsdk.Gap) {
	t.Helper()
	_, recorded, recordedAt := simRecording(t)
	var responses []collectortest.Response
	for _, resp := range recorded {
		rewrite, ok := rewrites[resp.Operation]
		if ok {
			var envelope map[string]any
			if err := json.Unmarshal([]byte(resp.Body), &envelope); err != nil {
				t.Fatal(err)
			}
			rewrite(&resp, envelope)
			body, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body = string(body)
		}
		if resp.Operation != cloudflare.OpVerifyToken {
			responses = append(responses, resp)
			continue
		}
		asUser := resp
		asUser.URL = "https://api.cloudflare.com/client/v4/user/tokens/verify"
		resp.Status = 403
		resp.Body = `{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"messages":[],"result":null}`
		responses = append(responses, resp, asUser)
	}
	return replayResponses(t, responses, recordedAt)
}

// The collector cannot see the permission groups of a token a user owns. It
// keeps what Cloudflare lists it, since a row is proof of access, and leaves
// out the counts a hidden finding could change.
func TestUserTokenKeepsWhatItIsListedAndLeavesTheFindingCountsOut(t *testing.T) {
	details, gaps := asUserToken(t, nil)
	if got := at(t, details, "zero_trust", "tunnels", "tunnels_present"); got != true {
		t.Errorf("tunnels_present is %v, want true: the token was listed tunnels", got)
	}
	if rows, _ := at(t, details, "inventory", "workers", "scripts").([]any); len(rows) != 1 {
		t.Errorf("workers lists %d scripts, want the 1 the token was listed", len(rows))
	}
	if got := at(t, details, "scanning", "insights", "open_present"); got != true {
		t.Errorf("open_present is %v, want true: the token was listed open findings", got)
	}
	for _, name := range []string{"open_count", "critical_open_present", "oldest_open_days"} {
		if got := at(t, details, "scanning", "insights", name); got != nil {
			t.Errorf("%s is %v, want it left out", name, got)
		}
		if gap, ok := gaps["/scanning/insights/"+name]; !ok || gap.Code != componentsdk.CodePermissionDenied {
			t.Errorf("%s has gap %+v, want permission_denied", name, gap)
		}
	}
	if rows, _ := at(t, details, "scanning", "insights", "findings").([]any); len(rows) != 4 {
		t.Errorf("findings has %d rows, want the 4 the token was listed", len(rows))
	}
}

// From a token whose groups the collector cannot see, an empty list of
// tunnels or of Workers scripts may be Cloudflare not showing them, so
// neither is read as none.
func TestUserTokenDoesNotReadAnEmptyListAsNone(t *testing.T) {
	details, gaps := asUserToken(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListTunnels:        emptied,
		cloudflare.OpListWorkersScripts: emptied,
	})
	for pointer, path := range map[string][]string{"/zero_trust/tunnels": {"zero_trust", "tunnels"}, "/inventory/workers": {"inventory", "workers"}} {
		if got := at(t, details, path...); got != nil {
			t.Errorf("%s is %v, want it left out", pointer, got)
		}
		if gap, ok := gaps[pointer]; !ok || gap.Code != componentsdk.CodePermissionDenied {
			t.Errorf("%s has gap %+v, want permission_denied", pointer, gap)
		}
	}
}

// An account's token that cannot list the account's tokens cannot show the
// collector its own groups either, so the same values are left out, and the
// gap names the list Cloudflare refused.
func TestTokenListRefusedLeavesTheFindingCountsOut(t *testing.T) {
	details, gaps := replayRewritten(t, map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListTokens: func(resp *collectortest.Response, envelope map[string]any) {
			resp.Status = 403
			envelope["success"], envelope["result"] = false, nil
			envelope["errors"] = []any{map[string]any{"code": 9109, "message": "Unauthorized to access requested resource"}}
		},
	})
	if got := at(t, details, "scanning", "insights", "open_present"); got != true {
		t.Errorf("open_present is %v, want true", got)
	}
	gap, ok := gaps["/scanning/insights/open_count"]
	if !ok || gap.Code != componentsdk.CodePermissionDenied || gap.Operation != cloudflare.OpListTokens {
		t.Errorf("open_count has gap %+v, want permission_denied from the token list", gap)
	}
	if got := at(t, details, "zero_trust", "tunnels", "tunnels_present"); got != true {
		t.Errorf("tunnels_present is %v, want true: the token was listed tunnels", got)
	}
}

// Cloudflare names a new account after its owner's email address until
// someone renames it. An address is written only at the internal level, so
// below it such a name is null, with no gap, and a name without one is
// written at every level.
func TestAccountNameThatHoldsAnAddressIsWrittenOnlyAtTheInternalLevel(t *testing.T) {
	named := map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpGetAccount: func(_ *collectortest.Response, envelope map[string]any) {
			envelope["result"].(map[string]any)["name"] = "Owner@example.com's Account"
		},
	}
	for level, want := range map[string]any{"trust": nil, "audit": nil, "internal": "Owner@example.com's Account"} {
		details, gaps := replayRewrittenAt(t, level, named)
		if got := at(t, details, "account", "name"); got != want {
			t.Errorf("at %s the name is %v, want %v", level, got, want)
		}
		if gap, ok := gaps["/account/name"]; ok {
			t.Errorf("at %s the name has gap %+v, want none", level, gap)
		}
	}
	details, _ := replayRewrittenAt(t, "trust", map[string]func(*collectortest.Response, map[string]any){})
	if got := at(t, details, "account", "name"); got != kitAccountName {
		t.Errorf("a name with no address is %v at trust, want %q", got, kitAccountName)
	}
}

// An access review matches each member and seat holder to a person, so their
// addresses are written from the audit level. Who took an action, such as
// making a token, stays at the internal level.
func TestMembersAndSeatHoldersAreNamedFromTheAuditLevel(t *testing.T) {
	named := map[string]func(*collectortest.Response, map[string]any){
		cloudflare.OpListMembers: func(_ *collectortest.Response, envelope map[string]any) {
			for _, m := range envelope["result"].([]any) {
				user, _ := m.(map[string]any)["user"].(map[string]any)
				if user != nil {
					user["first_name"], user["last_name"] = "Ada", "Doe"
				}
			}
		},
		cloudflare.OpListAccessUsers: func(_ *collectortest.Response, envelope map[string]any) {
			for _, u := range envelope["result"].([]any) {
				u.(map[string]any)["name"] = "Ada Doe"
			}
		},
	}
	rows := func(level string, path ...string) []any {
		details, _ := replayRewrittenAt(t, level, named)
		list, _ := at(t, details, path...).([]any)
		if len(list) == 0 {
			t.Fatalf("at %s, %v has no rows", level, path)
		}
		return list
	}
	for _, level := range []string{"audit", "internal"} {
		for _, path := range [][]string{{"members", "inventory"}, {"zero_trust", "seats", "inventory"}} {
			for i, row := range rows(level, path...) {
				if email, _ := row.(map[string]any)["email"].(string); email == "" {
					t.Errorf("at %s, row %d of %v has no email address", level, i, path)
				}
				pending := row.(map[string]any)["status"] == cloudflare.MemberPending
				if name := row.(map[string]any)["name"]; name != "Ada Doe" && !pending {
					t.Errorf("at %s, row %d of %v has the name %v, want Ada Doe", level, i, path, name)
				}
			}
		}
	}
	for level, want := range map[string]bool{"audit": false, "internal": true} {
		for i, row := range rows(level, "api_tokens", "inventory") {
			if _, got := row.(map[string]any)["creator_email"]; got != want {
				t.Errorf("at %s, token %d has a creator_email: %v, want %v", level, i, got, want)
			}
		}
	}
}
