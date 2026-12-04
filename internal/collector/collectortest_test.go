package collector

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// kitOperations are the calls the collector makes, each of which the
// recording holds.
var kitOperations = []string{
	cloudflare.OpVerifyToken,
	cloudflare.OpGetAccount,
	cloudflare.OpGetAccessOrganization,
	cloudflare.OpListIdentityProviders,
	cloudflare.OpListAccessGroups,
	cloudflare.OpListAccessPolicies,
	cloudflare.OpListAccessApps,
	cloudflare.OpListAccessUsers,
	cloudflare.OpListServiceTokens,
	cloudflare.OpListAccessRequests,
	cloudflare.OpGetAccessRequest,
	cloudflare.OpListTunnels,
	cloudflare.OpGetTunnelConfig,
	cloudflare.OpListInfrastructureTargets,
	cloudflare.OpListSSOConnectors,
	cloudflare.OpListMembers,
	cloudflare.OpListTokens,
	cloudflare.OpListAPIKeyEvents,
	cloudflare.OpListAuditLogs,
	cloudflare.OpListZones,
	cloudflare.OpGetZoneSetting,
	cloudflare.OpGetDNSSEC,
	cloudflare.OpGetZoneRuleset,
	cloudflare.OpListLogpushJobs,
	cloudflare.OpListBuckets,
	cloudflare.OpGetBucketLock,
	cloudflare.OpListNotificationPolicies,
	cloudflare.OpListDNSRecords,
	cloudflare.OpListWorkersScripts,
	cloudflare.OpListKVNamespaces,
	cloudflare.OpListD1Databases,
	cloudflare.OpListInsights,
	cloudflare.OpListZoneInsights,
	cloudflare.OpGetClientSideSettings,
	cloudflare.OpListClientSideScripts,
	cloudflare.OpListAPIOperations,
}

// kitOmissions are the settings Cloudflare leaves out of the Zero Trust
// organization's answer until someone makes them. mfa_required_for_all_apps
// is one more, which the sandbox's answer lacks, so the kit has no key to
// drop and needs no entry for it.
var kitOmissions = []collectortest.Omission{
	{Operation: cloudflare.OpGetAccessOrganization, Field: "/result/user_seat_expiration_inactive_time", Reason: "An organization whose seats never expire has no such key. The sandbox's answer lacked it until the setting was made."},
	{Operation: cloudflare.OpGetAccessOrganization, Field: "/result/session_duration", Reason: "A new organization's answer has no session_duration until someone sets a default, as the sandbox's audit log shows for the answer that created it."},
	{Operation: cloudflare.OpListAccessApps, Field: "/result/*/policies/*/approval_required", Reason: "A policy that needs no approver has no such key. Of the sandbox's policies only the one that needs approval holds it."},
	{Operation: cloudflare.OpListAccessApps, Field: "/result/*/policies/*/session_duration", Reason: "A policy that sets no session length of its own has no such key, as the sandbox's bypass and service token policies show, and the application's length applies."},
	{Operation: cloudflare.OpGetTunnelConfig, Field: "/result/config/ingress/*/originRequest", Reason: "An ingress rule that sets nothing for its origin requests has no such block, as one of the sandbox's two hostnames shows, and asks for no Access token."},
	{Operation: cloudflare.OpGetTunnelConfig, Field: "/result/config/ingress/*/originRequest/access", Reason: "An origin request block can set other things and no Access requirement. Cloudflare's tunnel configuration reference gives access as optional, and the sandbox holds no such rule."},
	{Operation: cloudflare.OpGetTunnelConfig, Field: "/result/config/ingress/*/hostname", Reason: "The rule that catches every other request has no hostname, as the sandbox's last rule shows, and is not a hostname to count."},
	{Operation: cloudflare.OpGetZoneRuleset, Field: "/result/rules", Reason: "Cloudflare's API description does not require rules of a ruleset's answer, so an entry point that holds none can come without the key."},
	{Operation: cloudflare.OpGetZoneRuleset, Field: "/result/rules/*/action_parameters/overrides/sensitivity_level", Reason: "Every part of an override is optional in Cloudflare's API description. One that changes only the action, or only one rule, sets no sensitivity for the whole ruleset."},
	{Operation: cloudflare.OpListAuditLogs, Field: "/result/*/raw", Reason: "An entry Cloudflare writes for itself, such as a sign-in or its second entry for a token change, carries no request, as a quarter of the sandbox's entries show."},
	{Operation: cloudflare.OpListTokens, Field: "/result/*/last_used_on", Reason: "A token that was never used holds null there, as six of the sandbox's eight show."},
	{Operation: cloudflare.OpListTokens, Field: "/result/*/expires_on", Reason: "A token with no expiry has no such key, as seven of the sandbox's eight show."},
	{Operation: cloudflare.OpListTokens, Field: "/result/*/condition", Reason: "A token that can be used from any address has no such key, as seven of the sandbox's eight show."},
	{Operation: cloudflare.OpListServiceTokens, Field: "/result/*/last_seen_at", Reason: "A service token that was never used has no such key, as one of the sandbox's two shows."},
	{Operation: cloudflare.OpGetAccessRequest, Field: "/result/events/*/session_duration_seconds", Reason: "A decision that lets nobody in grants no time, so a denial's event has no such key, as the sandbox's shows."},
	{Operation: cloudflare.OpGetAccessOrganization, Field: "/result/warp_auth_session_duration", Reason: "A new organization's answer has no warp_auth_session_duration until someone sets one, as the sandbox's audit log shows for the answer that created it."},
}

// kitPopulations are the lists whose emptying is a real answer.
var kitPopulations = []collectortest.Population{
	{Operation: cloudflare.OpListIdentityProviders, List: "/result", Reason: "An organization with no identity provider answers with an empty list."},
	{Operation: cloudflare.OpListAccessGroups, List: "/result", Reason: "An organization with no Access group answers with an empty list."},
	{Operation: cloudflare.OpListAccessPolicies, List: "/result", Reason: "An organization with no reusable policy answers with an empty list."},
	{Operation: cloudflare.OpListAccessApps, List: "/result", Reason: "An organization with no Access application answers with an empty list."},
	{Operation: cloudflare.OpListAccessUsers, List: "/result", Reason: "An organization nobody has signed in to answers with an empty list."},
	{Operation: cloudflare.OpListTunnels, List: "/result", Reason: "An account with no tunnel answers with an empty list."},
	{Operation: cloudflare.OpListSSOConnectors, List: "/result", Reason: "An account with no dashboard SSO connector answers with an empty list."},
	{Operation: cloudflare.OpListAuditLogs, List: "/result", Reason: "A window in which nothing changed answers with an empty list."},
	{Operation: cloudflare.OpListZones, List: "/result", Reason: "An account with no zone the token can read answers with an empty list."},
	{Operation: cloudflare.OpListLogpushJobs, List: "/result", Reason: "An account or a zone with no Logpush job answers with an empty list, as the sandbox's zone does."},
	{Operation: cloudflare.OpListBuckets, List: "/result/buckets", Reason: "An account with no R2 bucket answers with an empty list."},
	{Operation: cloudflare.OpGetBucketLock, List: "/result/rules", Reason: "A bucket with no lock answers with an empty list, as one of the sandbox's two does."},
	{Operation: cloudflare.OpListNotificationPolicies, List: "/result", Reason: "An account with no notification policy answers with an empty list."},
	{Operation: cloudflare.OpListDNSRecords, List: "/result", Reason: "A zone with no DNS record answers with an empty list."},
	{Operation: cloudflare.OpListWorkersScripts, List: "/result", Reason: "An account with no Workers script answers with an empty list."},
	{Operation: cloudflare.OpListKVNamespaces, List: "/result", Reason: "An account with no KV namespace answers with an empty list."},
	{Operation: cloudflare.OpListD1Databases, List: "/result", Reason: "An account with no D1 database answers with an empty list."},
	{Operation: cloudflare.OpListZoneInsights, List: "/result/issues", Reason: "A zone with no finding answers with an empty list, as the sandbox's did before its first scan."},
	{Operation: cloudflare.OpListAPIOperations, List: "/result", Reason: "A zone with no endpoint saved to Endpoint Management answers with an empty list."},
	{Operation: cloudflare.OpGetZoneRuleset, List: "/result/rules", Reason: "An entry point whose rules have all been deleted holds none."},
	{Operation: cloudflare.OpListAPIKeyEvents, List: "/result", Reason: "A window in which nobody used a Global API Key answers with an empty list."},
	{Operation: cloudflare.OpGetTunnelConfig, List: "/result/config/ingress", Reason: "A tunnel with no ingress rule answers with an empty list, and has no hostname to count."},
	{Operation: cloudflare.OpListInfrastructureTargets, List: "/result", Reason: "An account with no infrastructure target answers with an empty list."},
	{Operation: cloudflare.OpListServiceTokens, List: "/result", Reason: "An organization with no service token answers with an empty list."},
	{Operation: cloudflare.OpListAccessRequests, List: "/result", Reason: "A window with no request for access answers with an empty list, as the sandbox's did before its first request."},
	{Operation: cloudflare.OpListAccessApps, List: "/result/*/allowed_idps", Reason: "An application that accepts every identity provider answers with an empty list, as five of the sandbox's do."},
	{Operation: cloudflare.OpListAccessApps, List: "/result/*/policies", Reason: "An application with no policy answers with an empty list, as the sandbox's unused-app does, and nobody signs in to it."},
	{Operation: cloudflare.OpListAccessApps, List: "/result/*/policies/*/require", Reason: "A policy with no requirement answers with an empty list, as most of the sandbox's do."},
}

// kitSemantics are the faults that carry a meaning. The sign-in asks
// Cloudflare whether the token is one the account owns, and then whether a
// user owns it. A refusal of both is a rejected token whatever status each
// carries, so the run fails with auth_failed and exits 3.
var kitSemantics = []collectortest.Semantic{
	{Operation: cloudflare.OpVerifyToken, Fault: "403", Meaning: "Cloudflare does not accept the token", ExpectFailure: componentsdk.CodeAuthFailed},
	{Operation: cloudflare.OpVerifyToken, Fault: "404", Meaning: "Cloudflare does not accept the token", ExpectFailure: componentsdk.CodeAuthFailed},
	// Cloudflare answers these three calls 401, and not 403, to a token that
	// lacks their permission group, as the sandbox's probe showed, so their
	// gaps say a permission is missing.
	{Operation: cloudflare.OpListKVNamespaces, Fault: "401", Meaning: "the token lacks Workers KV Storage Read"},
	{Operation: cloudflare.OpListD1Databases, Fault: "401", Meaning: "the token lacks D1 Read"},
	{Operation: cloudflare.OpGetTunnelConfig, Fault: "401", Meaning: "the token lacks Cloudflare Tunnel Read"},
}

// TestCollectorKit runs the collector against the scenario recorded from the
// sandbox, then injects faults into each operation's calls and checks the
// output against the schema, every collection level, and the credential and
// sensitivity rules. The suite holds no scenario written by hand, since the
// kit's answers copy a recording, so it has nothing to run until
// testdata/recordings/cloudflare.json exists.
func TestCollectorKit(t *testing.T) {
	collectortest.Run(t, collectortest.Suite{
		Spec:      Spec("test", "collectortest"),
		Run:       Run,
		Config:    kitConfig(),
		Secrets:   kitSecrets(),
		Scenarios: kitRecordings(t, "cloudflare"),
		// The sign-in is the only call whose failure may fail the run.
		Required:   []string{cloudflare.OpVerifyToken},
		Operations: kitOperations,
		// Every gap a fault leaves names the faulted call, since the client
		// builds its errors with componentsdk.ResponseError.
		GapOperations: true,
		Omissions:     kitOmissions,
		Semantics:     kitSemantics,
		Populations:   kitPopulations,
	})
}

// kitRecordings loads the scenarios TestRecord in record_test.go records
// from sandboxes, and logs each one not recorded yet.
func kitRecordings(t *testing.T, names ...string) []collectortest.Scenario {
	t.Helper()
	var out []collectortest.Scenario
	for _, name := range names {
		path := filepath.Join("testdata", "recordings", name+".json")
		sc, err := collectortest.LoadScenario(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			t.Logf("no recording at %s yet", path)
		case err != nil:
			t.Fatal(err)
		default:
			out = append(out, sc)
		}
	}
	return out
}

func TestParseConfig(t *testing.T) {
	cases := map[string]struct {
		config map[string]any
		want   Config
	}{
		"the default window":  {map[string]any{"account_id": kitAccountID}, Config{AccountID: kitAccountID, EventsDays: 90}},
		"a window from JSON":  {map[string]any{"account_id": kitAccountID, "events_days": float64(30)}, Config{AccountID: kitAccountID, EventsDays: 30}},
		"a window from a map": {map[string]any{"account_id": kitAccountID, "events_days": 7}, Config{AccountID: kitAccountID, EventsDays: 7}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ParseConfig(tc.config)
			if err != nil || got != tc.want {
				t.Errorf("ParseConfig gave %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestRunRejectsInvalidConfiguration(t *testing.T) {
	cases := map[string]struct {
		config  map[string]any
		secrets map[string]string
	}{
		"no account_id":                  {map[string]any{"level": "internal"}, kitSecrets()},
		"account_id not a string":        {map[string]any{"account_id": 42}, kitSecrets()},
		"events_days not a whole number": {map[string]any{"account_id": kitAccountID, "events_days": 1.5}, kitSecrets()},
		"events_days below 1":            {map[string]any{"account_id": kitAccountID, "events_days": 0}, kitSecrets()},
		"a key the collector lacks":      {map[string]any{"account_id": kitAccountID, "organization": "example-org"}, kitSecrets()},
		"no token":                       {kitConfig(), nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := componentsdk.RunInProcess(Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
				Config:  tc.config,
				Secrets: tc.secrets,
			})
			if res.ExitCode != 2 || res.Failure == nil || res.Failure.Code != componentsdk.CodeConfigInvalid {
				t.Errorf("exit %d, failure %+v; want exit 2 with config_invalid", res.ExitCode, res.Failure)
			}
		})
	}
}

// TestConformanceListsEveryCredential checks that conformance-secrets in
// ci.yaml and CONFORMANCE_SECRETS in the Makefile each list every variable
// the kit passes a credential in. Conformance gives a canary value only to
// the variables they list.
func TestConformanceListsEveryCredential(t *testing.T) {
	want := slices.Sorted(maps.Keys(kitSecrets()))
	for file, key := range map[string]string{
		"../../.github/workflows/ci.yaml": "conformance-secrets:",
		"../../Makefile":                  "CONFORMANCE_SECRETS :=",
	} {
		raw, err := os.ReadFile(filepath.FromSlash(file))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), key); ok {
				got = strings.Fields(strings.Trim(value, ` "'`))
				slices.Sort(got)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s lists %v after %s, want the kit's credentials %v", file, got, key, want)
		}
	}
}
