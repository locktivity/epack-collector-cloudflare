package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

const (
	// simRosterPath is the cloudflare sandbox's roster in v1 form, which
	// cmd/derive in epack-collector-sandboxes converts from
	// sandboxes/cloudflare/roster.json and the refresh workflow commits here.
	simRosterPath    = "testdata/simulator/cloudflare.roster.json"
	simRecordingPath = "testdata/recordings/cloudflare.json"
)

func simBase(t testing.TB) *roster.Roster {
	t.Helper()
	r, err := roster.Load(simRosterPath)
	if err != nil {
		t.Fatal(err)
	}
	reals, err := r.Realizations()
	if err != nil {
		t.Fatal(err)
	}
	return reals[0].Roster
}

// simRecording loads the sandbox's recording: its answers by operation, the
// answers in the order they were recorded, and the moment it was made. The
// simulated runs use that moment as now, so the calls that carry a time find
// the answers recorded for them.
func simRecording(t testing.TB) (*simulate.Recorded, []collectortest.Response, time.Time) {
	t.Helper()
	rec, err := simulate.LoadRecorded(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := collectortest.LoadScenario(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		RecordedAt time.Time `json:"recorded_at"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	return rec, sc.Responses, meta.RecordedAt
}

// simID is a stable ID in the shape of Cloudflare's own, 32 hex digits.
func simID(kind, key string) string {
	sum := sha256.Sum256([]byte(kind + "/" + key))
	return hex.EncodeToString(sum[:16])
}

func simTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func simNames(item map[string]any, list string) []string {
	var names []string
	rows, _ := item[list].([]any)
	for _, row := range rows {
		if m, ok := row.(map[string]any); ok {
			if name, ok := m["name"].(string); ok {
				names = append(names, name)
			}
		}
	}
	return names
}

// simMember is a member as the member list holds one: a copy of the recorded
// member with the same role, so the role's permissions and the policy's
// resource group stay Cloudflare's own, with the roster's two-factor setting
// and an address on the SSO connector's domain for a member who signs in
// through SSO.
func simMember(rec *simulate.Recorded, status, key string, roles []string, mfa, sso bool, ssoDomain string) map[string]any {
	role := ""
	if len(roles) > 0 {
		role = roles[0]
	}
	m := rec.Like(cloudflare.OpListMembers, "result",
		func(item map[string]any) bool {
			return slices.Contains(simNames(item, "roles"), role) && item["status"] == status
		},
		func(item map[string]any) bool { return slices.Contains(simNames(item, "roles"), role) },
		func(item map[string]any) bool { return item["status"] == status },
	)
	email := "user-" + key + "@example.com"
	if sso {
		email = "member-" + key + "@" + ssoDomain
	}
	simulate.Set(m, "id", simID("member", key))
	simulate.Set(m, "status", status)
	simulate.Set(m, "email", email)
	simulate.Set(m, "user/email", email)
	simulate.Set(m, "user/two_factor_authentication_enabled", mfa)
	if status == cloudflare.MemberAccepted {
		simulate.Set(m, "user/id", simID("user", key))
	}
	return m
}

// simTokenWrites says whether a token as the token list holds one has a
// permission group that can change something.
func simTokenWrites(tok map[string]any) bool {
	policies, _ := tok["policies"].([]any)
	for _, p := range policies {
		policy, _ := p.(map[string]any)
		if slices.ContainsFunc(simNames(policy, "permission_groups"), func(name string) bool { return strings.HasSuffix(name, " Write") }) {
			return true
		}
	}
	return false
}

// newCloudflareSim answers every call a run makes for r, at now. It replays
// the sandbox's recording and builds again only the answers the roster
// decides: the account's two-factor setting, the accepted and pending
// members, the SSO connectors, and the account's tokens. Everything else
// fills the details artifact alone, and stays as recorded. With pageSize
// above zero, the member and token lists come in pages of that many, each
// page saying how many pages there are, as Cloudflare's do.
func newCloudflareSim(r *roster.Roster, now time.Time, rec *simulate.Recorded, recorded []collectortest.Response, pageSize int) []collectortest.Response {
	ssoDomain := "kit-zone-1.example"
	connectors := []any{}
	if r.Workspace.SingleSignOn {
		for _, c := range rec.Items(cloudflare.OpListSSOConnectors, "result") {
			if domain, ok := c["email_domain"].(string); ok && domain != "" {
				ssoDomain = domain
			}
			connectors = append(connectors, c)
		}
	}

	accepted := []any{}
	for _, a := range r.Accounts {
		if !a.Enabled {
			continue
		}
		accepted = append(accepted, simMember(rec, cloudflare.MemberAccepted, a.Key, a.Roles, len(a.Methods) > 0, slices.Contains(a.Logins, "sso"), ssoDomain))
	}
	pending := []any{}
	var invitations map[string]struct {
		Roles []string `json:"roles"`
	}
	simulate.Extra(r.Workspace.Extra, "invitations", &invitations)
	for _, key := range slices.Sorted(func(yield func(string) bool) {
		for key := range invitations {
			if !yield(key) {
				return
			}
		}
	}) {
		pending = append(pending, simMember(rec, cloudflare.MemberPending, "invited-"+key, invitations[key].Roles, false, false, ssoDomain))
	}

	tokens := []any{}
	for _, c := range r.Workspace.Credentials {
		var name string
		simulate.Extra(c.Extra, "name", &name)
		tok := rec.Like(cloudflare.OpListTokens, "result", func(item map[string]any) bool { return item["name"] == name })
		simulate.Set(tok, "id", simID("token", c.Key))
		// A token the roster gives other access than the sandbox's token of
		// that name takes the policies of a recorded token with that access.
		if writes := r.Terms.WorkspaceCredentialPermissions[c.Permissions] == roster.PermissionsWrite; writes != simTokenWrites(tok) {
			like := rec.Like(cloudflare.OpListTokens, "result", func(item map[string]any) bool { return simTokenWrites(item) == writes })
			simulate.Set(tok, "policies", like["policies"])
		}
		status := "active"
		if !c.Active {
			status = "disabled"
		}
		simulate.Set(tok, "status", status)
		if c.CreatedDaysAgo != nil {
			simulate.Set(tok, "issued_on", simTime(now.AddDate(0, 0, -*c.CreatedDaysAgo)))
		}
		if c.ExpiresInDays != nil {
			simulate.Set(tok, "expires_on", simTime(now.AddDate(0, 0, *c.ExpiresInDays)))
		} else {
			simulate.Drop(tok, "expires_on")
		}
		if c.LastUsedDaysAgo != nil {
			simulate.Set(tok, "last_used_on", simTime(now.AddDate(0, 0, -*c.LastUsedDaysAgo)))
		} else {
			simulate.Set(tok, "last_used_on", nil)
		}
		if len(c.AllowedSources) > 0 {
			simulate.Set(tok, "condition", map[string]any{"request_ip": map[string]any{"in": c.AllowedSources}})
		} else {
			simulate.Drop(tok, "condition")
		}
		tokens = append(tokens, tok)
	}

	// list answers a recorded first page with items, in as many pages as
	// pageSize makes of them.
	list := func(first collectortest.Response, items []any) []collectortest.Response {
		size := len(items)
		if pageSize > 0 && pageSize < size {
			size = pageSize
		}
		total := 1
		if size > 0 {
			total = (len(items) + size - 1) / size
		}
		pages := make([]collectortest.Response, total)
		for n := range total {
			page := first
			page.URL = strings.Replace(first.URL, "page=1&", "page="+strconv.Itoa(n+1)+"&", 1)
			chunk := items[n*size : min((n+1)*size, len(items))]
			body := rec.Body(first.Operation)
			body["result"] = chunk
			if info, ok := body["result_info"].(map[string]any); ok {
				info["page"], info["total_pages"] = n+1, total
				info["count"], info["total_count"] = len(chunk), len(items)
			}
			page.Body = simulate.JSON(body)
			pages[n] = page
		}
		return pages
	}

	out := make([]collectortest.Response, 0, len(recorded))
	for _, res := range recorded {
		switch res.Operation {
		case cloudflare.OpGetAccount:
			body := rec.Body(res.Operation)
			simulate.Set(body, "result/settings/enforce_twofactor", r.Workspace.MFARequired)
			res.Body = simulate.JSON(body)
			out = append(out, res)
		case cloudflare.OpListMembers:
			if strings.Contains(res.URL, "status="+cloudflare.MemberPending) {
				out = append(out, list(res, pending)...)
			} else {
				out = append(out, list(res, accepted)...)
			}
		case cloudflare.OpListSSOConnectors:
			body := rec.Body(res.Operation)
			body["result"] = connectors
			res.Body = simulate.JSON(body)
			out = append(out, res)
		case cloudflare.OpListTokens:
			out = append(out, list(res, tokens)...)
		default:
			out = append(out, res)
		}
	}
	return out
}

// simConfig reads the account at the audit level, as the sandbox does.
func simConfig() map[string]any {
	config := kitConfig()
	config["level"] = "audit"
	return config
}

// simHarness runs the collector against the simulated account and checks
// each answer's shape against the sandbox's recording.
func simHarness(t testing.TB, standing simulate.Differences) simulate.Harness {
	rec, recorded, now := simRecording(t)
	return simulate.Harness{
		Simulate: func(r *roster.Roster, pageSize int) []collectortest.Response {
			return newCloudflareSim(r, now, rec, recorded, pageSize)
		},
		Collect: func(t *testing.T, responses []collectortest.Response) componentsdk.InProcessResult {
			return simulate.InProcess(t, Spec("test", "simulator"), Run, componentsdk.InProcessOptions{
				Config: simConfig(), Secrets: kitSecrets(), Clock: func() time.Time { return now },
			}, responses)
		},
		Artifacts:  []simulate.Artifact{{Schema: roster.AccessPosture, Path: accessPath}},
		Standing:   standing,
		Recorded:   rec,
		Unrecorded: simUnrecorded,
		Coverage:   true,
		Uncompared: simUncompared,
	}
}

// simStanding are the differences every account shows. The collector leaves
// out what Cloudflare has no setting or field for, and what it does not work
// out yet (accessLeftOut in posture.go).
var simStanding = simulate.Same(simulate.Gap, "accessLeftOut in posture.go: Cloudflare has no setting or field for it, so the collector leaves it out with an unsupported gap.",
	"/sign_in/sso_required", "/sign_in/scim_enabled",
	"/members/external_members_present", "/members/external_member_count",
	"/connected_apps/app_count", "/connected_apps/apps_present",
).With(simulate.Same(simulate.Gap, "accessLeftOut in posture.go: member sign-ins are in the audit log, which the collector does not read for member activity, so it leaves these out with a not_read gap.",
	"/members/inactive_member_count", "/members/inactive_pct",
)).With(simulate.Same(simulate.Gap, "accessLeftOut in posture.go: every token names its permission groups, and the collector does not yet tell one that holds all of them, so it leaves these out with a not_read gap.",
	"/credentials/unrestricted_credential_count", "/credentials/unrestricted_pct",
))

var simUncompared = map[string]string{
	"/credentials/rotation_overdue_credential_count": simTokenAge,
	"/credentials/rotation_overdue_pct":              simTokenAge,
}

// simTokenAge says why the sandbox roster gives no rotation values.
const simTokenAge = "The sandbox roster leaves out when each token was issued, since the tokens age each day, so Derive gives no rotation values for it."

var simUnrecorded = map[string]string{}

func simScenarios(t testing.TB) []simulate.Scenario {
	return []simulate.Scenario{{Name: "sandbox", Roster: simBase(t)}}
}

// TestSimulatedAccounts runs the collector against an account simulated from
// each roster, and compares its access-posture values with the ones
// roster.Derive computes from the same roster. A value the collector reports
// otherwise fails unless it is listed with a verdict, and so does a listed
// one that goes away.
func TestSimulatedAccounts(t *testing.T) {
	simHarness(t, simStanding).Tenants(t, simScenarios(t))
}

// simRecordingVocabulary are the fields whose values the simulator sets from
// the roster, which must be spelled as Cloudflare spells them.
var simRecordingVocabulary = []string{
	"result[].status", "result[].roles[].name", "result[].policies[].effect", "result[].policies[].permission_groups[].name",
}

// simRecordingKnown lists the ways the simulator's answers for the sandbox
// roster are known to differ from the recording, with why each is left.
var simRecordingKnown = map[string]string{}

// TestSimulatorMatchesRecording compares the simulator's answers for the
// sandbox's roster with the sandbox's recording, so a field, type, count or
// vocabulary value the simulator gets wrong fails when a new recording
// comes in.
func TestSimulatorMatchesRecording(t *testing.T) {
	simulate.CheckRecording(t, simulate.Recording{
		Path: simRecordingPath,
		Options: collectortest.CompareOptions{
			Items:      "result",
			PageParams: []string{"page", "cursor"},
			Vocabulary: simRecordingVocabulary,
		},
		Known: simRecordingKnown,
		Simulate: func(t *testing.T, recordedAt time.Time) []collectortest.Response {
			rec, recorded, _ := simRecording(t)
			return newCloudflareSim(simBase(t), recordedAt, rec, recorded, 0)
		},
	})
}
