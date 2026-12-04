package collector

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"
)

// The simulated matrix varies the sandbox's read-only member, the account's
// sign-in settings, and the sandbox's read-only token along the axes below.
// Each one-at-a-time row changes one setting, so a difference it shows
// belongs to that setting and is listed in simMatrixAlone. The pairwise rows
// put every two settings together at least once, and a difference none of a
// row's settings shows alone must be listed in a Together rule.

// simMatrixBase is the sandbox with every token issued 30 days ago, so the
// rotation values are derived too.
func simMatrixBase(t testing.TB) *roster.Roster {
	t.Helper()
	r := simBase(t)
	for i := range r.Workspace.Credentials {
		r.Workspace.Credentials[i].CreatedDaysAgo = new(30)
	}
	return r
}

func onReadOnlyMember(change func(*roster.Account)) func(*roster.Roster) {
	return simulate.OnAccount("readonly", change)
}

func onReaderToken(change func(*roster.MachineCredential)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		i := slices.IndexFunc(r.Workspace.Credentials, func(m roster.MachineCredential) bool { return m.Key == "reader" })
		change(&r.Workspace.Credentials[i])
	}
}

func simMatrixAxes() []roster.Axis {
	return []roster.Axis{
		{Name: "member_role", Values: []roster.Value{
			{Name: "read_only"},
			{Name: "administrator", Change: onReadOnlyMember(func(a *roster.Account) { a.Roles = []string{"Administrator"} })},
			{Name: "super_administrator", Change: onReadOnlyMember(func(a *roster.Account) { a.Roles = []string{"Super Administrator - All Privileges"} })},
			{Name: "one_zone", Change: onReadOnlyMember(func(a *roster.Account) { a.Roles = []string{"Domain Administrator"} })},
		}},
		{Name: "member_two_factor", Values: []roster.Value{
			{Name: "off"},
			{Name: "on", Change: onReadOnlyMember(func(a *roster.Account) { a.Methods = []string{"totp"} })},
		}},
		{Name: "member_sign_in", Values: []roster.Value{
			{Name: "password"},
			{Name: "sso", Change: onReadOnlyMember(func(a *roster.Account) { a.Logins = []string{"sso"} })},
		}},
		// With no connector, nobody signs in through SSO, so the change moves
		// every member to a password.
		{Name: "dashboard_sso", Values: []roster.Value{
			{Name: "on"},
			{Name: "off", Change: func(r *roster.Roster) {
				r.Workspace.SingleSignOn = false
				for i := range r.Accounts {
					r.Accounts[i].Logins = []string{"password"}
				}
			}},
		}},
		{Name: "two_factor_required", Values: []roster.Value{
			{Name: "off"},
			{Name: "on", Change: func(r *roster.Roster) { r.Workspace.MFARequired = true }},
		}},
		{Name: "token_access", Values: []roster.Value{
			{Name: "read"},
			{Name: "write", Change: onReaderToken(func(m *roster.MachineCredential) { m.Permissions = "write" })},
		}},
		{Name: "token_network", Values: []roster.Value{
			{Name: "anywhere"},
			{Name: "limited", Change: onReaderToken(func(m *roster.MachineCredential) { m.AllowedSources = []string{"203.0.113.0/24"} })},
		}},
		{Name: "token_expiry", Values: []roster.Value{
			{Name: "never"},
			{Name: "in_30_days", Change: onReaderToken(func(m *roster.MachineCredential) { m.ExpiresInDays = new(30) })},
			{Name: "disabled", Change: onReaderToken(func(m *roster.MachineCredential) { m.Active = false })},
		}},
		{Name: "token_use", Values: []roster.Value{
			{Name: "never"},
			{Name: "yesterday", Change: onReaderToken(func(m *roster.MachineCredential) { m.LastUsedDaysAgo = new(1) })},
			{Name: "100_days_ago", Change: onReaderToken(func(m *roster.MachineCredential) { m.LastUsedDaysAgo = new(100) })},
		}},
		{Name: "token_age", Values: []roster.Value{
			{Name: "30_days"},
			{Name: "100_days", Change: onReaderToken(func(m *roster.MachineCredential) { m.CreatedDaysAgo = new(100) })},
		}},
	}
}

// simMatrixAlone lists, by axis=value, the differences a setting shows on
// its own.
var simMatrixAlone = map[string]simulate.Differences{}

func TestSimulatedMatrix(t *testing.T) {
	simHarness(t, simStanding).Matrix(t, simMatrixBase(t), simMatrixAxes(), simMatrixAlone, nil)
}

// simKey goes before a pointer in the values a rule compares, which carry
// the artifact they come from.
const simKey = "access-posture:"

// simRules are properties that hold on any account, whatever its right
// values are.
var simRules = []simulate.Rule{
	{
		Name: "smaller pages leave every value as it was",
		Change: func(_ *roster.Roster, rng *rand.Rand) int {
			return 1 + rng.IntN(3)
		},
		Check: func(before, after map[string]any) []string {
			return simulate.Unchanged(before, after, nil)
		},
	},
	{
		Name: "a member turning two-factor on never lowers its coverage",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			a := &r.Accounts[rng.IntN(len(r.Accounts))]
			a.Methods = []string{"totp"}
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverLower(before, after,
				simKey+"/members/local_mfa_member_count", simKey+"/members/local_mfa_coverage_pct",
				simKey+"/admins/local_mfa_admin_count", simKey+"/admins/local_admin_mfa_coverage_pct")
		},
	},
	{
		Name: "limiting a token to a network changes no value, since access-posture has no field for it",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			m := &r.Workspace.Credentials[rng.IntN(len(r.Workspace.Credentials))]
			m.AllowedSources = []string{"203.0.113.0/24"}
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.Unchanged(before, after, nil)
		},
	},
	{
		Name: "a token being used never raises the count of unused ones",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			m := &r.Workspace.Credentials[rng.IntN(len(r.Workspace.Credentials))]
			m.LastUsedDaysAgo = new(0)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverHigher(before, after, simKey+"/credentials/unused_credential_count", simKey+"/credentials/unused_pct")
		},
	},
}

func TestSimulatedRules(t *testing.T) {
	simHarness(t, simStanding).Rules(t, simMatrixBase(t), simMatrixAxes(), simRules, 20, 20261203)
}
