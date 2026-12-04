package collector

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// TestAccessAtAccountLimits works out the Access values for an account at
// Cloudflare's limits: 500 applications and 300 groups, each group nested in
// the one before it, so a policy's group resolves through the longest chain
// the limits allow. Whether an application requires MFA combines the
// organization, the application and every policy on it, so the calculation
// has to stay well inside the run's time budget at that size.
func TestAccessAtAccountLimits(t *testing.T) {
	const applications, groups, policiesEach = 500, 300, 10

	rule := func(kind, body string) cloudflare.AccessRule {
		return cloudflare.AccessRule{kind: json.RawMessage(body)}
	}
	groupID := func(i int) string { return fmt.Sprintf("group-%03d", i) }

	groupList := &cloudflare.AccessGroups{}
	for i := range groups {
		include := []cloudflare.AccessRule{rule("email", `{"email":"user@example.com"}`)}
		if i > 0 {
			include = append(include, rule("group", fmt.Sprintf(`{"id":%q}`, groupID(i-1))))
		}
		groupList.Items = append(groupList.Items, cloudflare.AccessGroup{
			ID: groupID(i), Name: groupID(i), Include: include, Require: []cloudflare.AccessRule{}, Exclude: []cloudflare.AccessRule{},
		})
	}
	// The first group names an identity provider group, so every group
	// nested above it does too.
	groupList.Items[0].Include = []cloudflare.AccessRule{rule("okta", `{"name":"engineering","identity_provider_id":"idp"}`)}

	session, precedence, reusable, allowed := "24h", 1, true, []string{}
	appList := &cloudflare.AccessApps{}
	for i := range applications {
		app := cloudflare.AccessApp{
			ID: fmt.Sprintf("app-%03d", i), Name: fmt.Sprintf("app-%03d", i), Type: "self_hosted",
			SelfHostedDomains: []string{fmt.Sprintf("app-%03d.example.com", i)}, AllowedIDPs: &allowed, SessionDuration: &session,
		}
		policies := []cloudflare.AccessPolicy{}
		for j := range policiesEach {
			policies = append(policies, cloudflare.AccessPolicy{
				ID: fmt.Sprintf("policy-%03d-%02d", i, j), Decision: "allow", Precedence: &precedence, Reusable: &reusable,
				Include: []cloudflare.AccessRule{rule("group", fmt.Sprintf(`{"id":%q}`, groupID(groups-1)))},
				Require: []cloudflare.AccessRule{rule("auth_method", `{"auth_method":"mfa"}`)},
				Exclude: []cloudflare.AccessRule{},
			})
		}
		app.Policies = &policies
		appList.Items = append(appList.Items, app)
	}

	start := time.Now()
	index := newGroupIndex(groupList, nil)
	groupsOut := rollUpGroups(groupList, index, true, gapLog{})
	orgRequiresMFA := false
	appsOut := rollUpApplications(appList, index, true, &orgRequiresMFA, gapLog{})
	elapsed := time.Since(start)

	if got := *groupsOut.IdentityProviderMappedPct; got != 100 {
		t.Errorf("identity_provider_mapped_pct is %d, want 100: every group nests the one that names an Okta group", got)
	}
	if got := *appsOut.MFARequiredPct; got != 100 {
		t.Errorf("mfa_required_pct is %d, want 100: every policy requires the mfa authentication method", got)
	}
	if row := appsOut.Inventory[applications-1].Policies[policiesEach-1]; row.NamesIdentityProviderGroup == nil || !*row.NamesIdentityProviderGroup {
		t.Error("the last policy does not read as naming an identity provider group through its nested Access groups")
	}
	// The run's whole budget is five minutes. This part must be a sliver of it.
	if elapsed > 10*time.Second {
		t.Errorf("the Access values took %s for %d applications and %d groups, which is too slow for the run's budget", elapsed, applications, groups)
	}
	t.Logf("%d applications with %d policies each over %d nested groups: %s", applications, policiesEach, groups, elapsed)
}
