package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// verdict is a yes, a no, or, when the answer could not settle it, the
// error that says why. A value built on an unsettled verdict is left out
// with a gap, never guessed.
type verdict struct {
	yes   bool
	cause error
}

func settled(yes bool) verdict      { return verdict{yes: yes} }
func unsettled(cause error) verdict { return verdict{cause: cause} }
func (v verdict) known() bool       { return v.cause == nil }
func (v verdict) is(yes bool) bool  { return v.cause == nil && v.yes == yes }
func (v verdict) value() *bool {
	if v.cause != nil {
		return nil
	}
	return &v.yes
}

// groupKinds are the kinds of rule that name a group, team, attribute or
// claim at an identity provider.
var groupKinds = []string{"okta", "azureAD", "gsuite", "github-organization", "saml", "oidc"}

// plainKinds are the other kinds of rule Cloudflare documents, apart from
// group, which names an Access group. None names an identity provider group.
var plainKinds = []string{
	"email", "email_domain", "email_list", "everyone", "ip", "ip_list", "geo", "certificate", "common_name",
	"device_posture", "login_method", "service_token", "any_valid_service_token", "service_token_tag",
	"linked_app_token", "cloudflare_account_member", "user_risk_score", "auth_method", "auth_context", "external_evaluation",
}

func missing(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// minutes reads a Cloudflare duration such as 12h or 15m as whole minutes,
// rounded down.
func minutes(raw string) (int, bool) {
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, false
	}
	return int(d / time.Minute), true
}

// groupIndex resolves the Access groups a rule names. groups is nil when the
// group list could not be read, and err says why. answers keeps each group's
// answer once it is worked out, so a chain of nested groups is walked once
// and not once for every policy that names it.
type groupIndex struct {
	groups  *cloudflare.AccessGroups
	err     error
	byID    map[string]cloudflare.AccessGroup
	answers map[string]verdict
}

func newGroupIndex(groups *cloudflare.AccessGroups, err error) *groupIndex {
	index := &groupIndex{groups: groups, err: err, byID: map[string]cloudflare.AccessGroup{}, answers: map[string]verdict{}}
	if groups != nil {
		for _, g := range groups.Items {
			index.byID[g.ID] = g
		}
	}
	return index
}

// mapped says whether the include and require rules name an identity
// provider group, directly or through an Access group. A rule of a kind the
// collector does not recognize could name one, so it leaves the answer
// unsettled unless another rule already settles it.
func (g *groupIndex) mapped(from cloudflare.Answer, include, require []cloudflare.AccessRule) verdict {
	v, _ := g.walk(from, include, require, map[string]bool{})
	return v
}

// ofGroup is mapped for one of the listed groups' own rules. It reads the
// group's rules as they are listed and never takes a kept answer for the
// group itself, since an answer is kept by ID and a list can lack its IDs.
func (g *groupIndex) ofGroup(group cloudflare.AccessGroup) verdict {
	v, whole := g.walk(g.groups.Answer, group.Include, group.Require, map[string]bool{group.ID: true})
	if group.ID != "" && (whole || v.is(true)) {
		g.answers[group.ID] = v
	}
	return v
}

// walk is mapped over one set of rules. seen holds the groups this walk is
// inside or has passed through. whole is false when the walk skipped one of
// them, which makes the answer right for where the walk started and not for
// the group it was reached through.
func (g *groupIndex) walk(from cloudflare.Answer, include, require []cloudflare.AccessRule, seen map[string]bool) (v verdict, whole bool) {
	if len(include) == 0 {
		// Cloudflare takes no policy or group without a rule to include.
		return unsettled(from.Missing("a rule to include")), true
	}
	if require == nil {
		return unsettled(from.Missing("require")), true
	}
	whole = true
	var doubt error
	for _, rule := range slices.Concat(include, require) {
		kind := rule.Kind()
		switch {
		case slices.Contains(groupKinds, kind):
			return settled(true), true
		case kind == "group":
			var ref struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(rule["group"], &ref)
			group, ok := g.byID[ref.ID]
			switch {
			case ref.ID == "":
				doubt = from.Missing("the ID of the Access group a rule names")
			case g.groups == nil:
				doubt = g.err
			case !ok:
				doubt = g.groups.Unread("no group with an ID that a rule names")
			default:
				inner, innerWhole := g.nested(group, seen)
				if inner.is(true) {
					return inner, true
				}
				whole = whole && innerWhole
				if !inner.known() {
					doubt = inner.cause
				}
			}
		case !slices.Contains(plainKinds, kind):
			doubt = from.Unread("a kind of rule the collector does not recognize")
		}
	}
	if doubt != nil {
		return unsettled(doubt), whole
	}
	return settled(false), whole
}

// nested is the answer for a group a rule names. A group the walk is already
// inside, as in a loop of groups that name each other, adds nothing to it.
// The answer is kept when it holds wherever the group is reached from: when
// it is yes, or when the walk skipped nothing on the way.
func (g *groupIndex) nested(group cloudflare.AccessGroup, seen map[string]bool) (v verdict, whole bool) {
	if kept, ok := g.answers[group.ID]; ok {
		return kept, true
	}
	if seen[group.ID] {
		return settled(false), false
	}
	seen[group.ID] = true
	v, whole = g.walk(g.groups.Answer, group.Include, group.Require, seen)
	if whole || v.is(true) {
		g.answers[group.ID] = v
		return v, true
	}
	return v, false
}

func ruleKinds(lists ...[]cloudflare.AccessRule) []string {
	kinds := []string{}
	for _, rule := range slices.Concat(lists...) {
		if kind := rule.Kind(); kind != "" && !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// requiresMFA says whether a policy asks for an MFA authentication method
// itself. A requirement the collector cannot weigh for MFA, such as an
// authentication context or another Access group, leaves it unsettled.
func requiresMFA(from cloudflare.Answer, p cloudflare.AccessPolicy) verdict {
	if p.Require == nil {
		return unsettled(from.Missing("a policy's require"))
	}
	var doubt error
	for _, rule := range p.Require {
		switch kind := rule.Kind(); {
		case kind == "auth_method":
			var body struct {
				Method string `json:"auth_method"`
			}
			_ = json.Unmarshal(rule[kind], &body)
			if body.Method == "mfa" {
				return settled(true)
			}
			doubt = from.Unread("an authentication method other than mfa in a policy's requirements")
		case kind == "auth_context" || kind == "external_evaluation" || kind == "group":
			doubt = from.Unread("a requirement the collector cannot weigh for MFA")
		case !slices.Contains(plainKinds, kind) && !slices.Contains(groupKinds, kind):
			doubt = from.Unread("a kind of rule the collector does not recognize")
		}
	}
	if doubt != nil {
		return unsettled(doubt)
	}
	return settled(false)
}

// turnsMFAOff says whether a policy turns off the MFA Access asks for
// itself. Cloudflare leaves mfa_config out of a policy that sets none. The
// only setting seen is mfa_disabled true, so any other leaves it unsettled.
func turnsMFAOff(from cloudflare.Answer, raw json.RawMessage) verdict {
	if missing(raw) {
		return settled(false)
	}
	var config struct {
		Disabled *bool `json:"mfa_disabled"`
	}
	if json.Unmarshal(raw, &config) != nil || config.Disabled == nil || !*config.Disabled {
		return unsettled(from.Unread("an MFA setting on a policy that the collector does not recognize"))
	}
	return settled(true)
}

// appFacts is what one application's answer settles.
type appFacts struct {
	// signIn is whether a person can reach the application: it has a bypass
	// policy or an allow policy.
	signIn verdict
	bypass verdict
	// open is whether an allow policy includes everyone and requires nothing.
	open verdict
	// mfa is whether every person who reaches it has used MFA. It means
	// nothing when signIn is no.
	mfa verdict
	// limited is whether it accepts only chosen identity providers.
	limited verdict
	// approval is whether any of its policies needs an approver.
	approval verdict
	// session is the longest session it or one of its allow policies allows,
	// in minutes, and sessionDoubt why that is not known.
	session      int
	sessionDoubt error
}

// weigh works out an application's facts. orgRequiresMFA is the
// organization's own setting, which applies unless a policy turns it off.
func weigh(apps *cloudflare.AccessApps, app cloudflare.AccessApp, orgRequiresMFA bool) appFacts {
	var f appFacts

	switch {
	case app.AllowedIDPs != nil:
		f.limited = settled(len(*app.AllowedIDPs) > 0)
	case app.Type == "infrastructure":
		// An infrastructure application's answer has no such list.
		f.limited = settled(false)
	case app.Type == "":
		f.limited = unsettled(apps.Missing("an application's type"))
	default:
		f.limited = unsettled(apps.Missing("an application's allowed_idps"))
	}

	if app.SessionDuration == nil {
		f.sessionDoubt = apps.Missing("an application's session_duration")
	} else if m, ok := minutes(*app.SessionDuration); ok {
		f.session = m
	} else {
		f.sessionDoubt = apps.Invalid("session_duration", "is not a duration")
	}

	if app.Policies == nil {
		doubt := unsettled(apps.Missing("an application's policies"))
		f.signIn, f.bypass, f.open, f.mfa, f.approval = doubt, doubt, doubt, doubt, doubt
		return f
	}
	// Access refuses a request no policy lets in, so an application with no
	// policy is one nobody signs in to and nothing bypasses.

	var undecided error
	bypass := false
	approval := false
	var allow []cloudflare.AccessPolicy
	for _, p := range *app.Policies {
		approval = approval || (p.ApprovalRequired != nil && *p.ApprovalRequired)
		switch p.Decision {
		case "bypass":
			bypass = true
		case "allow":
			allow = append(allow, p)
		case "deny", "non_identity":
		case "":
			undecided = apps.Missing("a policy's decision")
		default:
			undecided = apps.Unread("a policy decision the collector does not recognize")
		}
	}
	f.approval = settled(approval)

	switch {
	case bypass:
		f.bypass, f.signIn = settled(true), settled(true)
	case undecided != nil:
		f.bypass = unsettled(undecided)
		f.signIn = unsettled(undecided)
		if len(allow) > 0 {
			f.signIn = settled(true)
		}
	default:
		f.bypass, f.signIn = settled(false), settled(len(allow) > 0)
	}

	open, openDoubt := false, undecided
	for _, p := range allow {
		switch {
		case len(p.Include) == 0:
			openDoubt = apps.Missing("a rule for a policy to include")
		case p.Require == nil:
			openDoubt = apps.Missing("a policy's require")
		case len(p.Require) == 0 && slices.ContainsFunc(p.Include, func(r cloudflare.AccessRule) bool { return r.Kind() == "everyone" }):
			open = true
		}
		if p.SessionDuration != nil {
			if m, ok := minutes(*p.SessionDuration); ok {
				f.session = max(f.session, m)
			} else {
				f.sessionDoubt = apps.Invalid("a policy's session_duration", "is not a duration")
			}
		}
	}
	switch {
	case open:
		f.open = settled(true)
	case openDoubt != nil:
		f.open = unsettled(openDoubt)
	default:
		f.open = settled(false)
	}

	switch {
	case bypass:
		// A bypass policy lets requests through with no sign-in at all.
		f.mfa = settled(false)
	case undecided != nil:
		f.mfa = unsettled(undecided)
	case !missing(app.MFAConfig):
		f.mfa = unsettled(apps.Unread("an MFA setting on an application that the collector does not recognize"))
	default:
		f.mfa = everyPolicyNeedsMFA(apps.Answer, allow, orgRequiresMFA)
	}
	return f
}

// everyPolicyNeedsMFA says whether each allow policy either asks for an MFA
// method itself or leaves the organization's own MFA requirement on. One
// policy that certainly does neither settles it as no, since a person can
// come in through that policy.
func everyPolicyNeedsMFA(from cloudflare.Answer, allow []cloudflare.AccessPolicy, orgRequiresMFA bool) verdict {
	var doubt error
	for _, p := range allow {
		asks := requiresMFA(from, p)
		if asks.is(true) {
			continue
		}
		off := turnsMFAOff(from, p.MFAConfig)
		switch {
		case !off.known():
			doubt = off.cause
		case orgRequiresMFA && !off.yes:
		case !asks.known():
			doubt = asks.cause
		default:
			return settled(false)
		}
	}
	if doubt != nil {
		return unsettled(doubt)
	}
	return settled(true)
}

// hostnames are the hostnames an application answers on. A dashboard SSO
// application's domain is a path under the team domain, so only its host is
// kept.
func hostnames(app cloudflare.AccessApp) []string {
	if app.SelfHostedDomains != nil {
		return slices.Clone(app.SelfHostedDomains)
	}
	if host, _, _ := strings.Cut(app.Domain, "/"); host != "" {
		return []string{host}
	}
	return []string{}
}

// readAccess reads the Access groups, the reusable policies and the
// applications. The groups come first, since a policy can name one.
func readAccess(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, orgRequiresMFA *bool, out *ZeroTrust) {
	audit := level.AtLeast(componentsdk.LevelAudit)

	groups, groupsErr := client.ListAccessGroups(ctx)
	index := newGroupIndex(groups, groupsErr)
	if groupsErr != nil {
		gaps.notCollected(groupsErr, "/zero_trust/groups")
	} else {
		out.Groups = rollUpGroups(groups, index, audit, gaps)
	}

	policies, err := client.ListAccessPolicies(ctx)
	switch {
	case err != nil:
		if audit {
			gaps.notCollected(err, "/zero_trust/policies")
		}
	case audit:
		out.Policies = rollUpPolicies(policies, gaps)
	}

	apps, err := client.ListAccessApps(ctx)
	if err != nil {
		gaps.notCollected(err, "/zero_trust/applications")
		return
	}
	out.Applications = rollUpApplications(apps, index, audit, orgRequiresMFA, gaps)
}

func rollUpGroups(groups *cloudflare.AccessGroups, index *groupIndex, audit bool, gaps gapLog) *Groups {
	const at = "/zero_trust/groups"
	rows := make([]Group, len(groups.Items))
	mapped, unknown := 0, 0
	var doubt error
	for i, g := range groups.Items {
		v := index.ofGroup(g)
		rows[i] = Group{ID: g.ID, Name: g.Name, RuleKinds: ruleKinds(g.Include, g.Require, g.Exclude), NamesIdentityProviderGroup: v.value()}
		switch {
		case !v.known():
			unknown++
			doubt = v.cause
			if audit {
				gaps.notCollected(v.cause, fmt.Sprintf("%s/inventory/%d/names_identity_provider_group", at, i))
			}
		case v.yes:
			mapped++
		}
	}
	present := len(rows) > 0
	out := &Groups{GroupsPresent: present}
	if audit {
		total := len(rows)
		out.TotalCount = &total
		out.Inventory = rows
	}
	if unknown > 0 {
		gaps.partial(at+"/identity_provider_mapped_pct", unknown, doubt)
		if audit {
			gaps.partial(at+"/identity_provider_mapped_count", unknown, doubt)
		}
		return out
	}
	out.IdentityProviderMappedPct = componentsdk.Percent(mapped, len(rows), componentsdk.RoundDown)
	if audit {
		out.IdentityProviderMappedCount = &mapped
	}
	return out
}

func rollUpPolicies(policies *cloudflare.AccessPolicies, gaps gapLog) *Policies {
	reusable, unknown := 0, 0
	for _, p := range policies.Items {
		switch {
		case p.Reusable == nil:
			unknown++
		case *p.Reusable:
			reusable++
		}
	}
	out := &Policies{}
	if unknown > 0 {
		gaps.partial("/zero_trust/policies/reusable_count", unknown, policies.Missing("a policy's reusable"))
		return out
	}
	out.ReusableCount = &reusable
	return out
}

func rollUpApplications(apps *cloudflare.AccessApps, index *groupIndex, audit bool, orgRequiresMFA *bool, gaps gapLog) *Applications {
	const at = "/zero_trust/applications"
	rows := make([]Application, len(apps.Items))

	var signIn, signInUnknown, mfa, mfaUnknown, limited, limitedUnknown, infrastructure, untyped, approval, approvalUnknown int
	var signInDoubt, mfaDoubt, limitedDoubt, bypassDoubt, openDoubt, sessionDoubt, approvalDoubt error
	bypass, open := false, false
	longest := 0

	for i, app := range apps.Items {
		var f appFacts
		if orgRequiresMFA == nil {
			// The organization's own MFA setting was not read, so a policy
			// that leans on it cannot be settled either way.
			f = weigh(apps, app, false)
			if on := weigh(apps, app, true); f.mfa.known() && on.mfa.known() && f.mfa.yes != on.mfa.yes {
				f.mfa = unsettled(apps.Unread("a policy that leans on the organization's MFA setting, which was not read"))
			}
		} else {
			f = weigh(apps, app, *orgRequiresMFA)
		}
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)

		row := Application{
			ID: app.ID, Name: app.Name, Type: app.Type, Hostnames: hostnames(app),
			SignIn: f.signIn.value(), IdentityProviderLimited: f.limited.value(),
			AllowedIdentityProviderIDs: []string{}, ApprovalRequired: f.approval.value(),
		}
		var policies []cloudflare.AccessPolicy
		if app.Policies != nil {
			// A row whose answer lacks the policies holds null there, under
			// the gap recorded below.
			policies, row.Policies = *app.Policies, []ApplicationPolicy{}
		}
		if app.AllowedIDPs != nil {
			row.AllowedIdentityProviderIDs = slices.Clone(*app.AllowedIDPs)
		}
		if f.sessionDoubt == nil {
			row.SessionDurationMin = &f.session
		}
		if f.signIn.is(true) {
			row.MFARequired = f.mfa.value()
		}
		for j, p := range policies {
			asks := requiresMFA(apps.Answer, p)
			names := index.mapped(apps.Answer, p.Include, p.Require)
			policy := ApplicationPolicy{
				ID: p.ID, Name: p.Name, Decision: p.Decision, Precedence: p.Precedence,
				RequiresMFA: asks.value(), NamesIdentityProviderGroup: names.value(),
				ApprovalRequired: p.ApprovalRequired != nil && *p.ApprovalRequired,
			}
			if p.SessionDuration != nil {
				if m, ok := minutes(*p.SessionDuration); ok {
					policy.SessionDurationMin = &m
				}
			}
			if audit {
				policyAt := fmt.Sprintf("%s/policies/%d", rowAt, j)
				if !asks.known() {
					gaps.notCollected(asks.cause, policyAt+"/requires_mfa")
				}
				if !names.known() {
					gaps.notCollected(names.cause, policyAt+"/names_identity_provider_group")
				}
				if p.Precedence == nil {
					gaps.notCollected(apps.Missing("a policy's precedence"), policyAt+"/precedence")
				}
			}
			row.Policies = append(row.Policies, policy)
		}
		rows[i] = row

		if audit {
			if !f.signIn.known() {
				gaps.notCollected(f.signIn.cause, rowAt+"/sign_in")
			}
			switch {
			case !f.signIn.known():
				gaps.notCollected(f.signIn.cause, rowAt+"/mfa_required")
			case f.signIn.yes && !f.mfa.known():
				gaps.notCollected(f.mfa.cause, rowAt+"/mfa_required")
			}
			if !f.limited.known() {
				gaps.notCollected(f.limited.cause, rowAt+"/identity_provider_limited")
			}
			if app.Policies == nil {
				gaps.notCollected(apps.Missing("an application's policies"), rowAt+"/policies")
			}
			if !f.approval.known() {
				gaps.notCollected(f.approval.cause, rowAt+"/approval_required")
			}
			if f.sessionDoubt != nil {
				gaps.notCollected(f.sessionDoubt, rowAt+"/session_duration_min")
			}
		}

		switch app.Type {
		case "":
			untyped++
		case "infrastructure":
			infrastructure++
		}
		switch {
		case !f.approval.known():
			approvalUnknown++
			approvalDoubt = f.approval.cause
		case f.approval.yes:
			approval++
		}
		if f.bypass.is(true) {
			bypass = true
		} else if !f.bypass.known() {
			bypassDoubt = f.bypass.cause
		}
		if f.open.is(true) {
			open = true
		} else if !f.open.known() {
			openDoubt = f.open.cause
		}
		if !f.signIn.known() {
			signInUnknown++
			signInDoubt = f.signIn.cause
			continue
		}
		if !f.signIn.yes {
			continue
		}
		signIn++
		switch {
		case !f.mfa.known():
			mfaUnknown++
			mfaDoubt = f.mfa.cause
		case f.mfa.yes:
			mfa++
		}
		switch {
		case !f.limited.known():
			limitedUnknown++
			limitedDoubt = f.limited.cause
		case f.limited.yes:
			limited++
		}
		if f.sessionDoubt != nil {
			sessionDoubt = f.sessionDoubt
		}
		longest = max(longest, f.session)
	}

	out := &Applications{}
	if audit {
		total := len(rows)
		out.TotalCount = &total
		out.Inventory = rows
	}
	yes, no := true, false

	switch {
	case bypass:
		out.BypassPresent = &yes
	case bypassDoubt != nil:
		gaps.notCollected(bypassDoubt, at+"/bypass_present")
	default:
		out.BypassPresent = &no
	}
	switch {
	case open:
		out.OpenToEveryonePresent = &yes
	case openDoubt != nil:
		gaps.notCollected(openDoubt, at+"/open_to_everyone_present")
	default:
		out.OpenToEveryonePresent = &no
	}
	switch {
	case signIn > 0:
		out.SignInPresent = &yes
	case signInUnknown > 0:
		gaps.notCollected(signInDoubt, at+"/sign_in_present")
	default:
		out.SignInPresent = &no
	}

	if audit {
		if untyped > 0 {
			gaps.partial(at+"/infrastructure_count", untyped, apps.Missing("an application's type"))
		} else {
			out.InfrastructureCount = &infrastructure
		}
		if approvalUnknown > 0 {
			gaps.partial(at+"/approval_required_count", approvalUnknown, approvalDoubt)
		} else {
			out.ApprovalRequiredCount = &approval
		}
	}

	if signInUnknown > 0 {
		// An application that may or may not be one people sign in to could
		// change every rollup over those that are.
		for _, name := range []string{"mfa_required_pct", "identity_provider_limited_pct", "session_duration_max_min"} {
			gaps.partial(at+"/"+name, signInUnknown, signInDoubt)
		}
		if audit {
			for _, name := range []string{"sign_in_count", "mfa_required_count", "identity_provider_limited_count"} {
				gaps.partial(at+"/"+name, signInUnknown, signInDoubt)
			}
		}
		return out
	}
	if audit {
		out.SignInCount = &signIn
	}

	if mfaUnknown > 0 {
		gaps.partial(at+"/mfa_required_pct", mfaUnknown, mfaDoubt)
		if audit {
			gaps.partial(at+"/mfa_required_count", mfaUnknown, mfaDoubt)
		}
	} else {
		out.MFARequiredPct = componentsdk.Percent(mfa, signIn, componentsdk.RoundDown)
		if audit {
			out.MFARequiredCount = &mfa
		}
	}

	if limitedUnknown > 0 {
		gaps.partial(at+"/identity_provider_limited_pct", limitedUnknown, limitedDoubt)
		if audit {
			gaps.partial(at+"/identity_provider_limited_count", limitedUnknown, limitedDoubt)
		}
	} else {
		out.IdentityProviderLimitedPct = componentsdk.Percent(limited, signIn, componentsdk.RoundDown)
		if audit {
			out.IdentityProviderLimitedCount = &limited
		}
	}

	switch {
	case sessionDoubt != nil:
		gaps.notCollected(sessionDoubt, at+"/session_duration_max_min")
	case signIn > 0:
		out.SessionDurationMaxMin = &longest
	}
	return out
}
