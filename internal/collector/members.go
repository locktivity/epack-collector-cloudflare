package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// The two permission groups that make a member an admin when held on the
// whole account. A super admin can also change who the members are.
const (
	superAdminGroup = "Super Administrator - All Privileges"
	adminGroup      = "Administrator"
)

// tally counts the items a verdict says yes for, and those it leaves
// unsettled, with the last reason why.
type tally struct {
	yes, unknown int
	doubt        error
}

func (t *tally) add(v verdict) {
	switch {
	case !v.known():
		t.unknown++
		t.doubt = v.cause
	case v.yes:
		t.yes++
	}
}

// share writes a count and the percentage it is of total at the two names
// under at, or leaves both out with a partial gap when some items are
// unsettled. The count is audit evidence.
func (l gapLog) share(t tally, total int, rounding componentsdk.Rounding, audit bool, at, countName, pctName string) (count, pct *int) {
	l.rec.Helper()
	if t.unknown > 0 {
		l.partial(at+"/"+pctName, t.unknown, t.doubt)
		if audit {
			l.partial(at+"/"+countName, t.unknown, t.doubt)
		}
		return nil, nil
	}
	if audit {
		count = &t.yes
	}
	return count, componentsdk.Percent(t.yes, total, rounding)
}

// present says whether a population has any member: yes when one is known,
// no when none is and none is unsettled, and otherwise left out with a gap.
func (l gapLog) present(t tally, pointer string) *bool {
	l.rec.Helper()
	yes, no := true, false
	switch {
	case t.yes > 0:
		return &yes
	case t.unknown > 0:
		l.notCollected(t.doubt, pointer)
		return nil
	}
	return &no
}

// memberFacts is what one member's answer settles.
type memberFacts struct {
	superAdmin, admin, scoped, twoFactor, sso verdict
	// emailErr is why the member's email address is not known.
	emailErr error
}

// ssoDomains are the email domains with an enabled, verified SSO connector,
// or err when the connectors could not be read.
type ssoDomains struct {
	domains []string
	err     error
}

// weighMember works out a member's facts. A member is an admin when an allow
// policy gives them the Administrator or Super Administrator permission
// group on the whole account, and scoped when no allow policy of theirs
// covers the whole account.
func weighMember(members *cloudflare.Members, m cloudflare.Member, accountID string, sso ssoDomains) memberFacts {
	var f memberFacts
	whole := "com.cloudflare.api.account." + accountID

	var doubt error
	super, admin, covers := false, false, false
	if len(m.Policies) == 0 {
		doubt = members.Missing("a member's policies")
	}
	for _, p := range m.Policies {
		switch p.Access {
		case "allow":
		case "":
			doubt = members.Missing("a member policy's access")
			continue
		default:
			doubt = members.Unread("a member policy that is not an allow policy")
			continue
		}
		onAccount := false
		if len(p.ResourceGroups) == 0 {
			doubt = members.Missing("a member policy's resource_groups")
		}
		for _, rg := range p.ResourceGroups {
			switch {
			case rg.Scope == nil || rg.Scope.Key == "":
				doubt = members.Missing("a resource group's scope")
			case rg.Scope.Key == whole:
				onAccount = true
			}
		}
		if len(p.PermissionGroups) == 0 {
			doubt = members.Missing("a member policy's permission_groups")
		}
		covers = covers || onAccount
		for _, pg := range p.PermissionGroups {
			switch {
			case pg.Name == "":
				doubt = members.Missing("a permission group's name")
			case onAccount && pg.Name == superAdminGroup:
				super, admin = true, true
			case onAccount && pg.Name == adminGroup:
				admin = true
			}
		}
	}
	settle := func(yes bool) verdict {
		if yes || doubt == nil {
			return settled(yes)
		}
		return unsettled(doubt)
	}
	f.superAdmin, f.admin = settle(super), settle(admin)
	switch {
	case covers:
		f.scoped = settled(false)
	case doubt != nil:
		f.scoped = unsettled(doubt)
	default:
		f.scoped = settled(true)
	}

	if m.User == nil || m.User.TwoFactor == nil {
		f.twoFactor = unsettled(members.Missing("a member's user.two_factor_authentication_enabled"))
	} else {
		f.twoFactor = settled(*m.User.TwoFactor)
	}

	_, domain, _ := strings.Cut(memberEmail(m), "@")
	switch {
	case domain == "":
		f.emailErr = members.Missing("a member's email")
		f.sso = unsettled(f.emailErr)
	case sso.err != nil:
		f.sso = unsettled(sso.err)
	default:
		f.sso = settled(slices.Contains(sso.domains, strings.ToLower(domain)))
	}
	return f
}

func memberEmail(m cloudflare.Member) string {
	if m.User != nil && m.User.Email != "" {
		return m.User.Email
	}
	return m.Email
}

// readSSO reads the dashboard SSO connectors. A connector counts when it is
// enabled and Cloudflare has verified its email domain.
func readSSO(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog) (*SSO, ssoDomains) {
	connectors, err := client.ListSSOConnectors(ctx)
	if err != nil {
		gaps.notCollected(err, "/sso")
		return nil, ssoDomains{err: err}
	}
	audit := level.AtLeast(componentsdk.LevelAudit)
	out := &SSO{Connectors: []SSOConnector{}}
	var live tally
	domains := ssoDomains{}
	for i, c := range connectors.Items {
		row := SSOConnector{EmailDomain: c.EmailDomain, Enabled: c.Enabled}
		if audit {
			row.ID = c.ID
		}
		rowAt := fmt.Sprintf("/sso/connectors/%d", i)
		var v verdict
		switch {
		case c.Enabled == nil:
			v = unsettled(connectors.Missing("a connector's enabled"))
			gaps.notCollected(v.cause, rowAt+"/enabled")
		case c.Verification == nil || c.Verification.Status == "":
			v = unsettled(connectors.Missing("a connector's verification.status"))
		case c.EmailDomain == "":
			v = unsettled(connectors.Missing("a connector's email_domain"))
		default:
			v = settled(*c.Enabled && c.Verification.Status == "verified")
		}
		if c.Verification != nil && c.Verification.Status != "" {
			status := c.Verification.Status
			row.VerificationStatus = &status
		} else {
			gaps.notCollected(connectors.Missing("a connector's verification.status"), rowAt+"/verification_status")
		}
		live.add(v)
		if v.is(true) {
			domains.domains = append(domains.domains, strings.ToLower(c.EmailDomain))
		}
		out.Connectors = append(out.Connectors, row)
	}
	out.Configured = gaps.present(live, "/sso/configured")
	if live.unknown > 0 {
		// A connector that may or may not be in force leaves every member on
		// its domain unsettled, so none can be told local from SSO.
		domains.err = live.doubt
	}
	return out, domains
}

// readMembers reads the accepted members and the pending invitations. An
// account always has a member, so an empty list of them is Cloudflare
// refusing to show them, not none.
func readMembers(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, accountID string, sso ssoDomains) (*Members, []memberFacts) {
	const at = "/members"
	accepted, err := client.ListMembers(ctx, cloudflare.MemberAccepted)
	if err == nil && len(accepted.Items) == 0 {
		err = accepted.Denied("members")
	}
	if err != nil {
		gaps.notCollected(err, at)
		return nil, nil
	}
	audit := level.AtLeast(componentsdk.LevelAudit)

	facts := make([]memberFacts, len(accepted.Items))
	rows := make([]Member, 0, len(accepted.Items))
	var supers, admins, scoped, ssoMembers, local, localMFA, localAdmins, localAdminMFA tally
	for i, m := range accepted.Items {
		f := weighMember(accepted, m, accountID, sso)
		facts[i] = f
		supers.add(f.superAdmin)
		admins.add(f.admin)
		scoped.add(f.scoped)
		ssoMembers.add(f.sso)
		isLocal := unsettled(f.sso.cause)
		if f.sso.known() {
			isLocal = settled(!f.sso.yes)
		}
		local.add(isLocal)
		if isLocal.is(true) {
			localMFA.add(f.twoFactor)
		}
		// A member is a local admin when both are settled as yes, and is not
		// one when either is settled as no.
		localAdmin := settled(false)
		switch {
		case isLocal.is(false) || f.admin.is(false):
		case !isLocal.known():
			localAdmin = unsettled(isLocal.cause)
		case !f.admin.known():
			localAdmin = unsettled(f.admin.cause)
		default:
			localAdmin = settled(true)
		}
		localAdmins.add(localAdmin)
		if localAdmin.is(true) {
			localAdminMFA.add(f.twoFactor)
		}
		rows = append(rows, memberRow(m, f))
		if audit {
			gaps.memberRow(fmt.Sprintf("%s/inventory/%d", at, i), f)
		}
	}

	total := len(accepted.Items)
	out := &Members{MembersPresent: true}
	if audit {
		out.TotalCount = &total
	}

	out.AdminsPresent = gaps.present(admins, at+"/admins_present")
	out.AdminCount, out.AdminSharePct = gaps.share(admins, total, componentsdk.RoundUp, audit, at, "admin_count", "admin_share_pct")
	out.ScopedCount, out.ScopedPct = gaps.share(scoped, total, componentsdk.RoundDown, audit, at, "scoped_count", "scoped_pct")
	if audit {
		if supers.unknown > 0 {
			gaps.partial(at+"/super_admin_count", supers.unknown, supers.doubt)
		} else {
			out.SuperAdminCount = &supers.yes
		}
	}
	out.SSOCount, out.SSOPct = gaps.share(ssoMembers, total, componentsdk.RoundDown, audit, at, "sso_count", "sso_pct")

	out.LocalPresent = gaps.present(local, at+"/local_present")
	switch {
	case local.unknown > 0:
		// A member who may or may not be local could change every value
		// over the local members.
		gaps.partial(at+"/two_factor_enabled_pct", local.unknown, local.doubt)
		if audit {
			gaps.partial(at+"/local_count", local.unknown, local.doubt)
			gaps.partial(at+"/two_factor_enabled_count", local.unknown, local.doubt)
		}
	default:
		if audit {
			out.LocalCount = &local.yes
		}
		out.TwoFactorEnabledCount, out.TwoFactorEnabledPct = gaps.share(localMFA, local.yes, componentsdk.RoundDown, audit, at, "two_factor_enabled_count", "two_factor_enabled_pct")
	}

	out.LocalAdminsPresent = gaps.present(localAdmins, at+"/local_admins_present")
	switch {
	case localAdmins.unknown > 0:
		gaps.partial(at+"/local_admin_two_factor_pct", localAdmins.unknown, localAdmins.doubt)
		if audit {
			gaps.partial(at+"/local_admin_count", localAdmins.unknown, localAdmins.doubt)
			gaps.partial(at+"/local_admin_two_factor_count", localAdmins.unknown, localAdmins.doubt)
		}
	default:
		if audit {
			out.LocalAdminCount = &localAdmins.yes
		}
		out.LocalAdminTwoFactorCount, out.LocalAdminTwoFactorPct = gaps.share(localAdminMFA, localAdmins.yes, componentsdk.RoundDown, audit, at, "local_admin_two_factor_count", "local_admin_two_factor_pct")
	}

	if audit {
		pending, err := client.ListMembers(ctx, cloudflare.MemberPending)
		if err != nil {
			gaps.notCollected(err, at+"/pending_invitation_count")
			gaps.partial(at+"/inventory", 1, err)
		} else {
			count := len(pending.Items)
			out.PendingInvitationCount = &count
			for _, m := range pending.Items {
				f := weighMember(pending, m, accountID, sso)
				gaps.memberRow(fmt.Sprintf("%s/inventory/%d", at, len(rows)), f)
				rows = append(rows, memberRow(m, f))
			}
		}
		out.Inventory = rows
	}
	return out, facts
}

// memberRow records a gap for each value of an inventory row that the
// member's answer left unsettled.
func (l gapLog) memberRow(rowAt string, f memberFacts) {
	l.rec.Helper()
	for _, v := range []struct {
		name string
		verdict
	}{{"super_admin", f.superAdmin}, {"admin", f.admin}, {"scoped", f.scoped}, {"two_factor_enabled", f.twoFactor}, {"sso", f.sso}} {
		if !v.known() {
			l.notCollected(v.cause, rowAt+"/"+v.name)
		}
	}
	if f.emailErr != nil {
		l.notCollected(f.emailErr, rowAt+"/email")
	}
}

func memberRow(m cloudflare.Member, f memberFacts) Member {
	row := Member{
		ID: m.ID, Status: m.Status, Roles: []string{},
		SuperAdmin: f.superAdmin.value(), Admin: f.admin.value(), Scoped: f.scoped.value(),
		TwoFactorEnabled: f.twoFactor.value(), SSO: f.sso.value(),
		Email: memberEmail(m),
	}
	for _, p := range m.Policies {
		for _, pg := range p.PermissionGroups {
			if pg.Name != "" && !slices.Contains(row.Roles, pg.Name) {
				row.Roles = append(row.Roles, pg.Name)
			}
		}
	}
	slices.Sort(row.Roles)
	if m.User != nil {
		var parts []string
		for _, part := range []*string{m.User.FirstName, m.User.LastName} {
			if part != nil && *part != "" {
				parts = append(parts, *part)
			}
		}
		row.Name = strings.Join(parts, " ")
	}
	return row
}

// tokenFacts is what one account token's answer settles. The rest mean
// nothing unless active is yes.
type tokenFacts struct {
	active, neverExpires, unused, ipLimited, writes, overdue verdict
}

func weighToken(tokens *cloudflare.AccountTokens, tok cloudflare.AccountToken, now time.Time) tokenFacts {
	var f tokenFacts
	if tok.Status == "" {
		f.active = unsettled(tokens.Missing("a token's status"))
	} else {
		f.active = settled(tok.Status == "active")
	}

	// Cloudflare leaves expires_on out of a token with no expiry.
	f.neverExpires = settled(tok.ExpiresOn == nil)

	switch {
	case len(tok.LastUsedOn) == 0:
		f.unused = unsettled(tokens.Missing("a token's last_used_on"))
	case missing(tok.LastUsedOn):
		f.unused = settled(true)
	default:
		var raw string
		last, ok := time.Time{}, false
		if json.Unmarshal(tok.LastUsedOn, &raw) == nil {
			last, ok = instant(raw)
		}
		if ok {
			f.unused = settled(now.Sub(last) > staleAfter)
		} else {
			f.unused = unsettled(tokens.Invalid("last_used_on", "is not a time"))
		}
	}

	// A token with no condition can be used from anywhere.
	if missing(tok.Condition) {
		f.ipLimited = settled(false)
	} else {
		var condition map[string]json.RawMessage
		var requestIP *struct {
			In    []string `json:"in"`
			NotIn []string `json:"not_in"`
		}
		switch {
		case json.Unmarshal(tok.Condition, &condition) != nil:
			f.ipLimited = unsettled(tokens.Invalid("condition", "is not an object"))
		case len(condition) > 1 || (len(condition) == 1 && condition["request_ip"] == nil):
			f.ipLimited = unsettled(tokens.Unread("a kind of token condition the collector does not recognize"))
		case len(condition) == 0 || json.Unmarshal(condition["request_ip"], &requestIP) != nil || requestIP == nil:
			f.ipLimited = unsettled(tokens.Missing("a token condition's request_ip"))
		case len(requestIP.In) > 0:
			f.ipLimited = settled(true)
		case len(requestIP.NotIn) > 0:
			// A list of addresses to refuse leaves every other one allowed.
			f.ipLimited = settled(false)
		default:
			f.ipLimited = unsettled(tokens.Missing("the addresses a token condition names"))
		}
	}

	// A permission group whose name ends in Write changes something, and one
	// that ends in Read does not. Any other name could go either way.
	var doubt error
	write := false
	if len(tok.Policies) == 0 {
		doubt = tokens.Missing("a token's policies")
	}
	for _, p := range tok.Policies {
		if p.Effect != "allow" {
			doubt = tokens.Unread("a token policy that is not an allow policy")
			continue
		}
		if len(p.PermissionGroups) == 0 {
			doubt = tokens.Missing("a token policy's permission_groups")
		}
		for _, pg := range p.PermissionGroups {
			switch {
			case strings.HasSuffix(pg.Name, " Write"):
				write = true
			case strings.HasSuffix(pg.Name, " Read"):
			case pg.Name == "":
				doubt = tokens.Missing("a permission group's name")
			default:
				doubt = tokens.Unread("a permission group whose name says neither Read nor Write")
			}
		}
	}
	switch {
	case write:
		f.writes = settled(true)
	case doubt != nil:
		f.writes = unsettled(doubt)
	default:
		f.writes = settled(false)
	}

	if tok.IssuedOn == nil {
		f.overdue = unsettled(tokens.Missing("a token's issued_on"))
	} else if issued, ok := instant(*tok.IssuedOn); ok {
		f.overdue = settled(now.Sub(issued) > staleAfter)
	} else {
		f.overdue = unsettled(tokens.Invalid("issued_on", "is not a time"))
	}
	return f
}

// readTokens rolls up the API tokens the account owns, from the list the
// run read at its start. The percentages are over the active ones.
// signedInWithOne is whether the collector's own token is one of them: the
// list then cannot be empty, so an empty one is Cloudflare refusing to show
// them.
func readTokens(level componentsdk.Level, tokens *cloudflare.AccountTokens, err error, gaps gapLog, now time.Time, signedInWithOne bool) (*APITokens, []tokenFacts) {
	const at = "/api_tokens"
	if err == nil && len(tokens.Items) == 0 && signedInWithOne {
		err = tokens.Denied("account tokens")
	}
	if err != nil {
		gaps.notCollected(err, at)
		return nil, nil
	}
	audit := level.AtLeast(componentsdk.LevelAudit)
	internal := level.AtLeast(componentsdk.LevelInternal)

	facts := make([]tokenFacts, len(tokens.Items))
	rows := make([]APIToken, len(tokens.Items))
	var active, never, unused, limited, writes, overdue tally
	for i, tok := range tokens.Items {
		f := weighToken(tokens, tok, now)
		facts[i] = f
		active.add(f.active)
		row := APIToken{ID: tok.ID, Name: tok.Name, Status: tok.Status, IssuedOn: rfc3339(tok.IssuedOn), ExpiresOn: rfc3339(tok.ExpiresOn), PermissionGroups: []string{},
			NeverExpires: f.neverExpires.value(), Unused: f.unused.value(), IPLimited: f.ipLimited.value(), WriteAccess: f.writes.value(), RotationOverdue: f.overdue.value()}
		var raw string
		if json.Unmarshal(tok.LastUsedOn, &raw) == nil {
			row.LastUsedOn = rfc3339(&raw)
		}
		for _, p := range tok.Policies {
			for _, pg := range p.PermissionGroups {
				if pg.Name != "" && !slices.Contains(row.PermissionGroups, pg.Name) {
					row.PermissionGroups = append(row.PermissionGroups, pg.Name)
				}
			}
		}
		slices.Sort(row.PermissionGroups)
		if internal {
			row.CreatorEmail = tok.Creator
		}
		rows[i] = row
		if audit {
			rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
			for name, v := range map[string]verdict{"never_expires": f.neverExpires, "unused": f.unused, "ip_limited": f.ipLimited, "write_access": f.writes, "rotation_overdue": f.overdue} {
				if !v.known() {
					gaps.notCollected(v.cause, rowAt+"/"+name)
				}
			}
		}
		if !f.active.is(true) {
			continue
		}
		never.add(f.neverExpires)
		unused.add(f.unused)
		limited.add(f.ipLimited)
		writes.add(f.writes)
		overdue.add(f.overdue)
	}

	out := &APITokens{ActivePresent: gaps.present(active, at+"/active_present")}
	if audit {
		out.Inventory = rows
	}
	if active.unknown > 0 {
		// A token that may or may not be active could change every value
		// over the active ones.
		for _, name := range []string{"never_expiring_pct", "unused_pct", "ip_limited_pct", "write_access_pct", "rotation_overdue_pct"} {
			gaps.partial(at+"/"+name, active.unknown, active.doubt)
		}
		if audit {
			for _, name := range []string{"total_count", "never_expiring_count", "unused_count", "ip_limited_count", "write_access_count", "rotation_overdue_count"} {
				gaps.partial(at+"/"+name, active.unknown, active.doubt)
			}
		}
		return out, facts
	}
	total := active.yes
	if audit {
		out.TotalCount = &total
	}
	out.NeverExpiringCount, out.NeverExpiringPct = gaps.share(never, total, componentsdk.RoundUp, audit, at, "never_expiring_count", "never_expiring_pct")
	out.UnusedCount, out.UnusedPct = gaps.share(unused, total, componentsdk.RoundUp, audit, at, "unused_count", "unused_pct")
	out.IPLimitedCount, out.IPLimitedPct = gaps.share(limited, total, componentsdk.RoundDown, audit, at, "ip_limited_count", "ip_limited_pct")
	out.WriteAccessCount, out.WriteAccessPct = gaps.share(writes, total, componentsdk.RoundUp, audit, at, "write_access_count", "write_access_pct")
	out.RotationOverdueCount, out.RotationOverduePct = gaps.share(overdue, total, componentsdk.RoundUp, audit, at, "rotation_overdue_count", "rotation_overdue_pct")
	return out, facts
}
