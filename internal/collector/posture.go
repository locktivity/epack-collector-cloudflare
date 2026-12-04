package collector

import (
	"encoding/json"
	"time"

	"github.com/locktivity/epack/componentsdk"
)

// The access-posture file's schema ID and path, the one
// componentsdk.ArtifactPath gives. The path is a constant, since epack sdk
// map finds the code behind an artifact only from a constant path.
const (
	accessSchema = "evidencepack/access-posture@v1"
	accessPath   = "artifacts/cloudflare.access-posture.json"
)

// accessSchemaVersion is the version of the access-posture schema the file
// follows.
const accessSchemaVersion = "1.0.0"

// AccessPosture is the evidencepack/access-posture@v1 file for the account's
// dashboard: who can sign in, how, and the API tokens the account owns. Each
// value is copied from the detailed artifact, and takes that value's gap
// when it has one. Values Cloudflare does not report are left out with an
// unsupported gap, and values the collector does not work out yet with a
// not_read gap. The counts are written from the audit level, as the schema
// marks them, and the present flags and percentages at every level.
type AccessPosture struct {
	SchemaVersion string             `json:"schema_version"`
	CollectedAt   string             `json:"collected_at"`
	Provider      string             `json:"provider"`
	SystemType    string             `json:"system_type"`
	SignIn        *AccessSignIn      `json:"sign_in,omitempty"`
	Members       *AccessMembers     `json:"members,omitempty"`
	Admins        *AccessAdmins      `json:"admins,omitempty"`
	Root          *AccessRoot        `json:"root,omitempty"`
	Credentials   *AccessCredentials `json:"credentials,omitempty"`
}

type AccessSignIn struct {
	SSOConfigured *bool `json:"sso_configured,omitempty"`
	MFARequired   *bool `json:"mfa_required,omitempty"`
}

type AccessMembers struct {
	MembersPresent      *bool `json:"members_present,omitempty"`
	MemberCount         *int  `json:"member_count,omitempty"`
	SSOMemberCount      *int  `json:"sso_member_count,omitempty"`
	SSOCoveragePct      pct   `json:"sso_coverage_pct,omitzero"`
	LocalMembersPresent *bool `json:"local_members_present,omitempty"`
	LocalMemberCount    *int  `json:"local_member_count,omitempty"`
	LocalMFAMemberCount *int  `json:"local_mfa_member_count,omitempty"`
	LocalMFACoveragePct pct   `json:"local_mfa_coverage_pct,omitzero"`
}

type AccessAdmins struct {
	AdminsPresent            *bool `json:"admins_present,omitempty"`
	AdminCount               *int  `json:"admin_count,omitempty"`
	AdminSharePct            pct   `json:"admin_share_pct,omitzero"`
	LocalAdminsPresent       *bool `json:"local_admins_present,omitempty"`
	LocalAdminCount          *int  `json:"local_admin_count,omitempty"`
	LocalMFAAdminCount       *int  `json:"local_mfa_admin_count,omitempty"`
	LocalAdminMFACoveragePct pct   `json:"local_admin_mfa_coverage_pct,omitzero"`
}

// AccessRoot says a Cloudflare account has no built-in root account. The
// owner is a member like any other, and is counted among them.
type AccessRoot struct {
	RootAccountsPresent   bool `json:"root_accounts_present"`
	RootAccountCount      *int `json:"root_account_count,omitempty"`
	RootMFAAccountCount   *int `json:"root_mfa_account_count,omitempty"`
	RootMFACoveragePct    pct  `json:"root_mfa_coverage_pct"`
	RootAccessKeysPresent bool `json:"root_access_keys_present"`
}

type AccessCredentials struct {
	CredentialsPresent             *bool `json:"credentials_present,omitempty"`
	CredentialCount                *int  `json:"credential_count,omitempty"`
	NeverExpiringCredentialCount   *int  `json:"never_expiring_credential_count,omitempty"`
	NeverExpiringPct               pct   `json:"never_expiring_pct,omitzero"`
	UnusedCredentialCount          *int  `json:"unused_credential_count,omitempty"`
	UnusedPct                      pct   `json:"unused_pct,omitzero"`
	WriteAccessCredentialCount     *int  `json:"write_access_credential_count,omitempty"`
	WriteAccessPct                 pct   `json:"write_access_pct,omitzero"`
	RotationOverdueCredentialCount *int  `json:"rotation_overdue_credential_count,omitempty"`
	RotationOverduePct             pct   `json:"rotation_overdue_pct,omitzero"`
}

// pct is a percentage in the access-posture file. It is left out when Read
// is false. Otherwise it is written as Value, which is nil over an empty
// population.
type pct struct {
	Value *int
	Read  bool
}

// IsZero reports whether the percentage was not read, for omitzero.
func (p pct) IsZero() bool { return !p.Read }

// MarshalJSON writes the value, or null.
func (p pct) MarshalJSON() ([]byte, error) { return json.Marshal(p.Value) }

// copied is a percentage copied from the detailed artifact. A null there is
// a real answer only when the population's present flag says it is empty,
// and is otherwise a value left out with a gap.
func copied(value *int, populated *bool) pct {
	return pct{Value: value, Read: value != nil || (populated != nil && !*populated)}
}

// The reasons the access-posture file leaves a value out.
const (
	noSSORequired  = "An SSO connector covers one email domain, and Cloudflare has no setting that makes every member sign in through SSO."
	noSCIMSetting  = "Cloudflare's API has no setting that says whether dashboard members are provisioned through SCIM."
	noExternalMark = "Cloudflare's member list has no field that marks a member from outside the organization."
	noConnectedApp = "Cloudflare's API has no list of third-party apps with access to the account."
	signInsNotRead = "Cloudflare's member list has no last sign-in. Sign-ins are in the audit log, which this collector does not read for member activity."
	fullNotWorked  = "Every Cloudflare token names its permission groups, and this collector does not yet compare them with the full list to tell a token that holds all of them."
)

// accessLeftOut lists the values left out of the access-posture file, with
// the gap code and the reason. The audit ones are audit-level counts, whose
// gaps are recorded only from the audit level.
var accessLeftOut = []struct {
	pointer string
	code    componentsdk.Code
	reason  string
	audit   bool
}{
	{"/sign_in/sso_required", componentsdk.CodeUnsupported, noSSORequired, false},
	{"/sign_in/scim_enabled", componentsdk.CodeUnsupported, noSCIMSetting, false},
	{"/members/external_members_present", componentsdk.CodeUnsupported, noExternalMark, false},
	{"/members/external_member_count", componentsdk.CodeUnsupported, noExternalMark, true},
	{"/members/inactive_member_count", componentsdk.CodeNotRead, signInsNotRead, true},
	{"/members/inactive_pct", componentsdk.CodeNotRead, signInsNotRead, false},
	{"/credentials/unrestricted_credential_count", componentsdk.CodeNotRead, fullNotWorked, true},
	{"/credentials/unrestricted_pct", componentsdk.CodeNotRead, fullNotWorked, false},
	{"/connected_apps", componentsdk.CodeUnsupported, noConnectedApp, false},
}

// accessCopies maps each detailed value to the access-posture value that
// copies it, so that a gap on the first is recorded on the second.
var accessCopies = [][2]string{
	{"/sso/configured", "/sign_in/sso_configured"},
	{"/account/two_factor_required", "/sign_in/mfa_required"},
	{"/members/members_present", "/members/members_present"},
	{"/members/total_count", "/members/member_count"},
	{"/members/sso_count", "/members/sso_member_count"},
	{"/members/sso_pct", "/members/sso_coverage_pct"},
	{"/members/local_present", "/members/local_members_present"},
	{"/members/local_count", "/members/local_member_count"},
	{"/members/two_factor_enabled_count", "/members/local_mfa_member_count"},
	{"/members/two_factor_enabled_pct", "/members/local_mfa_coverage_pct"},
	{"/members/admins_present", "/admins/admins_present"},
	{"/members/admin_count", "/admins/admin_count"},
	{"/members/admin_share_pct", "/admins/admin_share_pct"},
	{"/members/local_admins_present", "/admins/local_admins_present"},
	{"/members/local_admin_count", "/admins/local_admin_count"},
	{"/members/local_admin_two_factor_count", "/admins/local_mfa_admin_count"},
	{"/members/local_admin_two_factor_pct", "/admins/local_admin_mfa_coverage_pct"},
	{"/api_tokens/active_present", "/credentials/credentials_present"},
	{"/api_tokens/total_count", "/credentials/credential_count"},
	{"/api_tokens/never_expiring_count", "/credentials/never_expiring_credential_count"},
	{"/api_tokens/never_expiring_pct", "/credentials/never_expiring_pct"},
	{"/api_tokens/unused_count", "/credentials/unused_credential_count"},
	{"/api_tokens/unused_pct", "/credentials/unused_pct"},
	{"/api_tokens/write_access_count", "/credentials/write_access_credential_count"},
	{"/api_tokens/write_access_pct", "/credentials/write_access_pct"},
	{"/api_tokens/rotation_overdue_count", "/credentials/rotation_overdue_credential_count"},
	{"/api_tokens/rotation_overdue_pct", "/credentials/rotation_overdue_pct"},
}

// accessPosture builds the access-posture file from the detailed artifact.
func accessPosture(gaps gapLog, level componentsdk.Level, now time.Time, details *Output) *AccessPosture {
	audit := level.AtLeast(componentsdk.LevelAudit)
	out := &AccessPosture{
		SchemaVersion: accessSchemaVersion,
		CollectedAt:   now.Format(time.RFC3339),
		Provider:      "cloudflare",
		SystemType:    "platform",
		SignIn:        &AccessSignIn{},
		Root:          &AccessRoot{RootMFACoveragePct: pct{Read: true}},
	}
	for _, c := range accessCopies {
		gaps.rec.Mirror(location(c[0]), accessLocation(c[1]))
	}
	for _, v := range accessLeftOut {
		if v.audit && !audit {
			continue
		}
		gaps.rec.NotCollectedCode(accessLocation(v.pointer), v.code, v.reason)
	}
	if audit {
		none := 0
		out.Root.RootAccountCount, out.Root.RootMFAAccountCount = &none, &none
	}

	if details.SSO != nil {
		out.SignIn.SSOConfigured = details.SSO.Configured
	}
	if details.Account != nil {
		out.SignIn.MFARequired = details.Account.TwoFactorRequired
	}
	if m := details.Members; m != nil {
		present := m.MembersPresent
		out.Members = &AccessMembers{
			MembersPresent:      &present,
			MemberCount:         m.TotalCount,
			SSOMemberCount:      m.SSOCount,
			SSOCoveragePct:      copied(m.SSOPct, &present),
			LocalMembersPresent: m.LocalPresent,
			LocalMemberCount:    m.LocalCount,
			LocalMFAMemberCount: m.TwoFactorEnabledCount,
			LocalMFACoveragePct: copied(m.TwoFactorEnabledPct, m.LocalPresent),
		}
		out.Admins = &AccessAdmins{
			AdminsPresent:            m.AdminsPresent,
			AdminCount:               m.AdminCount,
			AdminSharePct:            copied(m.AdminSharePct, &present),
			LocalAdminsPresent:       m.LocalAdminsPresent,
			LocalAdminCount:          m.LocalAdminCount,
			LocalMFAAdminCount:       m.LocalAdminTwoFactorCount,
			LocalAdminMFACoveragePct: copied(m.LocalAdminTwoFactorPct, m.LocalAdminsPresent),
		}
	}
	if t := details.APITokens; t != nil {
		out.Credentials = &AccessCredentials{
			CredentialsPresent:             t.ActivePresent,
			CredentialCount:                t.TotalCount,
			NeverExpiringCredentialCount:   t.NeverExpiringCount,
			NeverExpiringPct:               copied(t.NeverExpiringPct, t.ActivePresent),
			UnusedCredentialCount:          t.UnusedCount,
			UnusedPct:                      copied(t.UnusedPct, t.ActivePresent),
			WriteAccessCredentialCount:     t.WriteAccessCount,
			WriteAccessPct:                 copied(t.WriteAccessPct, t.ActivePresent),
			RotationOverdueCredentialCount: t.RotationOverdueCount,
			RotationOverduePct:             copied(t.RotationOverduePct, t.ActivePresent),
		}
	}
	return out
}

func accessLocation(pointer string) componentsdk.Location {
	return componentsdk.Location{Schema: accessSchema, Path: accessPath, Pointer: pointer}
}
