package collector

// SchemaVersion is the version of docs/schema/v1.0.0.json, which describes
// Output. It stays 1.0.0 until the collector itself reaches v1.0.0.
const SchemaVersion = "1.0.0"

// Output is the artifact the collector emits at artifactPath. A part whose
// read failed is left out, with a gap in the collector result.
type Output struct {
	SchemaVersion string     `json:"schema_version"`
	CollectedAt   string     `json:"collected_at"`
	Account       *Account   `json:"account,omitempty"`
	ZeroTrust     *ZeroTrust `json:"zero_trust,omitempty"`
	Members       *Members   `json:"members,omitempty"`
	SSO           *SSO       `json:"sso,omitempty"`
	APITokens     *APITokens `json:"api_tokens,omitempty"`
	Events        *Events    `json:"events,omitempty"`
	Zones         *Zones     `json:"zones,omitempty"`
	Logging       *Logging   `json:"logging,omitempty"`
	Inventory     *Inventory `json:"inventory,omitempty"`
	Scanning      *Scanning  `json:"scanning,omitempty"`
}

// Account is the account the collector signed in to. Its ID is left out
// below the audit level. A value the answer lacks is null, with a gap.
type Account struct {
	ID                string  `json:"id,omitzero"`
	Name              *string `json:"name"`
	TwoFactorRequired *bool   `json:"two_factor_required"`
}

// ZeroTrust is the account's Zero Trust organization. It is left out, with
// a gap, when the organization could not be read.
type ZeroTrust struct {
	Enabled               bool                   `json:"enabled"`
	Organization          *Organization          `json:"organization,omitempty"`
	IdentityProviders     *IdentityProviders     `json:"identity_providers,omitempty"`
	Applications          *Applications          `json:"applications,omitempty"`
	Policies              *Policies              `json:"policies,omitzero"`
	Groups                *Groups                `json:"groups,omitempty"`
	Seats                 *Seats                 `json:"seats,omitempty"`
	ServiceTokens         *ServiceTokens         `json:"service_tokens,omitempty"`
	Approvals             *Approvals             `json:"approvals,omitzero"`
	Tunnels               *Tunnels               `json:"tunnels,omitempty"`
	InfrastructureTargets *InfrastructureTargets `json:"infrastructure_targets,omitzero"`
}

// Organization holds the Zero Trust organization's own settings. A session
// length or seat expiry is null when the organization sets none. Any other
// value is null only with a gap.
type Organization struct {
	SessionDurationMin             *int     `json:"session_duration_min"`
	DeviceClientSessionDurationMin *int     `json:"device_client_session_duration_min"`
	MFARequiredForAllApps          bool     `json:"mfa_required_for_all_apps"`
	MFAMethods                     []string `json:"mfa_methods"`
	DenyUnmatchedRequests          *bool    `json:"deny_unmatched_requests"`
	DashboardReadOnly              *bool    `json:"dashboard_read_only"`
	SeatExpirationDays             *int     `json:"seat_expiration_days"`
}

// IdentityProviders rolls up the identity providers Access signs users in
// with. An external provider is any but one-time PIN and Cloudflare's own
// sign-in, the two Cloudflare builds in. The counts and the inventory are
// left out below the audit level. A value is null only with a gap, or, for a
// percentage, when it has no provider to count.
type IdentityProviders struct {
	TotalCount           *int               `json:"total_count,omitzero"`
	Types                []string           `json:"types"`
	OneTimePINEnabled    *bool              `json:"one_time_pin_enabled"`
	ExternalPresent      *bool              `json:"external_present"`
	ExternalCount        *int               `json:"external_count,omitzero"`
	SCIMEnabledPresent   *bool              `json:"scim_enabled_present"`
	SCIMEnabledCount     *int               `json:"scim_enabled_count,omitzero"`
	SCIMEnabledPct       *int               `json:"scim_enabled_pct"`
	SCIMDeprovisionCount *int               `json:"scim_deprovision_count,omitzero"`
	SCIMDeprovisionPct   *int               `json:"scim_deprovision_pct"`
	Inventory            []IdentityProvider `json:"inventory,omitzero"`
}

// IdentityProvider is one row of the identity providers inventory. A value
// the answer lacks is null, with a gap.
type IdentityProvider struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Type                string `json:"type"`
	External            *bool  `json:"external"`
	SCIMEnabled         *bool  `json:"scim_enabled"`
	SCIMUserDeprovision *bool  `json:"scim_user_deprovision"`
	SCIMSeatDeprovision *bool  `json:"scim_seat_deprovision"`
}

// Applications rolls up the Access applications. The percentages are over
// the applications people sign in to: those with an allow policy or a bypass
// policy. The counts and the inventory are left out below the audit level.
// A value is null only with a gap, or when no application has people sign
// in.
type Applications struct {
	TotalCount                   *int          `json:"total_count,omitzero"`
	SignInPresent                *bool         `json:"sign_in_present"`
	SignInCount                  *int          `json:"sign_in_count,omitzero"`
	MFARequiredCount             *int          `json:"mfa_required_count,omitzero"`
	MFARequiredPct               *int          `json:"mfa_required_pct"`
	BypassPresent                *bool         `json:"bypass_present"`
	OpenToEveryonePresent        *bool         `json:"open_to_everyone_present"`
	IdentityProviderLimitedCount *int          `json:"identity_provider_limited_count,omitzero"`
	IdentityProviderLimitedPct   *int          `json:"identity_provider_limited_pct"`
	SessionDurationMaxMin        *int          `json:"session_duration_max_min"`
	InfrastructureCount          *int          `json:"infrastructure_count,omitzero"`
	ApprovalRequiredCount        *int          `json:"approval_required_count,omitzero"`
	Inventory                    []Application `json:"inventory,omitzero"`
}

// Application is one row of the applications inventory. A value the answer
// does not settle is null, with a gap. MFARequired is also null for an
// application nobody signs in to.
type Application struct {
	ID                         string              `json:"id"`
	Name                       string              `json:"name"`
	Type                       string              `json:"type"`
	Hostnames                  []string            `json:"hostnames"`
	SessionDurationMin         *int                `json:"session_duration_min"`
	SignIn                     *bool               `json:"sign_in"`
	MFARequired                *bool               `json:"mfa_required"`
	IdentityProviderLimited    *bool               `json:"identity_provider_limited"`
	AllowedIdentityProviderIDs []string            `json:"allowed_identity_provider_ids"`
	ApprovalRequired           *bool               `json:"approval_required"`
	Policies                   []ApplicationPolicy `json:"policies"`
}

// ApplicationPolicy is one of an application's policies, in order.
type ApplicationPolicy struct {
	ID                         string `json:"id"`
	Name                       string `json:"name"`
	Decision                   string `json:"decision"`
	Precedence                 *int   `json:"precedence"`
	RequiresMFA                *bool  `json:"requires_mfa"`
	NamesIdentityProviderGroup *bool  `json:"names_identity_provider_group"`
	SessionDurationMin         *int   `json:"session_duration_min"`
	ApprovalRequired           bool   `json:"approval_required"`
}

// Policies rolls up the account's reusable policies. It is left out below
// the audit level.
type Policies struct {
	ReusableCount *int `json:"reusable_count"`
}

// Groups rolls up the Access groups. The counts and the inventory are left
// out below the audit level.
type Groups struct {
	GroupsPresent               bool    `json:"groups_present"`
	TotalCount                  *int    `json:"total_count,omitzero"`
	IdentityProviderMappedCount *int    `json:"identity_provider_mapped_count,omitzero"`
	IdentityProviderMappedPct   *int    `json:"identity_provider_mapped_pct"`
	Inventory                   []Group `json:"inventory,omitzero"`
}

// Group is one row of the groups inventory.
type Group struct {
	ID                         string   `json:"id"`
	Name                       string   `json:"name"`
	RuleKinds                  []string `json:"rule_kinds"`
	NamesIdentityProviderGroup *bool    `json:"names_identity_provider_group"`
}

// Seats rolls up the people who hold an Access or Gateway seat. A seat is
// inactive when its holder's last successful login is more than 90 days
// old. The counts and the inventory are left out below the audit level.
type Seats struct {
	SeatsPresent  *bool  `json:"seats_present"`
	TotalCount    *int   `json:"total_count,omitzero"`
	InactiveCount *int   `json:"inactive_count,omitzero"`
	InactivePct   *int   `json:"inactive_pct"`
	Inventory     []Seat `json:"inventory,omitzero"`
}

// Seat is one row of the seats inventory. The holder's email and name are
// left out below the internal level.
type Seat struct {
	ID                  string  `json:"id"`
	AccessSeat          bool    `json:"access_seat"`
	GatewaySeat         bool    `json:"gateway_seat"`
	LastSuccessfulLogin *string `json:"last_successful_login"`
	Inactive            *bool   `json:"inactive"`
	Email               string  `json:"email,omitzero"`
	Name                string  `json:"name,omitzero"`
}

// ServiceTokens rolls up the Access service tokens. A token is unused when
// it was never used or last used more than 90 days ago. The counts and the
// inventory are left out below the audit level.
type ServiceTokens struct {
	ServiceTokensPresent bool           `json:"service_tokens_present"`
	TotalCount           *int           `json:"total_count,omitzero"`
	NeverExpiringCount   *int           `json:"never_expiring_count,omitzero"`
	NeverExpiringPct     *int           `json:"never_expiring_pct"`
	UnusedCount          *int           `json:"unused_count,omitzero"`
	UnusedPct            *int           `json:"unused_pct"`
	Inventory            []ServiceToken `json:"inventory,omitzero"`
}

// ServiceToken is one row of the service tokens inventory.
type ServiceToken struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Enabled      *bool   `json:"enabled"`
	CreatedAt    *string `json:"created_at"`
	ExpiresAt    *string `json:"expires_at"`
	LastSeenAt   *string `json:"last_seen_at"`
	NeverExpires *bool   `json:"never_expires"`
	Unused       *bool   `json:"unused"`
}

// Approvals holds the requests for access that needed an approver over the
// events window. It is left out below the audit level.
type Approvals struct {
	DecisionCount *int       `json:"decision_count"`
	Inventory     []Approval `json:"inventory"`
}

// Approval is one request for access. The requester's and approver's emails
// are left out below the internal level. The reason the requester typed is
// never written.
type Approval struct {
	ID             string  `json:"id"`
	ApplicationAUD string  `json:"application_aud"`
	RequestedAt    *string `json:"requested_at"`
	Decided        *bool   `json:"decided"`
	Decision       *string `json:"decision"`
	DecidedAt      *string `json:"decided_at"`
	GrantedMinutes *int    `json:"granted_minutes"`
	ApproverSignIn *string `json:"approver_sign_in"`
	RequesterEmail string  `json:"requester_email,omitzero"`
	ApproverEmail  string  `json:"approver_email,omitzero"`
}

// Tunnels rolls up the account's Cloudflare Tunnels. The hostname values
// cover the public hostnames of the tunnels whose configuration Cloudflare
// holds, since a tunnel configured on the origin machine has no rules to
// read. The counts and the inventory are left out below the audit level.
type Tunnels struct {
	TunnelsPresent       bool     `json:"tunnels_present"`
	TotalCount           *int     `json:"total_count,omitzero"`
	RemotelyManagedCount *int     `json:"remotely_managed_count,omitzero"`
	RemotelyManagedPct   *int     `json:"remotely_managed_pct"`
	HostnamesPresent     *bool    `json:"hostnames_present"`
	HostnameCount        *int     `json:"hostname_count,omitzero"`
	AccessRequiredCount  *int     `json:"access_required_count,omitzero"`
	AccessRequiredPct    *int     `json:"access_required_pct"`
	Inventory            []Tunnel `json:"inventory,omitzero"`
}

// Tunnel is one row of the tunnels inventory. Ingress is null for a tunnel
// configured on the origin machine, and, with a gap, for one whose
// configuration could not be read.
type Tunnel struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Status          string          `json:"status"`
	ConfigSource    string          `json:"config_source"`
	RemotelyManaged *bool           `json:"remotely_managed"`
	Ingress         []TunnelIngress `json:"ingress"`
}

// TunnelIngress is one of a tunnel's ingress rules. Hostname is null on the
// rule that catches every other request.
type TunnelIngress struct {
	Hostname       *string `json:"hostname"`
	ServiceScheme  string  `json:"service_scheme"`
	AccessRequired *bool   `json:"access_required"`
}

// InfrastructureTargets holds the hosts registered as targets for
// infrastructure applications. It is left out below the audit level.
type InfrastructureTargets struct {
	TotalCount *int                   `json:"total_count"`
	Inventory  []InfrastructureTarget `json:"inventory"`
}

// InfrastructureTarget is one row of the targets inventory. Its addresses
// are left out below the internal level.
type InfrastructureTarget struct {
	ID          string   `json:"id"`
	Hostname    string   `json:"hostname"`
	IPAddresses []string `json:"ip_addresses,omitzero"`
}

// Members rolls up the account's accepted members. A local member can sign
// in without SSO: their email domain has no enabled, verified SSO connector.
// An admin holds Administrator or Super Administrator on the whole account.
// The counts and the inventory are left out below the audit level.
type Members struct {
	MembersPresent           bool     `json:"members_present"`
	TotalCount               *int     `json:"total_count,omitzero"`
	PendingInvitationCount   *int     `json:"pending_invitation_count,omitzero"`
	LocalPresent             *bool    `json:"local_present"`
	LocalCount               *int     `json:"local_count,omitzero"`
	SSOCount                 *int     `json:"sso_count,omitzero"`
	SSOPct                   *int     `json:"sso_pct"`
	TwoFactorEnabledCount    *int     `json:"two_factor_enabled_count,omitzero"`
	TwoFactorEnabledPct      *int     `json:"two_factor_enabled_pct"`
	SuperAdminCount          *int     `json:"super_admin_count,omitzero"`
	AdminsPresent            *bool    `json:"admins_present"`
	AdminCount               *int     `json:"admin_count,omitzero"`
	AdminSharePct            *int     `json:"admin_share_pct"`
	LocalAdminsPresent       *bool    `json:"local_admins_present"`
	LocalAdminCount          *int     `json:"local_admin_count,omitzero"`
	LocalAdminTwoFactorCount *int     `json:"local_admin_two_factor_count,omitzero"`
	LocalAdminTwoFactorPct   *int     `json:"local_admin_two_factor_pct"`
	ScopedCount              *int     `json:"scoped_count,omitzero"`
	ScopedPct                *int     `json:"scoped_pct"`
	Inventory                []Member `json:"inventory,omitzero"`
}

// Member is one row of the members inventory: an accepted member or a
// pending invitation. The email and name are left out below the internal
// level.
type Member struct {
	ID               string   `json:"id"`
	Status           string   `json:"status"`
	Roles            []string `json:"roles"`
	Scoped           *bool    `json:"scoped"`
	Admin            *bool    `json:"admin"`
	SuperAdmin       *bool    `json:"super_admin"`
	TwoFactorEnabled *bool    `json:"two_factor_enabled"`
	SSO              *bool    `json:"sso"`
	Email            string   `json:"email,omitzero"`
	Name             string   `json:"name,omitzero"`
}

// SSO holds the dashboard SSO connectors.
type SSO struct {
	Configured *bool          `json:"configured"`
	Connectors []SSOConnector `json:"connectors"`
}

// SSOConnector is one dashboard SSO connector. Its ID is left out below the
// audit level.
type SSOConnector struct {
	ID                 string  `json:"id,omitzero"`
	EmailDomain        string  `json:"email_domain"`
	Enabled            *bool   `json:"enabled"`
	VerificationStatus *string `json:"verification_status"`
}

// APITokens rolls up the API tokens the account owns. The percentages are
// over the active ones. The counts and the inventory are left out below the
// audit level.
type APITokens struct {
	ActivePresent        *bool      `json:"active_present"`
	TotalCount           *int       `json:"total_count,omitzero"`
	NeverExpiringCount   *int       `json:"never_expiring_count,omitzero"`
	NeverExpiringPct     *int       `json:"never_expiring_pct"`
	UnusedCount          *int       `json:"unused_count,omitzero"`
	UnusedPct            *int       `json:"unused_pct"`
	IPLimitedCount       *int       `json:"ip_limited_count,omitzero"`
	IPLimitedPct         *int       `json:"ip_limited_pct"`
	WriteAccessCount     *int       `json:"write_access_count,omitzero"`
	WriteAccessPct       *int       `json:"write_access_pct"`
	RotationOverdueCount *int       `json:"rotation_overdue_count,omitzero"`
	RotationOverduePct   *int       `json:"rotation_overdue_pct"`
	Inventory            []APIToken `json:"inventory,omitzero"`
}

// APIToken is one row of the tokens inventory. The creator's email is left
// out below the internal level.
type APIToken struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Status           string   `json:"status"`
	IssuedOn         *string  `json:"issued_on"`
	ExpiresOn        *string  `json:"expires_on"`
	LastUsedOn       *string  `json:"last_used_on"`
	NeverExpires     *bool    `json:"never_expires"`
	Unused           *bool    `json:"unused"`
	IPLimited        *bool    `json:"ip_limited"`
	WriteAccess      *bool    `json:"write_access"`
	RotationOverdue  *bool    `json:"rotation_overdue"`
	PermissionGroups []string `json:"permission_groups"`
	CreatorEmail     string   `json:"creator_email,omitzero"`
}

// Events rolls up the account's audit log over the window. A change is an
// entry a person or a token made, as opposed to one the system wrote. The
// counts and the inventory are left out below the audit level.
type Events struct {
	WindowDays            int     `json:"window_days"`
	GlobalAPIKeyUsed      *bool   `json:"global_api_key_used"`
	ChangesPresent        *bool   `json:"changes_present"`
	ChangeCount           *int    `json:"change_count,omitzero"`
	DashboardChangeCount  *int    `json:"dashboard_change_count,omitzero"`
	DashboardChangePct    *int    `json:"dashboard_change_pct"`
	RoleChangeCount       *int    `json:"role_change_count,omitzero"`
	MemberAddedCount      *int    `json:"member_added_count,omitzero"`
	MemberRemovedCount    *int    `json:"member_removed_count,omitzero"`
	TokenChangeCount      *int    `json:"token_change_count,omitzero"`
	AccessRevocationCount *int    `json:"access_revocation_count,omitzero"`
	Inventory             []Event `json:"inventory,omitzero"`
}

// Event is one counted entry of the audit log. The actor's email and IP
// address are left out below the internal level.
type Event struct {
	ID           string  `json:"id"`
	Time         *string `json:"time"`
	Kind         string  `json:"kind"`
	Action       string  `json:"action"`
	ResourceType string  `json:"resource_type"`
	ResourceID   string  `json:"resource_id"`
	ActorID      string  `json:"actor_id"`
	ActorContext string  `json:"actor_context"`
	Result       string  `json:"result"`
	ActorEmail   string  `json:"actor_email,omitzero"`
	ActorIP      string  `json:"actor_ip,omitzero"`
}

// Zones rolls up the account's zones. Each percentage counts the zones
// Cloudflare serves, whose status is active. The counts are left out below
// the audit level.
type Zones struct {
	ZonesPresent  bool         `json:"zones_present"`
	TotalCount    *int         `json:"total_count,omitzero"`
	ActivePresent *bool        `json:"active_present"`
	ActiveCount   *int         `json:"active_count,omitzero"`
	TLS           ZoneTLS      `json:"tls"`
	DNSSECCount   *int         `json:"dnssec_count,omitzero"`
	DNSSECPct     *int         `json:"dnssec_pct"`
	Firewall      ZoneFirewall `json:"firewall"`
	Inventory     []Zone       `json:"inventory"`
}

// ZoneTLS rolls up the active zones' TLS settings.
type ZoneTLS struct {
	StrictCount       *int `json:"strict_count,omitzero"`
	StrictPct         *int `json:"strict_pct"`
	MinVersion12Count *int `json:"min_version_1_2_count,omitzero"`
	MinVersion12Pct   *int `json:"min_version_1_2_pct"`
	HSTSCount         *int `json:"hsts_count,omitzero"`
	HSTSPct           *int `json:"hsts_pct"`
	AlwaysHTTPSCount  *int `json:"always_https_count,omitzero"`
	AlwaysHTTPSPct    *int `json:"always_https_pct"`
	TLS13Count        *int `json:"tls_1_3_count,omitzero"`
	TLS13Pct          *int `json:"tls_1_3_pct"`
}

// ZoneFirewall rolls up the active zones' firewall rulesets.
type ZoneFirewall struct {
	ManagedRulesetCount *int  `json:"managed_ruleset_count,omitzero"`
	ManagedRulesetPct   *int  `json:"managed_ruleset_pct"`
	CustomRulesCount    *int  `json:"custom_rules_count,omitzero"`
	CustomRulesPct      *int  `json:"custom_rules_pct"`
	RateLimitingCount   *int  `json:"rate_limiting_count,omitzero"`
	RateLimitingPct     *int  `json:"rate_limiting_pct"`
	DDoSWeakenedPresent *bool `json:"ddos_weakened_present"`
}

// Zone is one row of the zones inventory. Every value from ssl_mode on is
// null for a zone Cloudflare does not serve, whose settings are not read.
// The ID and the two rule counts are left out below the audit level.
type Zone struct {
	ID                 string    `json:"id,omitzero"`
	Name               *string   `json:"name"`
	Status             *string   `json:"status"`
	Plan               *string   `json:"plan"`
	SSLMode            *string   `json:"ssl_mode"`
	MinTLSVersion      *string   `json:"min_tls_version"`
	HSTS               *ZoneHSTS `json:"hsts"`
	AlwaysUseHTTPS     *bool     `json:"always_use_https"`
	TLS13              *bool     `json:"tls_1_3"`
	DNSSECStatus       *string   `json:"dnssec_status"`
	ManagedRulesets    *bool     `json:"managed_rulesets"`
	CustomRules        *bool     `json:"custom_rules"`
	CustomRuleCount    *int      `json:"custom_rule_count,omitzero"`
	RateLimiting       *bool     `json:"rate_limiting"`
	RateLimitRuleCount *int      `json:"rate_limit_rule_count,omitzero"`
	DDoSOverride       *bool     `json:"ddos_override"`
}

// ZoneHSTS is a zone's HTTP Strict Transport Security header setting.
type ZoneHSTS struct {
	Enabled           bool  `json:"enabled"`
	MaxAgeSeconds     *int  `json:"max_age_seconds"`
	IncludeSubdomains *bool `json:"include_subdomains"`
	Preload           *bool `json:"preload"`
}

// Logging holds what the account exports, which of its buckets are locked
// against deletion, and where it routes alerts. A part whose read failed is
// left out, with a gap.
type Logging struct {
	Logpush       *Logpush       `json:"logpush,omitempty"`
	BucketLocks   *BucketLocks   `json:"bucket_locks,omitempty"`
	Notifications *Notifications `json:"notifications,omitempty"`
}

// Logpush rolls up the Logpush jobs on the account and its zones. Datasets
// is null, with a gap, when a job that may be exporting could not be read.
// The count and the inventory are left out below the audit level.
type Logpush struct {
	JobCount          *int         `json:"job_count,omitzero"`
	Datasets          []string     `json:"datasets"`
	AuditLogsExported *bool        `json:"audit_logs_exported"`
	Inventory         []LogpushJob `json:"inventory,omitzero"`
}

// LogpushJob is one row of the Logpush inventory. ZoneID is left out for a
// job on the account. DestinationKind is the scheme of the job's
// destination. The rest of the destination can carry a credential and is
// never written.
type LogpushJob struct {
	ID              *int64  `json:"id"`
	Scope           string  `json:"scope"`
	ZoneID          string  `json:"zone_id,omitzero"`
	Dataset         *string `json:"dataset"`
	Enabled         *bool   `json:"enabled"`
	DestinationKind *string `json:"destination_kind"`
}

// BucketLocks rolls up which R2 buckets have an enabled lock rule. The
// count is left out below the audit level.
type BucketLocks struct {
	BucketsPresent bool `json:"buckets_present"`
	LockedCount    *int `json:"locked_count,omitzero"`
	LockedPct      *int `json:"locked_pct"`
}

// Notifications rolls up the account's notification policies. The two lists
// cover the enabled policies that send to at least one destination, and are
// null, with a gap, when a policy could not be read. The count and the
// inventory are left out below the audit level.
type Notifications struct {
	PolicyCount      *int                 `json:"policy_count,omitzero"`
	AlertTypes       []string             `json:"alert_types"`
	DestinationKinds []string             `json:"destination_kinds"`
	Inventory        []NotificationPolicy `json:"inventory,omitzero"`
}

// NotificationPolicy is one row of the notification inventory. The email
// addresses and webhook names are left out below the internal level.
type NotificationPolicy struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	AlertType        *string  `json:"alert_type"`
	Enabled          *bool    `json:"enabled"`
	DestinationKinds []string `json:"destination_kinds"`
	Emails           []string `json:"emails,omitzero"`
	Webhooks         []string `json:"webhooks,omitzero"`
}

// Inventory lists what the account holds. Each part is left out, with a
// gap, when its list could not be read.
type Inventory struct {
	DNS     *DNS     `json:"dns,omitempty"`
	Workers *Workers `json:"workers,omitzero"`
	R2      *R2      `json:"r2,omitzero"`
	KV      *KV      `json:"kv,omitzero"`
	D1      *D1      `json:"d1,omitzero"`
}

// DNS rolls up the DNS records of the zones Cloudflare serves. The counts
// and the records are left out below the audit level.
type DNS struct {
	RecordCount      *int        `json:"record_count,omitzero"`
	ProxiablePresent *bool       `json:"proxiable_present"`
	ProxiableCount   *int        `json:"proxiable_count,omitzero"`
	ProxiedCount     *int        `json:"proxied_count,omitzero"`
	ProxiedPct       *int        `json:"proxied_pct"`
	Records          []DNSRecord `json:"records,omitzero"`
}

// DNSRecord is one row of the DNS inventory. Its content is left out below
// the internal level.
type DNSRecord struct {
	ZoneID    string `json:"zone_id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Proxiable *bool  `json:"proxiable"`
	Proxied   *bool  `json:"proxied"`
	Content   string `json:"content,omitzero"`
}

// Workers holds the account's Workers scripts. It is left out below the
// audit level.
type Workers struct {
	ScriptCount *int           `json:"script_count"`
	Scripts     []WorkerScript `json:"scripts"`
}

// WorkerScript is one row of the Workers inventory.
type WorkerScript struct {
	Name       string   `json:"name"`
	CreatedOn  *string  `json:"created_on"`
	ModifiedOn *string  `json:"modified_on"`
	Tags       []string `json:"tags"`
}

// KV holds the account's Workers KV namespaces. It is left out below the
// audit level.
type KV struct {
	NamespaceCount *int          `json:"namespace_count"`
	Namespaces     []KVNamespace `json:"namespaces"`
}

// KVNamespace is one row of the KV inventory.
type KVNamespace struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// D1 holds the account's D1 databases. It is left out below the audit
// level.
type D1 struct {
	DatabaseCount *int         `json:"database_count"`
	Databases     []D1Database `json:"databases"`
}

// D1Database is one row of the D1 inventory.
type D1Database struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	CreatedAt *string `json:"created_at"`
}

// R2 holds the account's R2 buckets. It is left out below the audit level.
type R2 struct {
	BucketCount *int     `json:"bucket_count"`
	Buckets     []Bucket `json:"buckets"`
}

// Bucket is one row of the bucket inventory.
type Bucket struct {
	Name          string  `json:"name"`
	CreatedOn     *string `json:"created_on"`
	Locked        *bool   `json:"locked"`
	LockRuleCount *int    `json:"lock_rule_count"`
}

// Scanning holds what Cloudflare's own scanners watch and report. A part
// whose read failed is left out, with a gap. The rows per zone are left out
// below the audit level.
type Scanning struct {
	Insights   *Insights     `json:"insights,omitempty"`
	ClientSide *ClientSide   `json:"client_side,omitempty"`
	APIShield  *APIShield    `json:"api_shield,omitempty"`
	Zones      []ScannedZone `json:"zones,omitzero"`
}

// Insights rolls up the account's open Security Insights findings: those
// nobody has archived and the last scan still found. OldestOpenDays is null
// when none is open. The count and the rows are left out below the audit
// level.
type Insights struct {
	OpenPresent         *bool     `json:"open_present"`
	OpenCount           *int      `json:"open_count,omitzero"`
	CriticalOpenPresent *bool     `json:"critical_open_present"`
	OldestOpenDays      *int      `json:"oldest_open_days"`
	Findings            []Finding `json:"findings,omitzero"`
}

// Finding is one Security Insights finding nobody has archived. Severity is
// low, moderate or critical. ID and Subject are left out below the internal
// level, since a finding can be about a person or an address.
type Finding struct {
	ID         string  `json:"id,omitzero"`
	IssueClass string  `json:"issue_class"`
	IssueType  string  `json:"issue_type"`
	Severity   *string `json:"severity"`
	Status     *string `json:"status"`
	Since      *string `json:"since"`
	Subject    string  `json:"subject,omitzero"`
}

// ClientSide rolls up client-side script monitoring over the zones
// Cloudflare serves. The counts are left out below the audit level.
type ClientSide struct {
	EnabledCount *int `json:"enabled_count,omitzero"`
	EnabledPct   *int `json:"enabled_pct"`
	ScriptCount  *int `json:"script_count,omitzero"`
}

// APIShield rolls up the API endpoints saved to Endpoint Management over
// the zones Cloudflare serves. The counts are left out below the audit
// level.
type APIShield struct {
	SavedEndpointCount      *int `json:"saved_endpoint_count,omitzero"`
	ZonesWithEndpointsCount *int `json:"zones_with_endpoints_count,omitzero"`
	ZonesWithEndpointsPct   *int `json:"zones_with_endpoints_pct"`
}

// ScannedZone is one active zone's row of what the scanning rollups count.
type ScannedZone struct {
	ZoneID                string `json:"zone_id"`
	ClientSideEnabled     *bool  `json:"client_side_enabled"`
	ClientSideScriptCount *int   `json:"client_side_script_count"`
	SavedEndpointCount    *int   `json:"saved_endpoint_count"`
}
