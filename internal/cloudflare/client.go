// Package cloudflare reads one Cloudflare account through Cloudflare's API.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"
)

// Host is the API's host, the only host the client sends the token to.
const Host = "api.cloudflare.com"

const baseURL = "https://" + Host + "/client/v4"

// Operation names, one per API call. They count each call in the collector
// result and key the test kit's fault matrix and the trace map, so rename
// one only on purpose.
const (
	OpVerifyToken               = "cloudflare.token.verify"
	OpGetAccount                = "cloudflare.account.get"
	OpGetAccessOrganization     = "cloudflare.access_organization.get"
	OpListIdentityProviders     = "cloudflare.identity_providers.list"
	OpListAccessApps            = "cloudflare.access_apps.list"
	OpListAccessPolicies        = "cloudflare.access_policies.list"
	OpListAccessGroups          = "cloudflare.access_groups.list"
	OpListAccessUsers           = "cloudflare.access_users.list"
	OpListServiceTokens         = "cloudflare.service_tokens.list"
	OpListAccessRequests        = "cloudflare.access_requests.list"
	OpGetAccessRequest          = "cloudflare.access_request.get"
	OpListTunnels               = "cloudflare.tunnels.list"
	OpGetTunnelConfig           = "cloudflare.tunnel_config.get"
	OpListInfrastructureTargets = "cloudflare.infrastructure_targets.list"
	OpListMembers               = "cloudflare.members.list"
	OpListSSOConnectors         = "cloudflare.sso_connectors.list"
	OpListTokens                = "cloudflare.tokens.list"
	OpListAuditLogs             = "cloudflare.audit_logs.list"
	OpListAPIKeyEvents          = "cloudflare.api_key_events.list"
	OpListZones                 = "cloudflare.zones.list"
	OpGetZoneSetting            = "cloudflare.zone_setting.get"
	OpGetDNSSEC                 = "cloudflare.dnssec.get"
	OpGetZoneRuleset            = "cloudflare.zone_ruleset.get"
	OpListLogpushJobs           = "cloudflare.logpush_jobs.list"
	OpListBuckets               = "cloudflare.buckets.list"
	OpGetBucketLock             = "cloudflare.bucket_lock.get"
	OpListNotificationPolicies  = "cloudflare.notification_policies.list"
	OpListDNSRecords            = "cloudflare.dns_records.list"
	OpListWorkersScripts        = "cloudflare.workers_scripts.list"
	OpListKVNamespaces          = "cloudflare.kv_namespaces.list"
	OpListD1Databases           = "cloudflare.d1_databases.list"
	OpListInsights              = "cloudflare.insights.list"
	OpListZoneInsights          = "cloudflare.zone_insights.list"
	OpGetClientSideSettings     = "cloudflare.client_side_settings.get"
	OpListClientSideScripts     = "cloudflare.client_side_scripts.list"
	OpListAPIOperations         = "cloudflare.api_operations.list"
)

// Permission groups, by the names Cloudflare's dashboard and API description
// give them.
const (
	PermissionAccountSettingsRead  = "Account Settings Read"
	PermissionAccountAPITokensRead = "Account API Tokens Read"
	PermissionSSOConnectorRead     = "SSO Connector Read"
	PermissionZeroTrustRead        = "Zero Trust Read"
	PermissionTunnelRead           = "Cloudflare Tunnel Read"
	PermissionZoneSettingsRead     = "Zone Settings Read"
	PermissionDNSRead              = "DNS Read"
	PermissionZoneWAFRead          = "Zone WAF Read"
	PermissionLogsWrite            = "Logs Write"
	PermissionWorkersScriptsRead   = "Workers Scripts Read"
	PermissionR2StorageRead        = "Workers R2 Storage Read"
	PermissionKVStorageRead        = "Workers KV Storage Read"
	PermissionD1Read               = "D1 Read"
	PermissionAPIGatewayRead       = "Domain API Gateway Read"
	PermissionAccountInsightsRead  = "Account Security Center Insights Read"
	PermissionZoneInsightsRead     = "Zone Security Center Insights Read"
	PermissionDDoSRulesetRead      = "HTTP DDoS Managed Ruleset Read"
)

// permissions holds the permission group each call needs, of the groups the
// collector asks for. The sandbox's probe found them by leaving groups out
// of a token and sending every call. Verifying a token, reading the account
// and listing zones declare none: any of the token's groups allows them.
// Three reads have a second group that allows them, which the collector
// does not ask for: Account Rulesets Read for rulesets, Notifications Read
// for notification policies and Page Shield Read for client-side security.
// Cloudflare has no read-only group for Logpush jobs.
var permissions = map[string]string{
	OpGetAccessOrganization:     PermissionZeroTrustRead,
	OpListIdentityProviders:     PermissionZeroTrustRead,
	OpListAccessApps:            PermissionZeroTrustRead,
	OpListAccessPolicies:        PermissionZeroTrustRead,
	OpListAccessGroups:          PermissionZeroTrustRead,
	OpListAccessUsers:           PermissionZeroTrustRead,
	OpListServiceTokens:         PermissionZeroTrustRead,
	OpListAccessRequests:        PermissionZeroTrustRead,
	OpGetAccessRequest:          PermissionZeroTrustRead,
	OpListTunnels:               PermissionTunnelRead,
	OpGetTunnelConfig:           PermissionTunnelRead,
	OpListInfrastructureTargets: PermissionZeroTrustRead,
	OpListMembers:               PermissionAccountSettingsRead,
	OpListSSOConnectors:         PermissionSSOConnectorRead,
	OpListTokens:                PermissionAccountAPITokensRead,
	OpListAuditLogs:             PermissionAccountSettingsRead,
	OpListAPIKeyEvents:          PermissionAccountSettingsRead,
	OpGetZoneSetting:            PermissionZoneSettingsRead,
	OpGetDNSSEC:                 PermissionDNSRead,
	OpGetZoneRuleset:            PermissionZoneWAFRead,
	OpListLogpushJobs:           PermissionLogsWrite,
	OpListBuckets:               PermissionR2StorageRead,
	OpGetBucketLock:             PermissionR2StorageRead,
	OpListNotificationPolicies:  PermissionAccountSettingsRead,
	OpListDNSRecords:            PermissionDNSRead,
	OpListWorkersScripts:        PermissionWorkersScriptsRead,
	OpListKVNamespaces:          PermissionKVStorageRead,
	OpListD1Databases:           PermissionD1Read,
	OpGetClientSideSettings:     PermissionZoneSettingsRead,
	OpListClientSideScripts:     PermissionZoneSettingsRead,
	OpListAPIOperations:         PermissionAPIGatewayRead,
	OpListInsights:              PermissionAccountInsightsRead,
	OpListZoneInsights:          PermissionZoneInsightsRead,
}

// permission is the group a call needs. One operation reads all four ruleset
// phases, and the HTTP DDoS phase has a group of its own.
func permission(op, path string) string {
	if op == OpGetZoneRuleset && strings.Contains(path, "/phases/ddos_l7/") {
		return PermissionDDoSRulesetRead
	}
	return permissions[op]
}

// Page sizes, each the largest Cloudflare's API description allows for its
// lists, and 1000 where it allows more.
const (
	accessPageSize   = 1000
	tunnelPageSize   = 1000
	targetPageSize   = 1000
	memberPageSize   = 50
	tokenPageSize    = 50
	auditPageSize    = 1000
	zonePageSize     = 50
	bucketPageSize   = 1000
	dnsPageSize      = 1000
	kvPageSize       = 1000
	d1PageSize       = 1000
	insightPageSize  = 1000
	scriptPageSize   = 100
	endpointPageSize = 50
)

const (
	maxResponseBytes = 32 << 20
	maxErrorBytes    = 4 << 10
	maxPages         = 1000

	// classifiedBytes is how much of a body the SDK passes to Classify. A
	// body that long is cut off and cannot be decoded.
	classifiedBytes = 64 << 10
)

const (
	MemberAccepted = "accepted"
	MemberPending  = "pending"
)

var ZoneSettings = []string{"ssl", "min_tls_version", "security_header", "always_use_https", "tls_1_3"}

var RulesetPhases = []string{"http_request_firewall_managed", "http_request_firewall_custom", "http_ratelimit", "ddos_l7"}

// Client has no retry loop of its own: its calls go through the client
// componentsdk.NewHTTPClient returns, which retries the calls it can.
type Client struct {
	http      *http.Client
	accountID string
	token     string
}

func NewClient(httpClient *http.Client, accountID, token string) *Client {
	return &Client{http: httpClient, accountID: accountID, token: token}
}

type Token struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	AccountOwned bool   `json:"-"`
}

// Answer is the call a result came from. A caller that finds a field it
// needs missing leaves the value out with a gap that names the call.
type Answer struct {
	op   string
	resp *http.Response
}

// Missing is the error for an answer that lacks field.
func (a Answer) Missing(field string) error {
	return componentsdk.ResponseError(a.resp, invalidResponse(a.op, "has no "+field))
}

// Unread is the error for an answer that holds something the collector does
// not recognize, such as a kind of rule Cloudflare added later, so that a
// value it could change is left out, not guessed.
func (a Answer) Unread(what string) error {
	return componentsdk.ResponseError(a.resp, componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("%s: the response holds %s", a.op, what)))
}

// Denied is the error for a list that came back empty where it cannot be:
// Cloudflare answers a token that lacks a permission with an empty list, so
// what looks like none is a refusal.
func (a Answer) Denied(what string) error {
	return componentsdk.ResponseError(a.resp, componentsdk.CodeError(componentsdk.CodePermissionDenied, fmt.Errorf("%s: the response lists no %s, which this token cannot be shown", a.op, what)))
}

// Lacking is the error for a list Cloudflare answers short or empty, with no
// error, for a token that lacks a permission group. It is for the answer
// that shows the collector's own token lacks the group: the account's token
// list.
func (a Answer) Lacking(group, what string) error {
	return componentsdk.ResponseError(a.resp, componentsdk.CodeError(componentsdk.CodePermissionDenied,
		fmt.Errorf("%s: the collector's token does not hold %s, and Cloudflare leaves %s out of its answer to such a token without saying so", a.op, group, what)))
}

// Invalid is the error for an answer whose field holds what the collector
// cannot read, such as a duration it cannot parse.
func (a Answer) Invalid(field, problem string) error {
	return componentsdk.ResponseError(a.resp, invalidResponse(a.op, "has a "+field+" that "+problem))
}

// Account is the account the token belongs to. A field is nil when the
// answer lacks it.
type Account struct {
	Answer
	ID       string  `json:"id"`
	Name     *string `json:"name"`
	Settings *struct {
		EnforceTwoFactor *bool `json:"enforce_twofactor"`
	} `json:"settings"`
}

// AccessOrganization is the account's Zero Trust organization. A field is
// nil when the answer lacks it, which Cloudflare does for a setting nobody
// has made.
type AccessOrganization struct {
	Answer
	Name                    string  `json:"name"`
	AuthDomain              string  `json:"auth_domain"`
	SessionDuration         *string `json:"session_duration"`
	WARPAuthSessionDuration *string `json:"warp_auth_session_duration"`
	MFARequiredForAllApps   *bool   `json:"mfa_required_for_all_apps"`
	MFAConfig               *struct {
		AllowedAuthenticators []string `json:"allowed_authenticators"`
	} `json:"mfa_config"`
	DenyUnmatchedRequests          *bool   `json:"deny_unmatched_requests"`
	IsUIReadOnly                   *bool   `json:"is_ui_read_only"`
	UserSeatExpirationInactiveTime *string `json:"user_seat_expiration_inactive_time"`
}

// IdentityProvider is one of the Zero Trust organization's identity
// providers. A field is empty or nil when the answer lacks it.
type IdentityProvider struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	SCIM *struct {
		Enabled         *bool `json:"enabled"`
		UserDeprovision *bool `json:"user_deprovision"`
		SeatDeprovision *bool `json:"seat_deprovision"`
	} `json:"scim_config"`
}

// AccessRule is one rule of a policy or a group: an object with one key,
// which names the rule's kind, such as email or okta.
type AccessRule map[string]json.RawMessage

// Kind is the rule's kind, or empty when the rule is not an object with one
// key.
func (r AccessRule) Kind() string {
	if len(r) != 1 {
		return ""
	}
	for kind := range r {
		return kind
	}
	return ""
}

// AccessPolicy is a policy as the policy list holds it and as an application
// embeds it. A list is nil when the answer lacks it or holds null, and empty
// when it holds no rule.
type AccessPolicy struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Decision         string          `json:"decision"`
	Precedence       *int            `json:"precedence"`
	Include          []AccessRule    `json:"include"`
	Require          []AccessRule    `json:"require"`
	Exclude          []AccessRule    `json:"exclude"`
	SessionDuration  *string         `json:"session_duration"`
	MFAConfig        json.RawMessage `json:"mfa_config"`
	ApprovalRequired *bool           `json:"approval_required"`
	Reusable         *bool           `json:"reusable"`
}

// AccessApp is an Access application. AllowedIDPs is nil when the answer
// lacks the list, which an infrastructure application's does. Policies is
// nil when the answer lacks that list, and empty for an application with no
// policy.
type AccessApp struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Type              string          `json:"type"`
	Domain            string          `json:"domain"`
	SelfHostedDomains []string        `json:"self_hosted_domains"`
	AllowedIDPs       *[]string       `json:"allowed_idps"`
	SessionDuration   *string         `json:"session_duration"`
	MFAConfig         json.RawMessage `json:"mfa_config"`
	Policies          *[]AccessPolicy `json:"policies"`
}

// AccessGroup is an Access group, whose rules pick the people in it.
type AccessGroup struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	Include []AccessRule `json:"include"`
	Require []AccessRule `json:"require"`
	Exclude []AccessRule `json:"exclude"`
}

// AccessApps, AccessPolicies and AccessGroups are the lists, each with the
// call it came from.
type AccessApps struct {
	Answer
	Items []AccessApp
}

type AccessPolicies struct {
	Answer
	Items []AccessPolicy
}

type AccessGroups struct {
	Answer
	Items []AccessGroup
}

// AccessUser is a person who has signed in to Access. A field is nil or
// empty when the answer lacks it.
type AccessUser struct {
	ID                  string  `json:"id"`
	Name                string  `json:"name"`
	Email               string  `json:"email"`
	AccessSeat          *bool   `json:"access_seat"`
	GatewaySeat         *bool   `json:"gateway_seat"`
	LastSuccessfulLogin *string `json:"last_successful_login"`
}

// ServiceToken is an Access service token. LastSeenAt is nil for a token
// that was never used, which Cloudflare leaves the key out for.
type ServiceToken struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Enabled    *bool   `json:"enabled"`
	Duration   *string `json:"duration"`
	CreatedAt  *string `json:"created_at"`
	ExpiresAt  *string `json:"expires_at"`
	LastSeenAt *string `json:"last_seen_at"`
}

// AccessRequest is a request for access that needs an approver. The list
// holds the request, and the single read adds its events.
type AccessRequest struct {
	Answer
	ID             string               `json:"knock_request_id"`
	Status         string               `json:"status"`
	CreatedAt      *string              `json:"created_at"`
	RequesterEmail string               `json:"requester_email"`
	AppAUD         string               `json:"app_aud"`
	Events         []AccessRequestEvent `json:"events"`
}

// AccessRequestEvent is one step in a request's life, such as an approver's
// decision.
type AccessRequestEvent struct {
	Type                   string  `json:"type"`
	Timestamp              *string `json:"timestamp"`
	DecisionOutcome        string  `json:"decision_outcome"`
	ActorEmail             string  `json:"actor_email"`
	ActorIDP               string  `json:"actor_idp"`
	SessionDurationSeconds *int    `json:"session_duration_seconds"`
}

// AccessUsers, ServiceTokens and AccessRequests are the lists, each with the
// call it came from.
type AccessUsers struct {
	Answer
	Items []AccessUser
}

type ServiceTokens struct {
	Answer
	Items []ServiceToken
}

type AccessRequests struct {
	Answer
	Items []AccessRequest
}

// Member is a membership of the account, accepted or pending. A field is nil
// or empty when the answer lacks it.
type Member struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Email  string `json:"email"`
	User   *struct {
		Email     string  `json:"email"`
		FirstName *string `json:"first_name"`
		LastName  *string `json:"last_name"`
		TwoFactor *bool   `json:"two_factor_authentication_enabled"`
	} `json:"user"`
	Roles []struct {
		Name string `json:"name"`
	} `json:"roles"`
	Policies []MemberPolicy `json:"policies"`
}

// MemberPolicy gives a member the permission groups it names on the
// resources its resource groups cover.
type MemberPolicy struct {
	Access           string `json:"access"`
	PermissionGroups []struct {
		Name string `json:"name"`
	} `json:"permission_groups"`
	ResourceGroups []struct {
		Scope *struct {
			Key string `json:"key"`
		} `json:"scope"`
	} `json:"resource_groups"`
}

// SSOConnector sends everyone on an email domain to an identity provider to
// sign in to the dashboard.
type SSOConnector struct {
	ID           string `json:"id"`
	EmailDomain  string `json:"email_domain"`
	Enabled      *bool  `json:"enabled"`
	Verification *struct {
		Status string `json:"status"`
	} `json:"verification"`
}

// AccountToken is an API token the account owns. Cloudflare leaves expires_on
// and condition out of a token that sets none. LastUsedOn is the raw value:
// null for a token never used, and nothing when the answer lacks the key.
type AccountToken struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Status     string          `json:"status"`
	IssuedOn   *string         `json:"issued_on"`
	ExpiresOn  *string         `json:"expires_on"`
	LastUsedOn json.RawMessage `json:"last_used_on"`
	Condition  json.RawMessage `json:"condition"`
	Policies   []struct {
		Effect           string `json:"effect"`
		PermissionGroups []struct {
			Name string `json:"name"`
		} `json:"permission_groups"`
	} `json:"policies"`
	Creator string `json:"creator_email_at_creation"`
}

// Members, SSOConnectors and AccountTokens are the lists, each with the call
// it came from.
type Members struct {
	Answer
	Items []Member
}

type SSOConnectors struct {
	Answer
	Items []SSOConnector
}

type AccountTokens struct {
	Answer
	Items []AccountToken
}

// AuditEntry is one entry of the account's audit log. A pointer is nil when
// the entry lacks the field: an entry Cloudflare writes for itself has no
// request, and one whose actor is the system has no context.
type AuditEntry struct {
	ID     string `json:"id"`
	Action *struct {
		Type   string `json:"type"`
		Result string `json:"result"`
		Time   string `json:"time"`
	} `json:"action"`
	Actor *struct {
		Type    string `json:"type"`
		Context string `json:"context"`
		ID      string `json:"id"`
		Email   string `json:"email"`
		IP      string `json:"ip_address"`
	} `json:"actor"`
	Raw      json.RawMessage `json:"raw"`
	Resource *struct {
		ID      string  `json:"id"`
		Product *string `json:"product"`
		Type    string  `json:"type"`
	} `json:"resource"`
}

// AuditLog is the entries read, with the call they came from. Truncated is
// true when the log held more than the collector reads in one run.
type AuditLog struct {
	Answer
	Items     []AuditEntry
	Truncated bool
}

// auditMaxPages is how many pages of the audit log one run reads: 100,000
// entries. A longer log is cut short there, which the caller reports.
const auditMaxPages = 100

// IdentityProviders is the list of them, with the call it came from.
type IdentityProviders struct {
	Answer
	Items []IdentityProvider
}

// Zone is a zone of the account. Status is active for one Cloudflare serves.
type Zone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Plan   *struct {
		Name string `json:"name"`
	} `json:"plan"`
}

// Zones is the list of them, with the call it came from.
type Zones struct {
	Answer
	Items []Zone
}

// ZoneSetting is one setting of a zone. Value is a string for most settings
// and an object for a few.
type ZoneSetting struct {
	Answer
	Value json.RawMessage `json:"value"`
}

// DNSSEC is a zone's DNSSEC state.
type DNSSEC struct {
	Answer
	Status string `json:"status"`
}

// Ruleset is the entry point ruleset of one phase of a zone. NoEntryPoint is
// true when the phase has none, which means no rule runs in it.
type Ruleset struct {
	Answer
	Rules        []RulesetRule `json:"rules"`
	NoEntryPoint bool          `json:"-"`
}

// RulesetRule is one rule of a ruleset. A rule that runs a managed ruleset
// has the action execute, and can override that ruleset's settings.
type RulesetRule struct {
	Action           string `json:"action"`
	Enabled          *bool  `json:"enabled"`
	ActionParameters *struct {
		Overrides json.RawMessage `json:"overrides"`
	} `json:"action_parameters"`
}

// noEntryPoint is the code Cloudflare gives a 404 for a phase that has no
// entry point ruleset.
const noEntryPoint = 10003

// Tunnel is a Cloudflare Tunnel. ConfigSrc says where its configuration is
// held: cloudflare, or local for one configured on the origin machine.
type Tunnel struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	ConfigSrc string `json:"config_src"`
}

// Tunnels is the list of them, with the call it came from.
type Tunnels struct {
	Answer
	Items []Tunnel
}

// TunnelConfig is the configuration Cloudflare holds for a tunnel. Config is
// nil for a tunnel configured on the origin machine.
type TunnelConfig struct {
	Answer
	Config *struct {
		Ingress []TunnelIngress `json:"ingress"`
	} `json:"config"`
}

// TunnelIngress is one ingress rule. Hostname is empty on the rule that
// catches every other request. OriginRequest and its Access block are nil
// when the rule sets none.
type TunnelIngress struct {
	Hostname      string `json:"hostname"`
	Service       string `json:"service"`
	OriginRequest *struct {
		Access *struct {
			Required *bool `json:"required"`
		} `json:"access"`
	} `json:"originRequest"`
}

// InfrastructureTarget is a host registered as a target for infrastructure
// applications.
type InfrastructureTarget struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	IP       *struct {
		IPv4 *struct {
			Addr string `json:"ip_addr"`
		} `json:"ipv4"`
		IPv6 *struct {
			Addr string `json:"ip_addr"`
		} `json:"ipv6"`
	} `json:"ip"`
}

// InfrastructureTargets is the list of them, with the call it came from.
type InfrastructureTargets struct {
	Answer
	Items []InfrastructureTarget
}

// LogpushJob is one Logpush job. Its destination can carry a credential, so
// nothing but the destination's scheme is read from it.
type LogpushJob struct {
	ID              *int64 `json:"id"`
	Dataset         string `json:"dataset"`
	Enabled         *bool  `json:"enabled"`
	DestinationConf string `json:"destination_conf"`
}

// DestinationScheme is the scheme of the job's destination, such as s3, r2
// or https, or empty when the destination names none.
func (j LogpushJob) DestinationScheme() string {
	scheme, _, found := strings.Cut(j.DestinationConf, "://")
	if !found || scheme == "" {
		return ""
	}
	scheme = strings.ToLower(scheme)
	for _, r := range scheme {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("+-.", r) {
			return ""
		}
	}
	return scheme
}

// LogpushJobs is the jobs of the account or of one zone, with the call they
// came from.
type LogpushJobs struct {
	Answer
	Items []LogpushJob
}

// DNSRecord is one DNS record of a zone. Proxiable says whether Cloudflare
// can proxy a record of its type, and Proxied whether it does.
type DNSRecord struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Content   string `json:"content"`
	Proxiable *bool  `json:"proxiable"`
	Proxied   *bool  `json:"proxied"`
}

// DNSRecords is a zone's records, with the call they came from.
type DNSRecords struct {
	Answer
	Items []DNSRecord
}

// WorkerScript is a Workers script. Its ID is its name. Tags is nil for a
// script with none, which Cloudflare sends as null.
type WorkerScript struct {
	ID         string   `json:"id"`
	CreatedOn  *string  `json:"created_on"`
	ModifiedOn *string  `json:"modified_on"`
	Tags       []string `json:"tags"`
}

// WorkerScripts is the list of them, with the call it came from.
type WorkerScripts struct {
	Answer
	Items []WorkerScript
}

// KVNamespace is a Workers KV namespace.
type KVNamespace struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// KVNamespaces is the list of them, with the call it came from.
type KVNamespaces struct {
	Answer
	Items []KVNamespace
}

// D1Database is a D1 database. Cloudflare gives its ID as uuid.
type D1Database struct {
	UUID      string  `json:"uuid"`
	Name      string  `json:"name"`
	CreatedAt *string `json:"created_at"`
}

// D1Databases is the list of them, with the call it came from.
type D1Databases struct {
	Answer
	Items []D1Database
}

// Insight is one Security Insights finding. A field is empty or nil when
// the answer lacks it.
type Insight struct {
	ID         string  `json:"id"`
	IssueClass string  `json:"issue_class"`
	IssueType  string  `json:"issue_type"`
	Severity   string  `json:"severity"`
	Subject    string  `json:"subject"`
	Status     string  `json:"status"`
	Since      *string `json:"since"`
}

// Insights are the Security Insights findings nobody has archived, from the
// account's list or one zone's, with the call they came from.
type Insights struct {
	Answer
	Items []Insight
}

// ClientSideSettings is a zone's client-side security setting, which the
// API calls Page Shield. Enabled says whether Cloudflare watches the scripts
// the zone's pages load.
type ClientSideSettings struct {
	Answer
	Enabled *bool `json:"enabled"`
}

// ClientSideScripts is how many scripts Cloudflare has seen a zone's pages
// load.
type ClientSideScripts struct {
	Answer
	Count int
}

// APIOperations is how many API endpoints a zone has saved to Endpoint
// Management.
type APIOperations struct {
	Answer
	Count int
}

// Bucket is an R2 bucket.
type Bucket struct {
	Name         string  `json:"name"`
	CreationDate *string `json:"creation_date"`
}

// Buckets is the list of them, with the call it came from.
type Buckets struct {
	Answer
	Items []Bucket
}

// BucketLock is a bucket's lock rules. Rules is empty for a bucket with no
// lock, and nil when the answer lacks the list.
type BucketLock struct {
	Answer
	Rules []struct {
		Enabled *bool `json:"enabled"`
	} `json:"rules"`
}

// NotificationPolicy is one notification policy. Mechanisms lists where it
// sends an alert, by kind: email, webhooks or pagerduty. A kind the policy
// does not use has no key.
type NotificationPolicy struct {
	ID         string                          `json:"id"`
	Name       string                          `json:"name"`
	Enabled    *bool                           `json:"enabled"`
	AlertType  string                          `json:"alert_type"`
	Mechanisms map[string][]NotificationTarget `json:"mechanisms"`
}

// NotificationTarget is one destination of a policy. An email's ID is its
// address. A webhook carries its name too.
type NotificationTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// NotificationPolicies is the list of them, with the call it came from.
type NotificationPolicies struct {
	Answer
	Items []NotificationPolicy
}

func (c *Client) account(suffix string) string {
	return "/accounts/" + url.PathEscape(c.accountID) + suffix
}

func zone(zoneID, suffix string) string {
	return "/zones/" + url.PathEscape(zoneID) + suffix
}

// VerifyToken is the collector's sign-in. It verifies the token as one the
// account owns, and when Cloudflare refuses that, as one a user owns. A
// refusal from both means Cloudflare does not accept the token, whatever
// status each refusal carries, so the error is coded auth_failed.
func (c *Client) VerifyToken(ctx context.Context) (*Token, error) {
	token, accountErr := c.verify(ctx, c.account("/tokens/verify"))
	if accountErr == nil {
		token.AccountOwned = true
		return token, nil
	}
	if !refused(accountErr) {
		return nil, accountErr
	}
	token, userErr := c.verify(ctx, "/user/tokens/verify")
	if userErr == nil {
		return token, nil
	}
	if !refused(userErr) {
		return nil, userErr
	}
	return nil, componentsdk.CodeError(componentsdk.CodeAuthFailed,
		fmt.Errorf("the token is neither an account-owned token of this account (%v) nor a user-owned token: %w", accountErr, userErr))
}

func (c *Client) verify(ctx context.Context, path string) (*Token, error) {
	var token Token
	resp, err := c.one(ctx, OpVerifyToken, path, nil, &token)
	if err != nil {
		return nil, err
	}
	if token.ID == "" || token.Status == "" {
		return nil, componentsdk.ResponseError(resp, invalidResponse(OpVerifyToken, "has no token id or status"))
	}
	if token.Status != "active" {
		return nil, componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeAuthFailed, fmt.Errorf("%s: the token is %s", OpVerifyToken, token.Status)))
	}
	return &token, nil
}

// refused reports whether Cloudflare answered a call with a refusal of its
// own, rather than a throttle, a server error, or no answer at all.
func refused(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch componentsdk.Classify(err) {
	case componentsdk.CodeAuthFailed, componentsdk.CodePermissionDenied, componentsdk.CodeInvalidResponse:
		return true
	}
	return false
}

func (c *Client) GetAccount(ctx context.Context) (*Account, error) {
	var account Account
	resp, err := c.one(ctx, OpGetAccount, c.account(""), nil, &account)
	if err != nil {
		return nil, err
	}
	account.Answer = Answer{op: OpGetAccount, resp: resp}
	return &account, nil
}

func (c *Client) GetAccessOrganization(ctx context.Context) (*AccessOrganization, error) {
	var org AccessOrganization
	resp, err := c.one(ctx, OpGetAccessOrganization, c.account("/access/organizations"), nil, &org)
	if err != nil {
		return nil, err
	}
	org.Answer = Answer{op: OpGetAccessOrganization, resp: resp}
	return &org, nil
}

func (c *Client) ListIdentityProviders(ctx context.Context) (*IdentityProviders, error) {
	items, resp, err := numbered[IdentityProvider](ctx, c, OpListIdentityProviders, c.account("/access/identity_providers"), nil, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &IdentityProviders{Answer: Answer{op: OpListIdentityProviders, resp: resp}, Items: items}, nil
}

func (c *Client) ListAccessApps(ctx context.Context) (*AccessApps, error) {
	items, resp, err := numbered[AccessApp](ctx, c, OpListAccessApps, c.account("/access/apps"), nil, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &AccessApps{Answer: Answer{op: OpListAccessApps, resp: resp}, Items: items}, nil
}

func (c *Client) ListAccessPolicies(ctx context.Context) (*AccessPolicies, error) {
	items, resp, err := numbered[AccessPolicy](ctx, c, OpListAccessPolicies, c.account("/access/policies"), nil, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &AccessPolicies{Answer: Answer{op: OpListAccessPolicies, resp: resp}, Items: items}, nil
}

func (c *Client) ListAccessGroups(ctx context.Context) (*AccessGroups, error) {
	items, resp, err := numbered[AccessGroup](ctx, c, OpListAccessGroups, c.account("/access/groups"), nil, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &AccessGroups{Answer: Answer{op: OpListAccessGroups, resp: resp}, Items: items}, nil
}

func (c *Client) ListAccessUsers(ctx context.Context) (*AccessUsers, error) {
	items, resp, err := numbered[AccessUser](ctx, c, OpListAccessUsers, c.account("/access/users"), nil, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &AccessUsers{Answer: Answer{op: OpListAccessUsers, resp: resp}, Items: items}, nil
}

func (c *Client) ListServiceTokens(ctx context.Context) (*ServiceTokens, error) {
	items, resp, err := numbered[ServiceToken](ctx, c, OpListServiceTokens, c.account("/access/service_tokens"), nil, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &ServiceTokens{Answer: Answer{op: OpListServiceTokens, resp: resp}, Items: items}, nil
}

func (c *Client) ListAccessRequests(ctx context.Context, since, until time.Time) (*AccessRequests, error) {
	query := url.Values{"since": {timestamp(since)}, "until": {timestamp(until)}}
	items, resp, err := numbered[AccessRequest](ctx, c, OpListAccessRequests, c.account("/access/logs/jit_requests"), query, accessPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &AccessRequests{Answer: Answer{op: OpListAccessRequests, resp: resp}, Items: items}, nil
}

// GetAccessRequest reads one access request with its events, which say who
// decided it and when. The list holds neither.
func (c *Client) GetAccessRequest(ctx context.Context, requestID string) (*AccessRequest, error) {
	var request AccessRequest
	resp, err := c.one(ctx, OpGetAccessRequest, c.account("/access/logs/jit_requests/"+url.PathEscape(requestID)), nil, &request)
	if err != nil {
		return nil, err
	}
	request.Answer = Answer{op: OpGetAccessRequest, resp: resp}
	return &request, nil
}

func (c *Client) ListTunnels(ctx context.Context) (*Tunnels, error) {
	tunnels, resp, err := numbered[Tunnel](ctx, c, OpListTunnels, c.account("/cfd_tunnel"), url.Values{"is_deleted": {"false"}}, tunnelPageSize, resultList)
	if err != nil {
		return nil, err
	}
	for _, t := range tunnels {
		if t.ID == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListTunnels, "lists a tunnel with no id"))
		}
	}
	return &Tunnels{Answer: Answer{op: OpListTunnels, resp: resp}, Items: tunnels}, nil
}

func (c *Client) GetTunnelConfig(ctx context.Context, tunnelID string) (*TunnelConfig, error) {
	var config TunnelConfig
	resp, err := c.one(ctx, OpGetTunnelConfig, c.account("/cfd_tunnel/"+url.PathEscape(tunnelID)+"/configurations"), nil, &config)
	if err != nil {
		return nil, err
	}
	config.Answer = Answer{op: OpGetTunnelConfig, resp: resp}
	return &config, nil
}

func (c *Client) ListInfrastructureTargets(ctx context.Context) (*InfrastructureTargets, error) {
	items, resp, err := numbered[InfrastructureTarget](ctx, c, OpListInfrastructureTargets, c.account("/infrastructure/targets"), nil, targetPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &InfrastructureTargets{Answer: Answer{op: OpListInfrastructureTargets, resp: resp}, Items: items}, nil
}

func (c *Client) ListMembers(ctx context.Context, status string) (*Members, error) {
	items, resp, err := numbered[Member](ctx, c, OpListMembers, c.account("/members"), url.Values{"status": {status}}, memberPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &Members{Answer: Answer{op: OpListMembers, resp: resp}, Items: items}, nil
}

// ListSSOConnectors reads a list Cloudflare's API description gives no page
// parameter. An answer that says it holds only part of the list is an error.
func (c *Client) ListSSOConnectors(ctx context.Context) (*SSOConnectors, error) {
	env, resp, err := c.get(ctx, OpListSSOConnectors, c.account("/sso_connectors"), nil)
	if err != nil {
		return nil, err
	}
	items, err := decode[SSOConnector](OpListSSOConnectors, resp, env.Result)
	if err != nil {
		return nil, err
	}
	if info := env.ResultInfo; info != nil && int(info.TotalCount) > len(items) {
		return nil, componentsdk.ResponseError(resp, invalidResponse(OpListSSOConnectors, fmt.Sprintf("lists %d of %d items, and the call has no page parameter", len(items), int(info.TotalCount))))
	}
	return &SSOConnectors{Answer: Answer{op: OpListSSOConnectors, resp: resp}, Items: items}, nil
}

func (c *Client) ListTokens(ctx context.Context) (*AccountTokens, error) {
	items, resp, err := numbered[AccountToken](ctx, c, OpListTokens, c.account("/tokens"), nil, tokenPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &AccountTokens{Answer: Answer{op: OpListTokens, resp: resp}, Items: items}, nil
}

// ListAuditLogs reads the changes in the account's audit log between since
// and before, newest first. It leaves out views, which include the
// collector's own reads. It follows the cursor Cloudflare gives until there
// is none, or until it has read auditMaxPages pages.
func (c *Client) ListAuditLogs(ctx context.Context, since, before time.Time) (*AuditLog, error) {
	query := url.Values{
		"since":           {timestamp(since)},
		"before":          {timestamp(before)},
		"action_type.not": {"view"},
		"limit":           {strconv.Itoa(auditPageSize)},
	}
	log := &AuditLog{Items: []AuditEntry{}}
	followed := map[string]bool{}
	cursor := ""
	for range auditMaxPages {
		q := url.Values{}
		for key, values := range query {
			q[key] = values
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		env, resp, err := c.get(ctx, OpListAuditLogs, c.account("/logs/audit"), q)
		if err != nil {
			return nil, err
		}
		items, err := decode[AuditEntry](OpListAuditLogs, resp, env.Result)
		if err != nil {
			return nil, err
		}
		log.Answer = Answer{op: OpListAuditLogs, resp: resp}
		log.Items = append(log.Items, items...)
		cursor = ""
		if env.ResultInfo != nil {
			cursor = env.ResultInfo.Cursor
		}
		if cursor == "" {
			return log, nil
		}
		if followed[cursor] {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListAuditLogs, "repeats a cursor it already gave"))
		}
		followed[cursor] = true
	}
	log.Truncated = true
	return log, nil
}

// ListAPIKeyEvents reads the newest audit-log entry whose actor signed in
// with a Global API Key, views included. ListAuditLogs leaves views out, and
// a key that only reads is still in use. One entry answers whether the key
// was used and when, so it asks for no more.
func (c *Client) ListAPIKeyEvents(ctx context.Context, since, before time.Time) ([]json.RawMessage, error) {
	query := url.Values{
		"since":         {timestamp(since)},
		"before":        {timestamp(before)},
		"actor_context": {"api_key"},
		"direction":     {"desc"},
		"limit":         {"1"},
	}
	env, resp, err := c.get(ctx, OpListAPIKeyEvents, c.account("/logs/audit"), query)
	if err != nil {
		return nil, err
	}
	return decode[json.RawMessage](OpListAPIKeyEvents, resp, env.Result)
}

func (c *Client) ListZones(ctx context.Context) (*Zones, error) {
	zones, resp, err := numbered[Zone](ctx, c, OpListZones, "/zones", url.Values{"account.id": {c.accountID}}, zonePageSize, resultList)
	if err != nil {
		return nil, err
	}
	for _, z := range zones {
		if z.ID == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListZones, "lists a zone with no id"))
		}
	}
	return &Zones{Answer: Answer{op: OpListZones, resp: resp}, Items: zones}, nil
}

func (c *Client) GetZoneSetting(ctx context.Context, zoneID, setting string) (*ZoneSetting, error) {
	var out ZoneSetting
	resp, err := c.one(ctx, OpGetZoneSetting, zone(zoneID, "/settings/"+url.PathEscape(setting)), nil, &out)
	if err != nil {
		return nil, err
	}
	out.Answer = Answer{op: OpGetZoneSetting, resp: resp}
	return &out, nil
}

func (c *Client) GetDNSSEC(ctx context.Context, zoneID string) (*DNSSEC, error) {
	var out DNSSEC
	resp, err := c.one(ctx, OpGetDNSSEC, zone(zoneID, "/dnssec"), nil, &out)
	if err != nil {
		return nil, err
	}
	out.Answer = Answer{op: OpGetDNSSEC, resp: resp}
	return &out, nil
}

// GetZoneRuleset reads the entry point ruleset of one phase of a zone. A
// phase with no entry point answers 404 with a code of its own, which is an
// answer: no rule runs in the phase.
func (c *Client) GetZoneRuleset(ctx context.Context, zoneID, phase string) (*Ruleset, error) {
	var out Ruleset
	resp, err := c.one(ctx, OpGetZoneRuleset, zone(zoneID, "/rulesets/phases/"+url.PathEscape(phase)+"/entrypoint"), nil, &out)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && slices.ContainsFunc(apiErr.Errors, func(m Message) bool { return int(m.Code) == noEntryPoint }) {
			return &Ruleset{Answer: Answer{op: OpGetZoneRuleset, resp: resp}, NoEntryPoint: true}, nil
		}
		return nil, err
	}
	out.Answer = Answer{op: OpGetZoneRuleset, resp: resp}
	return &out, nil
}

func (c *Client) ListAccountLogpushJobs(ctx context.Context) (*LogpushJobs, error) {
	return c.logpushJobs(ctx, c.account("/logpush/jobs"))
}

func (c *Client) ListZoneLogpushJobs(ctx context.Context, zoneID string) (*LogpushJobs, error) {
	return c.logpushJobs(ctx, zone(zoneID, "/logpush/jobs"))
}

func (c *Client) logpushJobs(ctx context.Context, path string) (*LogpushJobs, error) {
	items, resp, err := listed[LogpushJob](ctx, c, OpListLogpushJobs, path)
	if err != nil {
		return nil, err
	}
	return &LogpushJobs{Answer: Answer{op: OpListLogpushJobs, resp: resp}, Items: items}, nil
}

func (c *Client) ListBuckets(ctx context.Context) (*Buckets, error) {
	query := url.Values{"per_page": {strconv.Itoa(bucketPageSize)}}
	buckets, resp, err := cursored[Bucket](ctx, c, OpListBuckets, c.account("/r2/buckets"), query, bucketList)
	if err != nil {
		return nil, err
	}
	for _, b := range buckets {
		if b.Name == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListBuckets, "lists a bucket with no name"))
		}
	}
	return &Buckets{Answer: Answer{op: OpListBuckets, resp: resp}, Items: buckets}, nil
}

func (c *Client) GetBucketLock(ctx context.Context, bucket string) (*BucketLock, error) {
	var lock BucketLock
	resp, err := c.one(ctx, OpGetBucketLock, c.account("/r2/buckets/"+url.PathEscape(bucket)+"/lock"), nil, &lock)
	if err != nil {
		return nil, err
	}
	lock.Answer = Answer{op: OpGetBucketLock, resp: resp}
	return &lock, nil
}

func (c *Client) ListNotificationPolicies(ctx context.Context) (*NotificationPolicies, error) {
	items, resp, err := listed[NotificationPolicy](ctx, c, OpListNotificationPolicies, c.account("/alerting/v3/policies"))
	if err != nil {
		return nil, err
	}
	return &NotificationPolicies{Answer: Answer{op: OpListNotificationPolicies, resp: resp}, Items: items}, nil
}

func (c *Client) ListDNSRecords(ctx context.Context, zoneID string) (*DNSRecords, error) {
	items, resp, err := numbered[DNSRecord](ctx, c, OpListDNSRecords, zone(zoneID, "/dns_records"), nil, dnsPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &DNSRecords{Answer: Answer{op: OpListDNSRecords, resp: resp}, Items: items}, nil
}

func (c *Client) ListWorkersScripts(ctx context.Context) (*WorkerScripts, error) {
	items, resp, err := listed[WorkerScript](ctx, c, OpListWorkersScripts, c.account("/workers/scripts"))
	if err != nil {
		return nil, err
	}
	for _, s := range items {
		if s.ID == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListWorkersScripts, "lists a script with no id"))
		}
	}
	return &WorkerScripts{Answer: Answer{op: OpListWorkersScripts, resp: resp}, Items: items}, nil
}

func (c *Client) ListKVNamespaces(ctx context.Context) (*KVNamespaces, error) {
	items, resp, err := numbered[KVNamespace](ctx, c, OpListKVNamespaces, c.account("/storage/kv/namespaces"), nil, kvPageSize, resultList)
	if err != nil {
		return nil, err
	}
	for _, n := range items {
		if n.ID == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListKVNamespaces, "lists a namespace with no id"))
		}
	}
	return &KVNamespaces{Answer: Answer{op: OpListKVNamespaces, resp: resp}, Items: items}, nil
}

func (c *Client) ListD1Databases(ctx context.Context) (*D1Databases, error) {
	items, resp, err := numbered[D1Database](ctx, c, OpListD1Databases, c.account("/d1/database"), nil, d1PageSize, resultList)
	if err != nil {
		return nil, err
	}
	for _, db := range items {
		if db.UUID == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListD1Databases, "lists a database with no uuid"))
		}
	}
	return &D1Databases{Answer: Answer{op: OpListD1Databases, resp: resp}, Items: items}, nil
}

// ListInsights lists the account's findings. Cloudflare leaves out of this
// list some findings about a zone, which ListZoneInsights returns.
func (c *Client) ListInsights(ctx context.Context) (*Insights, error) {
	return c.insights(ctx, OpListInsights, c.account("/security-center/insights"))
}

// ListZoneInsights lists the findings about one zone.
func (c *Client) ListZoneInsights(ctx context.Context, zoneID string) (*Insights, error) {
	return c.insights(ctx, OpListZoneInsights, zone(zoneID, "/security-center/insights"))
}

func (c *Client) insights(ctx context.Context, op, path string) (*Insights, error) {
	items, resp, err := numbered[Insight](ctx, c, op, path, url.Values{"dismissed": {"false"}}, insightPageSize, insightList)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.ID == "" {
			// The ID is how a finding in both lists is counted once.
			return nil, componentsdk.ResponseError(resp, invalidResponse(op, "lists a finding with no id"))
		}
	}
	return &Insights{Answer: Answer{op: op, resp: resp}, Items: items}, nil
}

func (c *Client) GetClientSideSettings(ctx context.Context, zoneID string) (*ClientSideSettings, error) {
	var settings ClientSideSettings
	resp, err := c.one(ctx, OpGetClientSideSettings, zone(zoneID, "/page_shield"), nil, &settings)
	if err != nil {
		return nil, err
	}
	settings.Answer = Answer{op: OpGetClientSideSettings, resp: resp}
	return &settings, nil
}

func (c *Client) ListClientSideScripts(ctx context.Context, zoneID string) (*ClientSideScripts, error) {
	scripts, resp, err := numbered[json.RawMessage](ctx, c, OpListClientSideScripts, zone(zoneID, "/page_shield/scripts"), nil, scriptPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &ClientSideScripts{Answer: Answer{op: OpListClientSideScripts, resp: resp}, Count: len(scripts)}, nil
}

func (c *Client) ListAPIOperations(ctx context.Context, zoneID string) (*APIOperations, error) {
	operations, resp, err := numbered[json.RawMessage](ctx, c, OpListAPIOperations, zone(zoneID, "/api_gateway/operations"), nil, endpointPageSize, resultList)
	if err != nil {
		return nil, err
	}
	return &APIOperations{Answer: Answer{op: OpListAPIOperations, resp: resp}, Count: len(operations)}, nil
}

func timestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

type envelope struct {
	Success    *bool           `json:"success"`
	Errors     []Message       `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *resultInfo     `json:"result_info"`
}

type resultInfo struct {
	PerPage    number `json:"per_page"`
	TotalPages number `json:"total_pages"`
	TotalCount number `json:"total_count"`
	Cursor     string `json:"cursor"`
}

// number reads a whole number that Cloudflare's API description types as a
// number in some answers and as a string in others.
type number int

func (n *number) UnmarshalJSON(raw []byte) error {
	text := strings.Trim(string(raw), `"`)
	if text == "null" || text == "" {
		return nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return fmt.Errorf("%s is not a number", raw)
	}
	*n = number(value)
	return nil
}

type page struct {
	items      json.RawMessage
	perPage    int
	totalPages int
	cursor     string
}

// more reports whether page n of a list, which held got items, may have a
// page after it. It says yes unless the answer shows the list ended, so an
// answer with no page size is followed by another request.
func (p page) more(n, got int) bool {
	return p.perPage == 0 || got >= p.perPage || p.totalPages > n
}

func resultList(env *envelope) (page, error) {
	p := page{items: env.Result}
	if info := env.ResultInfo; info != nil {
		p.perPage, p.totalPages, p.cursor = int(info.PerPage), int(info.TotalPages), info.Cursor
	}
	return p, nil
}

func bucketList(env *envelope) (page, error) {
	var result struct {
		Buckets json.RawMessage `json:"buckets"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		return page{}, err
	}
	p := page{items: result.Buckets}
	if env.ResultInfo != nil {
		p.cursor = env.ResultInfo.Cursor
	}
	return p, nil
}

func insightList(env *envelope) (page, error) {
	var result struct {
		Issues  json.RawMessage `json:"issues"`
		PerPage number          `json:"per_page"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		return page{}, err
	}
	return page{items: result.Issues, perPage: int(result.PerPage)}, nil
}

// numbered reads every page of a list that pages by number. It stops at an
// empty page, or at one whose answer shows the list ended. A page that
// repeats the one before it is an error, since a server that ignored the
// page number would otherwise be read until the deadline.
func numbered[T any](ctx context.Context, c *Client, op, path string, query url.Values, perPage int, read func(*envelope) (page, error)) ([]T, *http.Response, error) {
	all := []T{}
	var previous json.RawMessage
	for n := 1; n <= maxPages; n++ {
		q := url.Values{"page": {strconv.Itoa(n)}, "per_page": {strconv.Itoa(perPage)}}
		for key, values := range query {
			q[key] = values
		}
		env, resp, err := c.get(ctx, op, path, q)
		if err != nil {
			return nil, resp, err
		}
		p, err := read(env)
		if err != nil {
			return nil, resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the result: %w", op, err))
		}
		items, err := decode[T](op, resp, p.items)
		if err != nil {
			return nil, resp, err
		}
		if len(items) == 0 {
			return all, resp, nil
		}
		if bytes.Equal(p.items, previous) {
			return nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, fmt.Sprintf("repeats page %d as page %d", n-1, n)))
		}
		previous = p.items
		all = append(all, items...)
		if !p.more(n, len(items)) {
			return all, resp, nil
		}
	}
	return nil, nil, componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: more than %d pages", op, maxPages))
}

// cursored reads every page of a list that pages by cursor, until an answer
// has none. A cursor that repeats one already followed is an error.
func cursored[T any](ctx context.Context, c *Client, op, path string, query url.Values, read func(*envelope) (page, error)) ([]T, *http.Response, error) {
	all := []T{}
	followed := map[string]bool{}
	cursor := ""
	for range maxPages {
		q := url.Values{}
		for key, values := range query {
			q[key] = values
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		env, resp, err := c.get(ctx, op, path, q)
		if err != nil {
			return nil, resp, err
		}
		p, err := read(env)
		if err != nil {
			return nil, resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the result: %w", op, err))
		}
		items, err := decode[T](op, resp, p.items)
		if err != nil {
			return nil, resp, err
		}
		all = append(all, items...)
		if p.cursor == "" {
			return all, resp, nil
		}
		if followed[p.cursor] {
			return nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "repeats a cursor it already gave"))
		}
		followed[p.cursor] = true
		cursor = p.cursor
	}
	return nil, nil, componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: more than %d pages", op, maxPages))
}

// listed reads a list Cloudflare's API description gives no page parameter,
// and returns the response it came in. An answer that says it holds only
// part of the list is an error, so a short list never reads as the whole
// one.
func listed[T any](ctx context.Context, c *Client, op, path string) ([]T, *http.Response, error) {
	env, resp, err := c.get(ctx, op, path, nil)
	if err != nil {
		return nil, nil, err
	}
	items, err := decode[T](op, resp, env.Result)
	if err != nil {
		return nil, nil, err
	}
	if info := env.ResultInfo; info != nil && int(info.TotalCount) > len(items) {
		return nil, nil, componentsdk.ResponseError(resp, invalidResponse(op, fmt.Sprintf("lists %d of %d items, and the call has no page parameter", len(items), int(info.TotalCount))))
	}
	return items, resp, nil
}

// decode reads a JSON list. A null or nothing in its place is a malformed
// response, so it never reads as an empty list.
func decode[T any](op string, resp *http.Response, raw json.RawMessage) ([]T, error) {
	if null(raw) {
		return nil, componentsdk.ResponseError(resp, invalidResponse(op, "has no list"))
	}
	var items []T
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the list: %w", op, err))
	}
	return items, nil
}

func null(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// one returns the response, so a caller that finds the result wanting can
// build an error with componentsdk.ResponseError.
func (c *Client) one(ctx context.Context, op, path string, query url.Values, out any) (*http.Response, error) {
	env, resp, err := c.get(ctx, op, path, query)
	if err != nil {
		return resp, err
	}
	if null(env.Result) {
		return resp, componentsdk.ResponseError(resp, invalidResponse(op, "has no result"))
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the result: %w", op, err))
	}
	return resp, nil
}

// get returns the envelope of a successful answer with the response it came
// in, its body read and closed, so a caller that finds the envelope wanting
// can build an error with componentsdk.ResponseError.
func (c *Client) get(ctx context.Context, op, path string, query url.Values) (*envelope, *http.Response, error) {
	ctx = componentsdk.WithOperation(ctx, componentsdk.Operation{Name: op, Permission: permission(op, path)})
	target := baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		var refusal error = &APIError{StatusCode: resp.StatusCode, Errors: failures(body), Header: resp.Header}
		if deniedByUnauthorized(resp) {
			refusal = componentsdk.CodeError(componentsdk.CodePermissionDenied, refusal)
		}
		return nil, resp, componentsdk.ResponseError(resp, refusal)
	}
	var env envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&env); err != nil {
		return nil, resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the response: %w", op, err))
	}
	if env.Success == nil {
		return nil, resp, componentsdk.ResponseError(resp, invalidResponse(op, "does not say whether the call succeeded"))
	}
	if !*env.Success {
		failed := &APIError{StatusCode: resp.StatusCode, Errors: env.Errors, Header: resp.Header}
		return nil, resp, componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeVendorError, failed))
	}
	return &env, resp, nil
}

// unauthorizedIsDenied holds the ends of the paths of the calls Cloudflare
// answers 401, and not 403, to a token that lacks their permission group:
// KV namespaces, D1 databases and a tunnel's configuration. The sandbox's
// probe got each from a token Cloudflare accepted on every other call.
var unauthorizedIsDenied = []string{"/storage/kv/namespaces", "/d1/database", "/configurations"}

// deniedByUnauthorized reports whether a 401 is one of those, and so a
// missing permission rather than a token Cloudflare does not accept.
func deniedByUnauthorized(resp *http.Response) bool {
	if resp.StatusCode != http.StatusUnauthorized || resp.Request == nil {
		return false
	}
	for _, end := range unauthorizedIsDenied {
		if strings.HasSuffix(resp.Request.URL.Path, end) {
			return true
		}
	}
	return false
}

// Classify is componentsdk.HTTPOptions.ClassifyResponse. It gives a 401
// that means a missing permission that code. Cloudflare can also report a
// failure inside a 200, which the status alone reads as a success.
// Its error codes mean different things on different products, so until a
// recording shows which codes arrive this way, each such answer is a vendor
// error, and VendorCode records the code beside it.
func Classify(resp *http.Response, body []byte) (componentsdk.Code, bool) {
	if deniedByUnauthorized(resp) {
		return componentsdk.CodePermissionDenied, true
	}
	if resp.StatusCode != http.StatusOK || len(body) >= classifiedBytes {
		return "", false
	}
	var env struct {
		Success *bool `json:"success"`
	}
	if json.Unmarshal(body, &env) != nil || env.Success == nil || *env.Success {
		return "", false
	}
	return componentsdk.CodeVendorError, true
}

// VendorCode reads the code of the first error in a failed answer, for
// componentsdk.HTTPOptions.VendorCode. It returns the code alone, never the
// message, which can name a resource.
func VendorCode(_ *http.Response, body []byte) string {
	if errs := failures(body); len(errs) > 0 && errs[0].Code != 0 {
		return strconv.Itoa(int(errs[0].Code))
	}
	return ""
}

func failures(body []byte) []Message {
	var env struct {
		Errors []Message `json:"errors"`
	}
	if json.Unmarshal(body, &env) != nil {
		return nil
	}
	return env.Errors
}

type Message struct {
	Code    number `json:"code"`
	Message string `json:"message"`
}

// APIError is an answer that reports failure: a status other than 200, or
// a 200 whose envelope says the call did not succeed.
type APIError struct {
	StatusCode int
	Errors     []Message
	Header     http.Header
}

func (e *APIError) Error() string {
	if len(e.Errors) == 0 {
		return fmt.Sprintf("the Cloudflare API returned status %d", e.StatusCode)
	}
	parts := make([]string, len(e.Errors))
	for i, m := range e.Errors {
		parts[i] = strings.TrimSpace(strconv.Itoa(int(m.Code)) + " " + m.Message)
	}
	return fmt.Sprintf("the Cloudflare API returned status %d: %s", e.StatusCode, strings.Join(parts, "; "))
}

// HTTPStatus and HTTPHeader let componentsdk.Classify give the error its
// code, such as permission_denied for a 403 or rate_limited for a 429.
func (e *APIError) HTTPStatus() int         { return e.StatusCode }
func (e *APIError) HTTPHeader() http.Header { return e.Header }

func invalidResponse(op, problem string) error {
	return componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: the response %s", op, problem))
}
