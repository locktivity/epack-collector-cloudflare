package collector

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// The fakes a recording holds in place of what a public repository must not
// hold. record_test.go reads the account's, the zones', the Zero Trust
// organization's, and the seat holders' names before a run and replaces each
// wherever it appears, hostnames included. recordScrubPatterns replace the
// rest by the field that holds them.
const (
	redacted       = "REDACTED"
	kitName        = "Kit"
	kitAccountName = "Kit Account"
	kitPersonName  = "Kit Person"
	kitTeam        = "kit-team"
	kitTeamName    = "Kit Team"
	kitParentOrg   = "Kit Organization"
	kitIDPAccount  = "kit-idp"
	kitURL         = "https://kit.example/redacted"
)

// The fields recordScrubPatterns replace, which TestRecordingsScrubbed
// checks again. A value that is empty or not a string stays as Cloudflare
// sent it.
var (
	// secretFields can hold a secret or part of one, a certificate, an ID
	// that names the tenant's application at its identity provider, or a
	// value that finds the tenant's domain in public records: a DS record's
	// digest in the parent zone, a certificate's fingerprint in the
	// transparency logs.
	secretFields = []string{
		"client_secret", "secret", "password", "token", "tunnel_secret", "TunnelSecret", "tunnel_token",
		"token_prefix", "token_suffix", "client_id", "public_certificate", "certificate", "public_key",
		"digest", "fingerprint_sha256",
	}
	// nameServerFields hold the pair of name servers Cloudflare gave the
	// account, which narrows a search of a registry's zone file to it.
	nameServerFields = []string{"name_servers", "original_name_servers"}
	personFields     = []string{"first_name", "last_name"}
	// idpAccountFields name the tenant's account at its identity provider.
	idpAccountFields = []string{"okta_account", "onelogin_account", "centrify_account", "apps_domain"}
)

const jsonText = `(?:[^"\\]|\\.)`

// ssoRecord starts the TXT record that verifies an SSO domain. The record is
// public, and its value is the connector's verification code.
const ssoRecord = "cloudflare_dashboard_sso="

var kitNameServers = []string{"kit-1.ns.cloudflare.com", "kit-2.ns.cloudflare.com"}

func stringMember(names string) *regexp.Regexp {
	return regexp.MustCompile(`"(` + names + `)"\s*:\s*"` + jsonText + `+"`)
}

func fields(names []string) string { return strings.Join(names, "|") }

// wholeValue replaces a JSON string that is exactly name with fake. A
// one-word account name is replaced this way and not wherever it appears,
// since other names in the account can start with it, as the sandbox's
// bucket names do.
func wholeValue(name, fake string) collectortest.ScrubPattern {
	var quoted bytes.Buffer
	enc := json.NewEncoder(&quoted)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(name); err != nil {
		panic(err)
	}
	return collectortest.ScrubPattern{
		Pattern: regexp.MustCompile(regexp.QuoteMeta(strings.TrimSpace(quoted.String()))),
		Replace: strings.ReplaceAll(`"`+fake+`"`, "$", "$$"),
	}
}

// recordScrubPatterns remove from a recording what Record's own rules don't
// know: secrets and certificates by their field, people's names, webhook and
// identity provider URLs, the credentials in a Logpush destination, which
// keeps only its scheme, the value that verifies an SSO domain, in the
// connector and in the DNS record that carries it, a DS record's digest, and
// a zone's name servers.
var recordScrubPatterns = []collectortest.ScrubPattern{
	{Pattern: stringMember(fields(secretFields)), Replace: `"${1}": "` + redacted + `"`},
	{Pattern: regexp.MustCompile(`"idp_public_certs"\s*:\s*\[\s*"[^\]]*\]`), Replace: `"idp_public_certs": ["` + redacted + `"]`},
	{Pattern: regexp.MustCompile(`("verification"\s*:\s*\{[^{}]*"code"\s*:\s*")` + jsonText + `+"`), Replace: `${1}` + redacted + `"`},
	{Pattern: regexp.MustCompile(`"destination_conf"\s*:\s*"([A-Za-z][A-Za-z0-9+.-]*):\\?/\\?/` + jsonText + `*"`), Replace: `"destination_conf": "${1}://` + redacted + `"`},
	{Pattern: stringMember(`(?:[A-Za-z0-9_]+_)?url`), Replace: `"${1}": "` + kitURL + `"`},
	{Pattern: stringMember(fields(personFields)), Replace: `"${1}": "` + kitName + `"`},
	{Pattern: stringMember(fields(idpAccountFields)), Replace: `"${1}": "` + kitIDPAccount + `"`},
	{Pattern: stringMember("parent_org_name"), Replace: `"${1}": "` + kitParentOrg + `"`},
	{Pattern: regexp.MustCompile(ssoRecord + `[0-9A-Za-z]+`), Replace: ssoRecord + redacted},
	{Pattern: regexp.MustCompile(`( IN DS [0-9]+ [0-9]+ [0-9]+ )[0-9A-Fa-f]+`), Replace: `${1}` + redacted},
	{Pattern: regexp.MustCompile(`"(` + fields(nameServerFields) + `)"\s*:\s*\[\s*"[^\]]*\]`), Replace: `"${1}": ["` + strings.Join(kitNameServers, `", "`) + `"]`},
}

var (
	scrubbedDestination = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://` + redacted + `$`)
	urlField            = regexp.MustCompile(`^(?:[A-Za-z0-9_]+_)?url$`)
	kitZone             = regexp.MustCompile(`(?:^|\.)kit-zone-[0-9]+\.example$`)
	recordedEmail       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	fakeEmail           = regexp.MustCompile(`@(?:example\.com|kit-zone-[0-9]+\.example)$`)
	recordedIPv4        = regexp.MustCompile(`\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b`)
	recordedIPv6        = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`)
)

// The address ranges Record leaves or writes in place of a public address:
// those set aside for documentation and other special uses. Of IPv6, only
// the global unicast block holds public addresses.
var (
	specialRanges = cidrs("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32")
	globalIPv6    = cidrs("2000::/3")[0]
)

func cidrs(blocks ...string) []*net.IPNet {
	out := make([]*net.IPNet, len(blocks))
	for i, block := range blocks {
		_, n, err := net.ParseCIDR(block)
		if err != nil {
			panic(err)
		}
		out[i] = n
	}
	return out
}

func publicAddress(text string) bool {
	ip := net.ParseIP(text)
	switch {
	case ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate():
		return false
	case ip.To4() == nil && !globalIPv6.Contains(ip):
		return false
	}
	return !slices.ContainsFunc(specialRanges, func(n *net.IPNet) bool { return n.Contains(ip) })
}

// leftovers lists what Record's own rules replace and raw still holds: an
// email address outside example.com and the zones' fakes, or a public IP
// address.
func leftovers(raw []byte) []string {
	var problems []string
	for _, email := range recordedEmail.FindAll(raw, -1) {
		if !fakeEmail.Match(email) {
			problems = append(problems, "an email address outside example.com")
		}
	}
	for _, pattern := range []*regexp.Regexp{recordedIPv4, recordedIPv6} {
		for _, address := range pattern.FindAll(raw, -1) {
			if publicAddress(string(address)) {
				problems = append(problems, "a public IP address")
			}
		}
	}
	return problems
}

// walk calls visit for each member of each object in doc.
func walk(doc any, visit func(name string, value any)) {
	switch v := doc.(type) {
	case map[string]any:
		for name, value := range v {
			visit(name, value)
			walk(value, visit)
		}
	case []any:
		for _, item := range v {
			walk(item, visit)
		}
	}
}

func text(value any) string {
	s, _ := value.(string)
	return s
}

// scrubProblems lists what the answer to op in body still holds that the
// record test replaces: by field in any answer, and by operation for the
// names only their place in an answer tells apart.
func scrubProblems(op, body string) []string {
	var doc map[string]any
	if json.Unmarshal([]byte(body), &doc) != nil {
		return nil
	}
	var problems []string
	want := func(ok bool, what string) {
		if !ok {
			problems = append(problems, what)
		}
	}
	walk(doc, func(name string, value any) {
		s := text(value)
		switch {
		case name == "idp_public_certs":
			certs, _ := value.([]any)
			want(!slices.ContainsFunc(certs, func(c any) bool { return text(c) != redacted }), "an identity provider's certificate")
		case name == "verification":
			object, _ := value.(map[string]any)
			code := text(object["code"])
			want(code == "" || code == redacted, "an SSO domain's verification code")
		case slices.Contains(nameServerFields, name):
			servers, _ := value.([]any)
			want(!slices.ContainsFunc(servers, func(v any) bool { return !slices.Contains(kitNameServers, text(v)) }), "a zone's name servers")
		case s == "":
		case strings.Contains(strings.ReplaceAll(s, ssoRecord+redacted, ""), ssoRecord):
			want(false, "the record that verifies an SSO domain")
		case name == "ds":
			want(strings.HasSuffix(s, " "+redacted), "a DS record's digest")
		case slices.Contains(secretFields, name):
			want(s == redacted, name)
		case name == "destination_conf":
			want(scrubbedDestination.MatchString(s), "a Logpush destination")
		case urlField.MatchString(name):
			want(s == kitURL, "a URL in "+name)
		case slices.Contains(personFields, name):
			want(s == kitName, "a person's "+name)
		case slices.Contains(idpAccountFields, name):
			want(s == kitIDPAccount, name)
		case name == "parent_org_name":
			want(s == kitParentOrg, "the parent organization's name")
		case name == "zone_name":
			want(kitZone.MatchString(s), "a zone's name")
		}
	})

	result, _ := doc["result"].(map[string]any)
	items, _ := doc["result"].([]any)
	each := func(check func(item map[string]any)) {
		for _, item := range items {
			if object, ok := item.(map[string]any); ok {
				check(object)
			}
		}
	}
	switch op {
	case cloudflare.OpGetAccount:
		name := text(result["name"])
		want(name == "" || name == kitAccountName, "the account's name")
	case cloudflare.OpGetAccessOrganization:
		name, domain := text(result["name"]), text(result["auth_domain"])
		want(name == "" || name == kitTeamName || name == kitTeam || strings.HasPrefix(name, kitTeam+"."), "the Zero Trust organization's name")
		want(domain == "" || strings.HasPrefix(domain, kitTeam+"."), "the Zero Trust organization's team domain")
	case cloudflare.OpListZones:
		each(func(zone map[string]any) {
			name := text(zone["name"])
			want(name == "" || kitZone.MatchString(name), "a zone's name")
			account, _ := zone["account"].(map[string]any)
			owner := text(account["name"])
			want(owner == "" || owner == kitAccountName, "the account's name")
		})
	case cloudflare.OpListDNSRecords:
		each(func(record map[string]any) {
			name := text(record["name"])
			want(name == "" || kitZone.MatchString(name), "a DNS record's hostname")
		})
	case cloudflare.OpListAccessUsers:
		each(func(seat map[string]any) {
			name := text(seat["name"])
			want(name == "" || name == kitPersonName || fakeEmail.MatchString(name), "a seat holder's name")
		})
	}
	return problems
}

func scrub(in string) string {
	for _, p := range recordScrubPatterns {
		in = p.Pattern.ReplaceAllString(in, p.Replace)
	}
	return in
}

// TestRecordScrubPatterns checks each pattern on a fragment that holds only
// the field it replaces, and that TestRecordingsScrubbed's check fails the
// fragment before the pattern ran and passes it after.
func TestRecordScrubPatterns(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"a client secret": {
			`{"config": {"client_id": "0oa1b2c3", "client_secret": "s3cr3t \"quoted\""}}`,
			`{"config": {"client_id": "REDACTED", "client_secret": "REDACTED"}}`,
		},
		"a SCIM secret and a webhook secret": {
			`{"scim_config": {"enabled": true, "secret": "abc123"}, "secret": "hook-secret"}`,
			`{"scim_config": {"enabled": true, "secret": "REDACTED"}, "secret": "REDACTED"}`,
		},
		"an empty secret stays": {
			`{"secret": "", "client_secret": null}`,
			`{"secret": "", "client_secret": null}`,
		},
		"a token's ends": {
			`{"token_prefix": "abcd", "token_suffix": "wxyz"}`,
			`{"token_prefix": "REDACTED", "token_suffix": "REDACTED"}`,
		},
		"tunnel credentials": {
			`{"credentials_file": {"TunnelSecret": "c2VjcmV0"}, "tunnel_secret": "c2VjcmV0", "token": "eyJhIjoiYiJ9"}`,
			`{"credentials_file": {"TunnelSecret": "REDACTED"}, "tunnel_secret": "REDACTED", "token": "REDACTED"}`,
		},
		"certificates": {
			`{"idp_public_certs": ["MIIDpDCCAoyg", "MIIDqDCCApCg"], "current_certificate": {"public_certificate": "MIIC8DCCAdig"}}`,
			`{"idp_public_certs": ["REDACTED"], "current_certificate": {"public_certificate": "REDACTED"}}`,
		},
		"no certificates stays": {
			`{"idp_public_certs": []}`,
			`{"idp_public_certs": []}`,
		},
		"an SSO verification code": {
			`{"verification": {"status": "verified", "code": "cloudflare_dashboard_sso=123456"}, "error": {"code": "kept"}}`,
			`{"verification": {"status": "verified", "code": "REDACTED"}, "error": {"code": "kept"}}`,
		},
		"a Logpush destination": {
			`{"destination_conf": "s3://bucket/logs?region=us-east-1&sse=AES256"}`,
			`{"destination_conf": "s3://REDACTED"}`,
		},
		"a Logpush destination with escaped slashes": {
			`{"destination_conf": "https:\/\/logs.example.net\/in?header_Authorization=Basic%20abc"}`,
			`{"destination_conf": "https://REDACTED"}`,
		},
		"URLs": {
			`{"url": "https://hooks.example.net/T0/B0/xyz", "sso_target_url": "https://idp.example.net/sso", "curl": "kept"}`,
			`{"url": "https://kit.example/redacted", "sso_target_url": "https://kit.example/redacted", "curl": "kept"}`,
		},
		"a person's names": {
			`{"user": {"first_name": "Avery", "last_name": "Quinn", "two_factor_authentication_enabled": true}}`,
			`{"user": {"first_name": "Kit", "last_name": "Kit", "two_factor_authentication_enabled": true}}`,
		},
		"an identity provider account": {
			`{"okta_account": "https://dev-1234.okta.com", "apps_domain": "corp.example.net"}`,
			`{"okta_account": "kit-idp", "apps_domain": "kit-idp"}`,
		},
		"a parent organization": {
			`{"managed_by": {"parent_org_name": "Example Holdings"}}`,
			`{"managed_by": {"parent_org_name": "Kit Organization"}}`,
		},
		"the record that verifies an SSO domain": {
			`{"type": "TXT", "content": "\"cloudflare_dashboard_sso=0a1b2c3d\""}`,
			`{"type": "TXT", "content": "\"cloudflare_dashboard_sso=REDACTED\""}`,
		},
		"a DS record": {
			`{"digest": "B51CFD0F", "ds": "example.net. 3600 IN DS 2371 13 2 B51CFD0F", "key_tag": 2371}`,
			`{"digest": "REDACTED", "ds": "example.net. 3600 IN DS 2371 13 2 REDACTED", "key_tag": 2371}`,
		},
		"a certificate's fingerprint": {
			`{"fingerprint_sha256": "9f86d081884c7d65"}`,
			`{"fingerprint_sha256": "REDACTED"}`,
		},
		"a zone's name servers": {
			`{"name_servers":["amy.ns.cloudflare.com","bob.ns.cloudflare.com"], "vanity_name_servers": [], "original_name_servers": null}`,
			`{"name_servers": ["kit-1.ns.cloudflare.com", "kit-2.ns.cloudflare.com"], "vanity_name_servers": [], "original_name_servers": null}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := scrub(tc.in)
			if got != tc.want {
				t.Errorf("scrubbed to %s, want %s", got, tc.want)
			}
			if tc.in != tc.want && len(scrubProblems("", tc.in)) == 0 {
				t.Error("the scrub check passes the fragment before it is scrubbed")
			}
			if problems := scrubProblems("", got); len(problems) > 0 {
				t.Errorf("the scrub check fails the scrubbed fragment: %v", problems)
			}
		})
	}
}

// TestScrubCheckKnowsNamesByOperation checks the names only their place in
// an answer tells apart, which the record test replaces after reading them
// from the account.
func TestScrubCheckKnowsNamesByOperation(t *testing.T) {
	for name, tc := range map[string]struct {
		op, scrubbed, unscrubbed string
	}{
		"the account's name": {
			cloudflare.OpGetAccount,
			`{"result": {"name": "Kit Account"}}`,
			`{"result": {"name": "Example Corp"}}`,
		},
		"the Zero Trust team": {
			cloudflare.OpGetAccessOrganization,
			`{"result": {"name": "Kit Team", "auth_domain": "kit-team.cloudflareaccess.com"}}`,
			`{"result": {"name": "Example Corp", "auth_domain": "example-corp.cloudflareaccess.com"}}`,
		},
		"a zone's name": {
			cloudflare.OpListZones,
			`{"result": [{"name": "kit-zone-1.example", "account": {"name": "Kit Account"}}]}`,
			`{"result": [{"name": "example.net", "account": {"name": "Kit Account"}}]}`,
		},
		"a DNS record's hostname": {
			cloudflare.OpListDNSRecords,
			`{"result": [{"name": "app.kit-zone-2.example"}]}`,
			`{"result": [{"name": "app.example.net"}]}`,
		},
		"a seat holder's name": {
			cloudflare.OpListAccessUsers,
			`{"result": [{"name": "Kit Person"}, {"name": ""}, {"name": "user1@example.com"}]}`,
			`{"result": [{"name": "Avery Quinn"}]}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if problems := scrubProblems(tc.op, tc.scrubbed); len(problems) > 0 {
				t.Errorf("the scrub check fails a scrubbed answer: %v", problems)
			}
			if len(scrubProblems(tc.op, tc.unscrubbed)) == 0 {
				t.Error("the scrub check passes an answer that is not scrubbed")
			}
		})
	}
}

func TestLeftovers(t *testing.T) {
	for in, want := range map[string]int{
		`{"email": "user1@example.com", "ip": "192.0.2.7", "at": "2026-01-01T10:15:30Z", "v6": "2001:db8::1", "private": "10.0.0.5"}`: 0,
		`{"email": "member-1@kit-zone-1.example"}`: 0,
		`{"email": "someone@example.net"}`:         1,
		`{"ip": "8.8.8.8"}`:                        1,
		`{"ip": "2606:4700:4700::1111"}`:           1,
	} {
		if got := leftovers([]byte(in)); len(got) != want {
			t.Errorf("%s: found %v, want %d", in, got, want)
		}
	}
}

// TestRecordingsScrubbed fails while a committed recording still holds an
// email address outside example.com, a public IP address, or a field or a
// name that the record test replaces.
func TestRecordingsScrubbed(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "recordings", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range leftovers(raw) {
			t.Errorf("%s: holds %s", path, problem)
		}
		sc, err := collectortest.LoadScenario(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, res := range sc.Responses {
			for _, problem := range scrubProblems(res.Operation, res.Body) {
				t.Errorf("%s: the %s response holds %s", path, res.Operation, problem)
			}
		}
	}
}

// A one-word account name is replaced only where it is the whole value, so a
// bucket named after the account keeps its name.
func TestWholeValueLeavesLongerNames(t *testing.T) {
	rule := wholeValue("epack-sandbox", kitAccountName)
	in := `{"name": "epack-sandbox", "buckets": [{"name": "epack-sandbox-logs"}], "account": {"name":"epack-sandbox"}}`
	want := `{"name": "Kit Account", "buckets": [{"name": "epack-sandbox-logs"}], "account": {"name":"Kit Account"}}`
	if got := rule.Pattern.ReplaceAllString(in, rule.Replace); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
