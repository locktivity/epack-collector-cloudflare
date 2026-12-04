//go:build record

package collector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// These replace the sandbox's zone ID, Zero Trust team domain, and shared
// mailbox in a recording, each in the form of what it replaces.
const (
	kitZoneID     = "1a2b3c4d5e6f708192a3b4c5d6e7f809"
	kitTeamDomain = kitTeam + ".cloudflareaccess.com"
	kitMailbox    = "mailbox@example.com"
)

// TestRecord records a sandbox, a Cloudflare account kept with known
// settings, to testdata/recordings/cloudflare.json for the collectortest
// suite. It reads the account's ID from SANDBOX_CLOUDFLARE_ACCOUNT_ID and
// the token from CLOUDFLARE_API_TOKEN, and skips when either is not set.
// The recording names the account by the kit's ID, addTenantNames replaces
// the names that say whose account it is, and recordScrubPatterns replace
// secrets and people's names by their fields. The value of any other
// SANDBOX_ variable becomes a stable fake, and Record writes nothing if one
// remains:
//
//	SANDBOX_CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_API_TOKEN=... make record
func TestRecord(t *testing.T) {
	t.Run("cloudflare", func(t *testing.T) {
		accountID, token := os.Getenv("SANDBOX_CLOUDFLARE_ACCOUNT_ID"), os.Getenv(tokenEnv)
		if accountID == "" || token == "" {
			t.Skip("set SANDBOX_CLOUDFLARE_ACCOUNT_ID and " + tokenEnv + " to record")
		}
		identifiers := collectortest.EnvIdentifiers("SANDBOX_", map[string]string{
			"SANDBOX_CLOUDFLARE_ACCOUNT_ID":  kitAccountID,
			"SANDBOX_CLOUDFLARE_ZONE_ID":     kitZoneID,
			"SANDBOX_CLOUDFLARE_DOMAIN":      kitZoneName(1),
			"SANDBOX_CLOUDFLARE_TEAM_DOMAIN": kitTeamDomain,
			"SANDBOX_CLOUDFLARE_MAILBOX":     kitMailbox,
		})
		named := addTenantNames(t, identifiers, cloudflare.NewClient(http.DefaultClient, accountID, token))

		const out = "testdata/recordings/cloudflare.json"
		report, err := collectortest.Record(collectortest.RecordOptions{
			Spec:    Spec("record", "collectortest"),
			Run:     Run,
			Config:  map[string]any{"account_id": accountID, "level": "audit"},
			Secrets: map[string]string{tokenEnv: token},
			Out:     out,
			Scrub:   collectortest.ScrubRules{Identifiers: identifiers, Patterns: append(named, recordScrubPatterns...)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.ExitCode != 0 {
			t.Errorf("the recorded run exited %d: %+v", report.ExitCode, report.Failure)
		}
		t.Logf("recorded %d responses", report.Responses)
		logAnswers(t, out)
	})
}

// addTenantNames adds to identifiers the names that say whose account the
// sandbox is and that no SANDBOX_ variable holds: the account's name, each
// zone's name, the address of each member on one of those zones, the Zero
// Trust organization's name and team name, and the name of each person who
// holds a seat. It reads them with the collector's
// own client before the recorded run, since nothing in the environment
// holds them. A read Cloudflare refuses adds nothing: the recorded run is
// refused the same way, and its recording holds none of those names. It
// returns the patterns for a name that is replaced only where it is a whole
// value.
func addTenantNames(t *testing.T, identifiers map[string]string, client *cloudflare.Client) []collectortest.ScrubPattern {
	t.Helper()
	var patterns []collectortest.ScrubPattern
	ctx := context.Background()
	add := func(what, name, fake string) {
		switch {
		case name == "":
		case len(name) < 4:
			t.Fatalf("%s is shorter than four characters, too short to scrub safely; rename it in the sandbox", what)
		default:
			identifiers[name] = fake
		}
	}
	refusedRead := func(what string, err error) bool {
		var apiErr *cloudflare.APIError
		switch {
		case err == nil:
			return false
		case errors.As(err, &apiErr) && apiErr.StatusCode != http.StatusTooManyRequests && apiErr.StatusCode < 500:
			t.Logf("Cloudflare refused the read of %s, so its names are not scrubbed by value: %v", what, err)
			return true
		}
		t.Fatalf("reading %s: %v", what, err)
		return true
	}

	if account, err := client.GetAccount(ctx); !refusedRead("the account", err) && account.Name != nil && *account.Name != "" {
		// A name with a space or an address in it, as Cloudflare's default
		// has, is replaced wherever it appears. A one-word name is replaced
		// only where it is the whole value.
		if strings.ContainsAny(*account.Name, " @") {
			add("the account's name", *account.Name, kitAccountName)
		} else {
			patterns = append(patterns, wholeValue(*account.Name, kitAccountName))
		}
	}

	// zoneFakes maps each zone's name to its fake.
	zoneFakes := map[string]string{}
	if zones, err := client.ListZones(ctx); !refusedRead("the zones", err) {
		names := make([]string, len(zones.Items))
		for i, zone := range zones.Items {
			names[i] = zone.Name
		}
		slices.Sort(names)
		for i, name := range names {
			add("a zone's name", name, kitZoneName(i+1))
			zoneFakes[strings.ToLower(name)] = kitZoneName(i + 1)
		}
	}

	// A member whose address is on an SSO connector's domain signs in through
	// SSO, and the collector tells by the address's domain. Record's own
	// rules move every address to example.com, which would lose that, so an
	// address on one of the account's zones keeps the zone's fake.
	kept := 0
	for _, status := range []string{cloudflare.MemberAccepted, cloudflare.MemberPending} {
		members, err := client.ListMembers(ctx, status)
		if refusedRead("the members", err) {
			continue
		}
		for _, member := range members.Items {
			addresses := []string{member.Email}
			if member.User != nil {
				addresses = append(addresses, member.User.Email)
			}
			for _, address := range addresses {
				_, domain, _ := strings.Cut(address, "@")
				if fake, ok := zoneFakes[strings.ToLower(domain)]; ok && identifiers[address] == "" {
					kept++
					identifiers[address] = fmt.Sprintf("member-%d@%s", kept, fake)
				}
			}
		}
	}

	if org, err := client.GetAccessOrganization(ctx); !refusedRead("the Zero Trust organization", err) {
		team, _, _ := strings.Cut(org.AuthDomain, ".")
		add("the Zero Trust team name", team, kitTeam)
		if org.Name != org.AuthDomain && !strings.EqualFold(org.Name, team) {
			add("the Zero Trust organization's name", org.Name, kitTeamName)
		}
	}

	if seats, err := client.ListAccessUsers(ctx); !refusedRead("the seat holders", err) {
		for _, seat := range seats.Items {
			// Record's own rules replace a name that is an email address.
			if !strings.Contains(seat.Name, "@") {
				add("a seat holder's name", seat.Name, kitPersonName)
			}
		}
	}
	return patterns
}

// kitZoneName is the fake for the nth zone, which kitZone in
// recording_scrub_test.go matches.
func kitZoneName(n int) string { return fmt.Sprintf("kit-zone-%d.example", n) }

// logAnswers logs how many answers the recording holds for each operation,
// by status, and each operation it holds none for, so the test's output
// shows which calls Cloudflare refused and which were never made.
func logAnswers(t *testing.T, path string) {
	t.Helper()
	sc, err := collectortest.LoadScenario(path)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]map[int]int{}
	for _, res := range sc.Responses {
		status := res.Status
		if status == 0 {
			status = http.StatusOK
		}
		if statuses[res.Operation] == nil {
			statuses[res.Operation] = map[int]int{}
		}
		statuses[res.Operation][status]++
	}
	for _, op := range slices.Sorted(maps.Keys(statuses)) {
		t.Logf("%s: answers by status %v", op, statuses[op])
	}
	for _, op := range kitOperations {
		if statuses[op] == nil {
			t.Logf("%s: no answer recorded", op)
		}
	}
}
