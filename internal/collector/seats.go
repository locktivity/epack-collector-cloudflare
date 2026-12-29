package collector

import (
	"context"
	"fmt"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// staleAfter is how long a seat or a service token can go unused before it
// counts as inactive.
const staleAfter = 90 * 24 * time.Hour

// instant reads one of Cloudflare's timestamps, which carry fractions of a
// second in some answers and none in others.
func instant(raw string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	return t, err == nil
}

// rfc3339 rewrites one of Cloudflare's timestamps at second precision in
// UTC, or returns nil when it cannot be read.
func rfc3339(raw *string) *string {
	if raw == nil {
		return nil
	}
	t, ok := instant(*raw)
	if !ok {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// readSeats reads the people who hold an Access or Gateway seat. The list
// holds everyone who has signed in to Access, so a row with neither seat is
// not counted.
func readSeats(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, now time.Time) *Seats {
	const at = "/zero_trust/seats"
	users, err := client.ListAccessUsers(ctx)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}
	audit := level.AtLeast(componentsdk.LevelAudit)

	rows := []Seat{}
	var seats, seatUnknown, inactive, loginUnknown int
	var seatDoubt, loginDoubt error
	for _, u := range users.Items {
		if u.AccessSeat == nil || u.GatewaySeat == nil {
			// A user whose seats the answer does not give may or may not
			// hold one, so nothing that counts seats can be settled.
			seatUnknown++
			seatDoubt = users.Missing("a user's access_seat or gateway_seat")
			continue
		}
		if !*u.AccessSeat && !*u.GatewaySeat {
			continue
		}
		seats++
		row := Seat{ID: u.ID, AccessSeat: *u.AccessSeat, GatewaySeat: *u.GatewaySeat, LastSuccessfulLogin: rfc3339(u.LastSuccessfulLogin), Email: u.Email, Name: u.Name}
		rowAt := fmt.Sprintf("%s/inventory/%d", at, len(rows))
		var last time.Time
		ok := false
		if u.LastSuccessfulLogin != nil {
			last, ok = instant(*u.LastSuccessfulLogin)
		}
		switch {
		case u.LastSuccessfulLogin == nil:
			loginUnknown++
			loginDoubt = users.Missing("a user's last_successful_login")
		case !ok:
			loginUnknown++
			loginDoubt = users.Invalid("last_successful_login", "is not a time")
		default:
			stale := now.Sub(last) > staleAfter
			row.Inactive = &stale
			if stale {
				inactive++
			}
		}
		if audit && row.Email == "" {
			gaps.notCollected(users.Missing("a user's email"), rowAt+"/email")
		}
		if audit && row.Inactive == nil {
			gaps.notCollected(loginDoubt, rowAt+"/last_successful_login")
			gaps.notCollected(loginDoubt, rowAt+"/inactive")
		}
		rows = append(rows, row)
	}

	out := &Seats{}
	yes, no := true, false
	if seatUnknown > 0 {
		if seats > 0 {
			out.SeatsPresent = &yes
		} else {
			gaps.notCollected(seatDoubt, at+"/seats_present")
		}
		gaps.partial(at+"/inactive_pct", seatUnknown, seatDoubt)
		if audit {
			gaps.partial(at+"/total_count", seatUnknown, seatDoubt)
			gaps.partial(at+"/inactive_count", seatUnknown, seatDoubt)
			gaps.partial(at+"/inventory", seatUnknown, seatDoubt)
			out.Inventory = rows
		}
		return out
	}
	if seats > 0 {
		out.SeatsPresent = &yes
	} else {
		out.SeatsPresent = &no
	}
	if audit {
		out.TotalCount = &seats
		out.Inventory = rows
	}
	if loginUnknown > 0 {
		gaps.partial(at+"/inactive_pct", loginUnknown, loginDoubt)
		if audit {
			gaps.partial(at+"/inactive_count", loginUnknown, loginDoubt)
		}
		return out
	}
	out.InactivePct = componentsdk.Percent(inactive, seats, componentsdk.RoundUp)
	if audit {
		out.InactiveCount = &inactive
	}
	return out
}

// readServiceTokens reads the Access service tokens. A token Cloudflare
// gives no last use for was never used.
func readServiceTokens(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, now time.Time) *ServiceTokens {
	const at = "/zero_trust/service_tokens"
	tokens, err := client.ListServiceTokens(ctx)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}
	audit := level.AtLeast(componentsdk.LevelAudit)

	rows := make([]ServiceToken, len(tokens.Items))
	var forever, foreverUnknown, unused, unusedUnknown int
	var foreverDoubt, unusedDoubt error
	for i, tok := range tokens.Items {
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
		row := ServiceToken{ID: tok.ID, Name: tok.Name, Enabled: tok.Enabled, CreatedAt: rfc3339(tok.CreatedAt), ExpiresAt: rfc3339(tok.ExpiresAt), LastSeenAt: rfc3339(tok.LastSeenAt)}
		if audit && tok.Enabled == nil {
			gaps.notCollected(tokens.Missing("a service token's enabled"), rowAt+"/enabled")
		}

		switch {
		case tok.Duration == nil:
			foreverUnknown++
			foreverDoubt = tokens.Missing("a service token's duration")
		case *tok.Duration == "forever":
			never := true
			row.NeverExpires = &never
			forever++
		default:
			if _, ok := minutes(*tok.Duration); ok {
				never := false
				row.NeverExpires = &never
			} else {
				foreverUnknown++
				foreverDoubt = tokens.Unread("a service token duration the collector does not recognize")
			}
		}
		if audit && row.NeverExpires == nil {
			gaps.notCollected(foreverDoubt, rowAt+"/never_expires")
		}

		if tok.LastSeenAt == nil {
			never := true
			row.Unused = &never
			unused++
		} else if last, ok := instant(*tok.LastSeenAt); ok {
			stale := now.Sub(last) > staleAfter
			row.Unused = &stale
			if stale {
				unused++
			}
		} else {
			unusedUnknown++
			unusedDoubt = tokens.Invalid("last_seen_at", "is not a time")
			if audit {
				gaps.notCollected(unusedDoubt, rowAt+"/unused")
				gaps.notCollected(unusedDoubt, rowAt+"/last_seen_at")
			}
		}
		rows[i] = row
	}

	total := len(rows)
	out := &ServiceTokens{ServiceTokensPresent: total > 0}
	if audit {
		out.TotalCount = &total
		out.Inventory = rows
	}
	if foreverUnknown > 0 {
		gaps.partial(at+"/never_expiring_pct", foreverUnknown, foreverDoubt)
		if audit {
			gaps.partial(at+"/never_expiring_count", foreverUnknown, foreverDoubt)
		}
	} else {
		out.NeverExpiringPct = componentsdk.Percent(forever, total, componentsdk.RoundUp)
		if audit {
			out.NeverExpiringCount = &forever
		}
	}
	if unusedUnknown > 0 {
		gaps.partial(at+"/unused_pct", unusedUnknown, unusedDoubt)
		if audit {
			gaps.partial(at+"/unused_count", unusedUnknown, unusedDoubt)
		}
	} else {
		out.UnusedPct = componentsdk.Percent(unused, total, componentsdk.RoundUp)
		if audit {
			out.UnusedCount = &unused
		}
	}
	return out
}

// readApprovals reads the requests for access that needed an approver over
// the events window, and each one's events, which say who decided it and
// when. The list's own status trails a fresh decision, so the decision comes
// from the events. Everything here is audit evidence, so a run below that
// level does not make the calls.
func readApprovals(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, since, until time.Time) *Approvals {
	const at = "/zero_trust/approvals"
	if !level.AtLeast(componentsdk.LevelAudit) {
		return nil
	}
	internal := level.AtLeast(componentsdk.LevelInternal)
	requests, err := client.ListAccessRequests(ctx, since, until)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}

	rows := make([]Approval, len(requests.Items))
	decided, unknown := 0, 0
	var doubt error
	for i, listed := range requests.Items {
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
		row := Approval{ID: listed.ID, ApplicationAUD: listed.AppAUD, RequestedAt: rfc3339(listed.CreatedAt)}
		if internal {
			row.RequesterEmail = listed.RequesterEmail
		}
		if listed.CreatedAt == nil || row.RequestedAt == nil {
			gaps.notCollected(requests.Missing("a request's created_at"), rowAt+"/requested_at")
		}

		var request *cloudflare.AccessRequest
		var cause error
		if listed.ID == "" {
			cause = requests.Missing("a request's knock_request_id")
		} else {
			request, cause = client.GetAccessRequest(ctx, listed.ID)
		}
		if cause == nil && len(request.Events) == 0 {
			// Every request has at least the event that made it.
			cause = request.Missing("events")
		}
		if cause == nil {
			for _, event := range request.Events {
				if event.Type == "" {
					// An event of no kind could be the approver's decision.
					cause = request.Missing("an event's type")
				}
			}
		}
		if cause != nil {
			unknown++
			doubt = cause
			for _, field := range []string{"decided", "decision", "decided_at", "granted_minutes", "approver_sign_in"} {
				gaps.notCollected(cause, rowAt+"/"+field)
			}
			rows[i] = row
			continue
		}

		no := false
		row.Decided = &no
		for _, event := range request.Events {
			if event.Type != "APPROVER_DECISION" {
				continue
			}
			yes := true
			row.Decided = &yes
			outcome, idp := event.DecisionOutcome, event.ActorIDP
			row.Decision, row.ApproverSignIn, row.DecidedAt = &outcome, &idp, rfc3339(event.Timestamp)
			row.GrantedMinutes = nil
			if event.SessionDurationSeconds != nil {
				granted := *event.SessionDurationSeconds / 60
				row.GrantedMinutes = &granted
			}
			if internal {
				row.ApproverEmail = event.ActorEmail
			}
			if event.DecisionOutcome == "" {
				row.Decision = nil
				gaps.notCollected(request.Missing("a decision's decision_outcome"), rowAt+"/decision")
			}
			if row.DecidedAt == nil {
				gaps.notCollected(request.Missing("a decision's timestamp"), rowAt+"/decided_at")
			}
			if event.ActorIDP == "" {
				row.ApproverSignIn = nil
				gaps.notCollected(request.Missing("a decision's actor_idp"), rowAt+"/approver_sign_in")
			}
		}
		if *row.Decided {
			decided++
		}
		rows[i] = row
	}

	out := &Approvals{Inventory: rows}
	if unknown > 0 {
		gaps.partial(at+"/decision_count", unknown, doubt)
		return out
	}
	out.DecisionCount = &decided
	return out
}
