package collector

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// The kinds of event the collector counts, by what Cloudflare's audit log
// writes for each.
const (
	eventRoleChanged   = "member_role_changed"
	eventMemberAdded   = "member_added"
	eventMemberRemoved = "member_removed"
	eventTokenChanged  = "token_changed"
	eventAccessRevoked = "access_revoked"
)

// contexts are the ways an actor can sign in to make a change. Every one
// but dash is the API. Cloudflare also writes api for an entry of its own
// that repeats a change, such as TOKEN_ROLL beside Roll Token, and for a
// sign-in, neither of which is a change, so an api entry counts only when it
// carries the request.
var contexts = []string{"dash", "api_token", "api_key", "oauth", "origin_ca_key"}

// eventKind names the kind of an entry the collector counts, or returns
// empty for any other.
func eventKind(product, resourceType, action string) string {
	switch {
	case product == "members" && action == "update":
		return eventRoleChanged
	case product == "members" && action == "create":
		return eventMemberAdded
	case product == "members" && action == "delete":
		return eventMemberRemoved
	case product == "tokens":
		return eventTokenChanged
	case product == "access" && resourceType == "organizations.revoke_user":
		return eventAccessRevoked
	}
	return ""
}

// readEvents reads the changes in the audit log over the window, and, in a
// request of its own that keeps reads, whether a Global API Key was used.
func readEvents(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, since, until time.Time, days int) *Events {
	const at = "/events"
	audit := level.AtLeast(componentsdk.LevelAudit)
	internal := level.AtLeast(componentsdk.LevelInternal)
	out := &Events{WindowDays: days}

	keyEvents, err := client.ListAPIKeyEvents(ctx, since, until)
	if err != nil {
		gaps.notCollected(err, at+"/global_api_key_used")
	} else {
		used := len(keyEvents) > 0
		out.GlobalAPIKeyUsed = &used
	}

	log, err := client.ListAuditLogs(ctx, since, until)
	if err != nil {
		names := []string{"changes_present", "dashboard_change_pct"}
		if audit {
			names = append(names, "change_count", "dashboard_change_count", "role_change_count", "member_added_count", "member_removed_count", "token_change_count", "access_revocation_count", "inventory")
		}
		for _, name := range names {
			gaps.notCollected(err, at+"/"+name)
		}
		return out
	}

	counts := map[string]int{}
	rows := []Event{}
	var unkind, changes, dash, unsigned int
	var kindDoubt, changeDoubt error
	for _, e := range log.Items {
		switch {
		case e.Resource == nil || e.Resource.Product == nil:
			unkind++
			kindDoubt = log.Missing("an entry's resource.product")
		case e.Action == nil || e.Action.Type == "":
			unkind++
			kindDoubt = log.Missing("an entry's action.type")
		case *e.Resource.Product == "access" && e.Resource.Type == "":
			// Only its resource type tells a revocation from any other
			// Access change.
			unkind++
			kindDoubt = log.Missing("an Access entry's resource.type")
		default:
			if kind := eventKind(*e.Resource.Product, e.Resource.Type, e.Action.Type); kind != "" {
				counts[kind]++
				row := Event{ID: e.ID, Time: rfc3339(&e.Action.Time), Kind: kind, Action: e.Action.Type, ResourceType: e.Resource.Type, ResourceID: e.Resource.ID, Result: e.Action.Result}
				if e.Actor != nil {
					row.ActorID, row.ActorContext = e.Actor.ID, e.Actor.Context
					if internal {
						row.ActorEmail, row.ActorIP = e.Actor.Email, e.Actor.IP
					}
				}
				rows = append(rows, row)
			}
		}

		// A change is an entry a person or a token made. The system's own
		// entries, such as a certificate renewal, are not counted.
		switch {
		case e.Actor == nil || e.Actor.Type == "":
			unsigned++
			changeDoubt = log.Missing("an entry's actor.type")
		case e.Actor.Type != "user" && e.Actor.Type != "account":
		case e.Actor.Context == "":
			unsigned++
			changeDoubt = log.Missing("an entry's actor.context")
		case e.Actor.Context == "dash":
			changes++
			dash++
		case slices.Contains(contexts, e.Actor.Context):
			changes++
		case e.Actor.Context == "api":
			if !missing(e.Raw) {
				changes++
			}
		default:
			unsigned++
			changeDoubt = log.Unread("a way of signing in the collector does not recognize")
		}
	}

	if log.Truncated {
		// The log held more than one run reads, so every count over it is a
		// floor, and none is written.
		detail := fmt.Sprintf("The audit log holds more than the %d entries one run reads over a window of %d days. Set events_days lower to count a shorter window.", len(log.Items), days)
		names := []string{"changes_present", "dashboard_change_pct"}
		if audit {
			names = append(names, "change_count", "dashboard_change_count", "role_change_count", "member_added_count", "member_removed_count", "token_change_count", "access_revocation_count")
		}
		for _, name := range names {
			gaps.rec.NotCollectedCode(location(at+"/"+name), componentsdk.CodeTooLarge, detail, componentsdk.Fix("Set events_days to a shorter window."))
		}
		if audit {
			gaps.rec.Partial(location(at+"/inventory"), 1, componentsdk.CodeError(componentsdk.CodeTooLarge, fmt.Errorf("%s", detail)))
			out.Inventory = rows
		}
		return out
	}

	yes, no := true, false
	switch {
	case unsigned > 0:
		gaps.partial(at+"/dashboard_change_pct", unsigned, changeDoubt)
		if changes > 0 {
			out.ChangesPresent = &yes
		} else {
			gaps.notCollected(changeDoubt, at+"/changes_present")
		}
		if audit {
			gaps.partial(at+"/change_count", unsigned, changeDoubt)
			gaps.partial(at+"/dashboard_change_count", unsigned, changeDoubt)
		}
	default:
		out.ChangesPresent = &no
		if changes > 0 {
			out.ChangesPresent = &yes
		}
		out.DashboardChangePct = componentsdk.Percent(dash, changes, componentsdk.RoundUp)
		if audit {
			out.ChangeCount, out.DashboardChangeCount = &changes, &dash
		}
	}

	if !audit {
		return out
	}
	out.Inventory = rows
	if unkind > 0 {
		// An entry of no readable kind could be any of the counted ones.
		for _, name := range []string{"role_change_count", "member_added_count", "member_removed_count", "token_change_count", "access_revocation_count"} {
			gaps.partial(at+"/"+name, unkind, kindDoubt)
		}
		gaps.partial(at+"/inventory", unkind, kindDoubt)
		return out
	}
	roles, added, removed, tokens, revoked := counts[eventRoleChanged], counts[eventMemberAdded], counts[eventMemberRemoved], counts[eventTokenChanged], counts[eventAccessRevoked]
	out.RoleChangeCount, out.MemberAddedCount, out.MemberRemovedCount, out.TokenChangeCount, out.AccessRevocationCount = &roles, &added, &removed, &tokens, &revoked
	return out
}
