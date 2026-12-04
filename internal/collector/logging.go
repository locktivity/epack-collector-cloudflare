package collector

import (
	"context"
	"fmt"
	"slices"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// auditLogs is the Logpush dataset that holds the account's audit log.
const auditLogs = "audit_logs"

// The two places a Logpush job can sit.
const (
	scopeAccount = "account"
	scopeZone    = "zone"
)

// mechanismKinds names each place a notification policy can send an alert,
// by the key Cloudflare lists it under.
var mechanismKinds = map[string]string{"email": "email", "webhooks": "webhook", "pagerduty": "pagerduty"}

// readLogpush reads the Logpush jobs on the account and on each of its
// zones. Listing them takes the Logs Write permission group, which the
// operator may withhold, so a refusal leaves the whole block out with a gap
// and changes nothing else. A job can sit on any zone, so each one listed is
// read, whether Cloudflare serves it or not.
func readLogpush(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, zones zoneSet) *Logpush {
	const at = "/logging/logpush"
	audit := level.AtLeast(componentsdk.LevelAudit)
	account, err := client.ListAccountLogpushJobs(ctx)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}

	rows := []LogpushJob{}
	datasets := []string{}
	var unsettledJobs int
	var jobDoubt, exportDoubt error
	exported := false
	add := func(list *cloudflare.LogpushJobs, scope, zoneID string) {
		for _, j := range list.Items {
			rowAt := fmt.Sprintf("%s/inventory/%d", at, len(rows))
			row := LogpushJob{ID: j.ID, Scope: scope, ZoneID: zoneID, Enabled: j.Enabled}
			var doubt error
			if j.Dataset == "" {
				doubt = list.Missing("a job's dataset")
				if audit {
					gaps.notCollected(doubt, rowAt+"/dataset")
				}
			} else {
				row.Dataset = &j.Dataset
			}
			if j.Enabled == nil {
				doubt = list.Missing("a job's enabled")
				if audit {
					gaps.notCollected(doubt, rowAt+"/enabled")
				}
			}
			if audit {
				if j.ID == nil {
					gaps.notCollected(list.Missing("a job's id"), rowAt+"/id")
				}
				if scheme := j.DestinationScheme(); scheme == "" {
					gaps.notCollected(list.Invalid("job's destination_conf", "names no scheme"), rowAt+"/destination_kind")
				} else {
					row.DestinationKind = &scheme
				}
			}
			rows = append(rows, row)

			switch {
			case j.Enabled != nil && !*j.Enabled:
				// A job that is switched off exports nothing, whatever its
				// dataset.
			case doubt != nil:
				unsettledJobs++
				jobDoubt = doubt
				// Only an account's job can export the audit log, and this
				// one may.
				if scope == scopeAccount && (j.Dataset == "" || j.Dataset == auditLogs) {
					exportDoubt = doubt
				}
			default:
				if !slices.Contains(datasets, j.Dataset) {
					datasets = append(datasets, j.Dataset)
				}
				exported = exported || scope == scopeAccount && j.Dataset == auditLogs
			}
		}
	}
	add(account, scopeAccount, "")

	unread, unreadErr := 0, zones.listErr
	if zones.listErr != nil {
		unread = 1
	}
	for _, z := range zones.all {
		list, err := client.ListZoneLogpushJobs(ctx, z.ID)
		if err != nil {
			unread++
			unreadErr = err
			continue
		}
		add(list, scopeZone, z.ID)
	}

	out := &Logpush{}
	switch {
	case exported:
		out.AuditLogsExported = &exported
	case exportDoubt != nil:
		gaps.notCollected(exportDoubt, at+"/audit_logs_exported")
	default:
		out.AuditLogsExported = &exported
	}
	if audit {
		out.Inventory = rows
	}
	if unread > 0 {
		// The zones that went unread may hold jobs of their own.
		gaps.partial(at+"/datasets", unread, unreadErr)
		if audit {
			gaps.partial(at+"/job_count", unread, unreadErr)
			gaps.partial(at+"/inventory", unread, unreadErr)
		}
		return out
	}
	if audit {
		total := len(rows)
		out.JobCount = &total
	}
	if unsettledJobs > 0 {
		gaps.partial(at+"/datasets", unsettledJobs, jobDoubt)
		return out
	}
	slices.Sort(datasets)
	out.Datasets = datasets
	return out
}

// readBuckets reads the account's R2 buckets and each one's lock rules. A
// bucket is locked when it has an enabled lock rule, which keeps its objects
// from being deleted or overwritten for as long as the rule says. It returns
// the lock rollup and, at the audit level, the bucket inventory.
func readBuckets(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog) (*BucketLocks, *R2) {
	const locksAt, r2At = "/logging/bucket_locks", "/inventory/r2"
	audit := level.AtLeast(componentsdk.LevelAudit)
	list, err := client.ListBuckets(ctx)
	if err != nil {
		gaps.notCollected(err, locksAt)
		if audit {
			gaps.notCollected(err, r2At)
		}
		return nil, nil
	}

	rows := make([]Bucket, len(list.Items))
	var locked tally
	for i, b := range list.Items {
		rowAt := fmt.Sprintf("%s/buckets/%d", r2At, i)
		row := Bucket{Name: b.Name, CreatedOn: rfc3339(b.CreationDate)}
		if row.CreatedOn == nil && audit {
			gaps.notCollected(list.Missing("a bucket's creation_date"), rowAt+"/created_on")
		}
		v, count := bucketLocked(ctx, client, b.Name)
		locked.add(v)
		if v.known() {
			row.Locked, row.LockRuleCount = v.value(), &count
		} else if audit {
			gaps.notCollected(v.cause, rowAt+"/locked")
			gaps.notCollected(v.cause, rowAt+"/lock_rule_count")
		}
		rows[i] = row
	}

	total := len(rows)
	locks := &BucketLocks{BucketsPresent: total > 0}
	locks.LockedCount, locks.LockedPct = gaps.share(locked, total, componentsdk.RoundDown, audit, locksAt, "locked_count", "locked_pct")
	if !audit {
		return locks, nil
	}
	return locks, &R2{BucketCount: &total, Buckets: rows}
}

// bucketLocked reads a bucket's lock rules, and says whether any is enabled
// and how many are.
func bucketLocked(ctx context.Context, client *cloudflare.Client, bucket string) (verdict, int) {
	lock, err := client.GetBucketLock(ctx, bucket)
	if err != nil {
		return unsettled(err), 0
	}
	if lock.Rules == nil {
		return unsettled(lock.Missing("rules")), 0
	}
	count := 0
	for _, rule := range lock.Rules {
		if rule.Enabled == nil {
			return unsettled(lock.Missing("a rule's enabled")), 0
		}
		if *rule.Enabled {
			count++
		}
	}
	return settled(count > 0), count
}

// destinationKinds names where a policy sends its alerts. A mechanism the
// collector does not recognize leaves them unsettled, since Cloudflare can
// add one later.
func destinationKinds(list *cloudflare.NotificationPolicies, p cloudflare.NotificationPolicy) ([]string, error) {
	if p.Mechanisms == nil {
		return nil, list.Missing("a policy's mechanisms")
	}
	kinds := []string{}
	for key, targets := range p.Mechanisms {
		if len(targets) == 0 {
			continue
		}
		kind, ok := mechanismKinds[key]
		if !ok {
			return nil, list.Unread("a notification mechanism the collector does not recognize")
		}
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds, nil
}

// readNotifications reads the account's notification policies: which kinds
// of alert the enabled ones route, and where to.
func readNotifications(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog) *Notifications {
	const at = "/logging/notifications"
	audit := level.AtLeast(componentsdk.LevelAudit)
	internal := level.AtLeast(componentsdk.LevelInternal)
	list, err := client.ListNotificationPolicies(ctx)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}

	rows := make([]NotificationPolicy, len(list.Items))
	alertTypes, routed := []string{}, []string{}
	var unsettledPolicies int
	var doubt error
	for i, p := range list.Items {
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
		row := NotificationPolicy{ID: p.ID, Name: p.Name, Enabled: p.Enabled}
		var policyDoubt error
		if p.AlertType == "" {
			policyDoubt = list.Missing("a policy's alert_type")
			if audit {
				gaps.notCollected(policyDoubt, rowAt+"/alert_type")
			}
		} else {
			row.AlertType = &p.AlertType
		}
		kinds, err := destinationKinds(list, p)
		if err != nil {
			policyDoubt = err
			if audit {
				gaps.notCollected(err, rowAt+"/destination_kinds")
			}
		}
		row.DestinationKinds = kinds
		if p.Enabled == nil {
			policyDoubt = list.Missing("a policy's enabled")
			if audit {
				gaps.notCollected(policyDoubt, rowAt+"/enabled")
			}
		}
		if internal {
			row.Emails = targets(list, gaps, p.Mechanisms["email"], func(t cloudflare.NotificationTarget) string { return t.ID }, "an email destination's id", rowAt+"/emails")
			row.Webhooks = targets(list, gaps, p.Mechanisms["webhooks"], func(t cloudflare.NotificationTarget) string { return t.Name }, "a webhook destination's name", rowAt+"/webhooks")
		}
		rows[i] = row

		switch {
		case p.Enabled != nil && !*p.Enabled:
			// A policy that is switched off routes nothing.
		case policyDoubt != nil:
			unsettledPolicies++
			doubt = policyDoubt
		case len(kinds) > 0:
			if !slices.Contains(alertTypes, p.AlertType) {
				alertTypes = append(alertTypes, p.AlertType)
			}
			for _, kind := range kinds {
				if !slices.Contains(routed, kind) {
					routed = append(routed, kind)
				}
			}
		}
	}

	out := &Notifications{}
	if audit {
		total := len(rows)
		out.PolicyCount = &total
		out.Inventory = rows
	}
	if unsettledPolicies > 0 {
		gaps.partial(at+"/alert_types", unsettledPolicies, doubt)
		gaps.partial(at+"/destination_kinds", unsettledPolicies, doubt)
		return out
	}
	slices.Sort(alertTypes)
	slices.Sort(routed)
	out.AlertTypes, out.DestinationKinds = alertTypes, routed
	return out
}

// targets names a policy's destinations of one kind, in order. One that
// lacks its name leaves the list out with a gap.
func targets(list *cloudflare.NotificationPolicies, gaps gapLog, from []cloudflare.NotificationTarget, name func(cloudflare.NotificationTarget) string, field, pointer string) []string {
	names := make([]string, len(from))
	for i, t := range from {
		if names[i] = name(t); names[i] == "" {
			gaps.notCollected(list.Missing(field), pointer)
			return nil
		}
	}
	slices.Sort(names)
	return names
}
