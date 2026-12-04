package collector

import (
	"context"
	"fmt"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// zoneSet is the zones the rest of the run reads one by one. active holds
// the zones Cloudflare serves, and all holds every zone listed. listErr is
// why the zones could not be listed, if they could not. unsettled counts the
// zones whose status the list lacks, which Cloudflare may serve too, and
// doubt says so.
type zoneSet struct {
	all, active []cloudflare.Zone
	listErr     error
	unsettled   int
	doubt       error
}

// readDNS reads the DNS records of each zone Cloudflare serves. A record
// Cloudflare can proxy is proxied when requests for it go through
// Cloudflare, and otherwise resolves straight to the origin.
func readDNS(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, zones zoneSet) *DNS {
	const at = "/inventory/dns"
	if zones.listErr != nil {
		gaps.notCollected(zones.listErr, at)
		return nil
	}
	audit := level.AtLeast(componentsdk.LevelAudit)
	internal := level.AtLeast(componentsdk.LevelInternal)

	rows := []DNSRecord{}
	var proxiable, proxied tally
	unread, unreadErr := zones.unsettled, zones.doubt
	for _, z := range zones.active {
		list, err := client.ListDNSRecords(ctx, z.ID)
		if err != nil {
			unread++
			unreadErr = err
			continue
		}
		for _, r := range list.Items {
			rowAt := fmt.Sprintf("%s/records/%d", at, len(rows))
			row := DNSRecord{ZoneID: z.ID, Name: r.Name, Type: r.Type, Proxiable: r.Proxiable, Proxied: r.Proxied}
			if internal {
				row.Content = r.Content
			}
			switch {
			case r.Proxiable == nil:
				doubt := list.Missing("a record's proxiable")
				proxiable.add(unsettled(doubt))
				if audit {
					gaps.notCollected(doubt, rowAt+"/proxiable")
				}
			case !*r.Proxiable:
				proxiable.add(settled(false))
			case r.Proxied == nil:
				proxiable.add(settled(true))
				proxied.add(unsettled(list.Missing("a record's proxied")))
			default:
				proxiable.add(settled(true))
				proxied.add(settled(*r.Proxied))
			}
			if r.Proxied == nil && audit {
				gaps.notCollected(list.Missing("a record's proxied"), rowAt+"/proxied")
			}
			rows = append(rows, row)
		}
	}

	out := &DNS{}
	if audit {
		out.Records = rows
	}
	if unread > 0 {
		// A zone that went unread may hold records of its own.
		names := []string{"proxied_pct"}
		if audit {
			names = append(names, "record_count", "proxiable_count", "proxied_count", "records")
		}
		for _, name := range names {
			gaps.partial(at+"/"+name, unread, unreadErr)
		}
		proxiable.unknown += unread
		proxiable.doubt = unreadErr
		out.ProxiablePresent = gaps.present(proxiable, at+"/proxiable_present")
		return out
	}
	if audit {
		total := len(rows)
		out.RecordCount = &total
	}
	out.ProxiablePresent = gaps.present(proxiable, at+"/proxiable_present")
	if proxiable.unknown > 0 {
		gaps.partial(at+"/proxied_pct", proxiable.unknown, proxiable.doubt)
		if audit {
			gaps.partial(at+"/proxiable_count", proxiable.unknown, proxiable.doubt)
			gaps.partial(at+"/proxied_count", proxiable.unknown, proxiable.doubt)
		}
		return out
	}
	count := proxiable.yes
	if audit {
		out.ProxiableCount = &count
	}
	out.ProxiedCount, out.ProxiedPct = gaps.share(proxied, count, componentsdk.RoundDown, audit, at, "proxied_count", "proxied_pct")
	return out
}

// readWorkers lists the account's Workers scripts.
func readWorkers(ctx context.Context, client *cloudflare.Client, gaps gapLog, granted grants) *Workers {
	const at = "/inventory/workers"
	list, err := client.ListWorkersScripts(ctx)
	if err == nil && len(list.Items) == 0 {
		// Cloudflare answers a token without the group with an empty list,
		// so an empty one counts as none only from a token seen to hold it.
		err = granted.withheld(cloudflare.PermissionWorkersScriptsRead, "Workers scripts")
	}
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}
	rows := make([]WorkerScript, len(list.Items))
	for i, s := range list.Items {
		rowAt := fmt.Sprintf("%s/scripts/%d", at, i)
		// Cloudflare sends null for a script with no tags.
		row := WorkerScript{Name: s.ID, CreatedOn: rfc3339(s.CreatedOn), ModifiedOn: rfc3339(s.ModifiedOn), Tags: append([]string{}, s.Tags...)}
		if row.CreatedOn == nil {
			gaps.notCollected(list.Missing("a script's created_on"), rowAt+"/created_on")
		}
		if row.ModifiedOn == nil {
			gaps.notCollected(list.Missing("a script's modified_on"), rowAt+"/modified_on")
		}
		rows[i] = row
	}
	total := len(rows)
	return &Workers{ScriptCount: &total, Scripts: rows}
}

// readKV lists the account's Workers KV namespaces.
func readKV(ctx context.Context, client *cloudflare.Client, gaps gapLog) *KV {
	list, err := client.ListKVNamespaces(ctx)
	if err != nil {
		gaps.notCollected(err, "/inventory/kv")
		return nil
	}
	rows := make([]KVNamespace, len(list.Items))
	for i, n := range list.Items {
		rows[i] = KVNamespace{ID: n.ID, Title: n.Title}
	}
	total := len(rows)
	return &KV{NamespaceCount: &total, Namespaces: rows}
}

// readD1 lists the account's D1 databases.
func readD1(ctx context.Context, client *cloudflare.Client, gaps gapLog) *D1 {
	const at = "/inventory/d1"
	list, err := client.ListD1Databases(ctx)
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}
	rows := make([]D1Database, len(list.Items))
	for i, db := range list.Items {
		row := D1Database{ID: db.UUID, Name: db.Name, CreatedAt: rfc3339(db.CreatedAt)}
		if row.CreatedAt == nil {
			gaps.notCollected(list.Missing("a database's created_at"), fmt.Sprintf("%s/databases/%d/created_at", at, i))
		}
		rows[i] = row
	}
	total := len(rows)
	return &D1{DatabaseCount: &total, Databases: rows}
}
