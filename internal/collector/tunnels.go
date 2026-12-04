package collector

import (
	"context"
	"fmt"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// readTunnels reads the account's tunnels, and for each one Cloudflare
// holds the configuration of, its ingress rules. A tunnel configured on the
// origin machine has no rules to read, so its hostnames are in no count.
func readTunnels(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog, granted grants) *Tunnels {
	const at = "/zero_trust/tunnels"
	tunnels, err := client.ListTunnels(ctx)
	if err == nil && len(tunnels.Items) == 0 {
		// Cloudflare answers a token without the group with an empty list,
		// so an empty one counts as none only from a token seen to hold it.
		err = granted.withheld(cloudflare.PermissionTunnelRead, "tunnels")
	}
	if err != nil {
		gaps.notCollected(err, at)
		return nil
	}
	audit := level.AtLeast(componentsdk.LevelAudit)

	rows := make([]Tunnel, len(tunnels.Items))
	var remote, sourceUnknown, hostnames, required, unread int
	var sourceDoubt, configDoubt error
	for i, tun := range tunnels.Items {
		rowAt := fmt.Sprintf("%s/inventory/%d", at, i)
		row := Tunnel{ID: tun.ID, Name: tun.Name, Status: tun.Status, ConfigSource: tun.ConfigSrc}
		switch tun.ConfigSrc {
		case "local":
			managed := false
			row.RemotelyManaged = &managed
		case "cloudflare":
			managed := true
			row.RemotelyManaged = &managed
			remote++
		case "":
			sourceUnknown++
			sourceDoubt = tunnels.Missing("a tunnel's config_src")
		default:
			sourceUnknown++
			sourceDoubt = tunnels.Unread("a place a tunnel's configuration is held that the collector does not recognize")
		}
		if row.RemotelyManaged == nil {
			if audit {
				gaps.notCollected(sourceDoubt, rowAt+"/remotely_managed")
				gaps.notCollected(sourceDoubt, rowAt+"/ingress")
			}
			rows[i] = row
			continue
		}
		if !*row.RemotelyManaged {
			rows[i] = row
			continue
		}

		config, err := client.GetTunnelConfig(ctx, tun.ID)
		if err == nil && config.Config == nil {
			err = config.Missing("config")
		}
		if err == nil && config.Config.Ingress == nil {
			err = config.Missing("config.ingress")
		}
		if err != nil {
			unread++
			configDoubt = err
			if audit {
				gaps.notCollected(err, rowAt+"/ingress")
			}
			rows[i] = row
			continue
		}
		row.Ingress = []TunnelIngress{}
		for j, rule := range config.Config.Ingress {
			scheme, _, _ := strings.Cut(rule.Service, ":")
			ingress := TunnelIngress{ServiceScheme: scheme}
			if rule.Hostname != "" {
				hostname := rule.Hostname
				ingress.Hostname = &hostname
			}
			// A rule with no origin request block, or one with no Access
			// block in it, asks for no Access token.
			needs := false
			known := true
			if rule.OriginRequest != nil && rule.OriginRequest.Access != nil {
				if rule.OriginRequest.Access.Required == nil {
					known = false
				} else {
					needs = *rule.OriginRequest.Access.Required
				}
			}
			if known {
				ingress.AccessRequired = &needs
			}
			if rule.Hostname != "" {
				hostnames++
				switch {
				case !known:
					unread++
					configDoubt = config.Missing("an ingress rule's originRequest.access.required")
					if audit {
						gaps.notCollected(configDoubt, fmt.Sprintf("%s/ingress/%d/access_required", rowAt, j))
					}
				case needs:
					required++
				}
			} else if !known && audit {
				gaps.notCollected(config.Missing("an ingress rule's originRequest.access.required"), fmt.Sprintf("%s/ingress/%d/access_required", rowAt, j))
			}
			row.Ingress = append(row.Ingress, ingress)
		}
		rows[i] = row
	}

	total := len(rows)
	out := &Tunnels{TunnelsPresent: total > 0}
	if audit {
		out.TotalCount = &total
		out.Inventory = rows
	}
	yes, no := true, false

	if sourceUnknown > 0 {
		// A tunnel held in a place the collector cannot tell may or may not
		// have hostnames to count.
		for _, name := range []string{"remotely_managed_pct", "access_required_pct"} {
			gaps.partial(at+"/"+name, sourceUnknown, sourceDoubt)
		}
		if hostnames > 0 {
			out.HostnamesPresent = &yes
		} else {
			gaps.notCollected(sourceDoubt, at+"/hostnames_present")
		}
		if audit {
			for _, name := range []string{"remotely_managed_count", "hostname_count", "access_required_count"} {
				gaps.partial(at+"/"+name, sourceUnknown, sourceDoubt)
			}
		}
		return out
	}
	out.RemotelyManagedPct = componentsdk.Percent(remote, total, componentsdk.RoundDown)
	if audit {
		out.RemotelyManagedCount = &remote
	}

	if unread > 0 {
		gaps.partial(at+"/access_required_pct", unread, configDoubt)
		if hostnames > 0 {
			out.HostnamesPresent = &yes
		} else {
			gaps.notCollected(configDoubt, at+"/hostnames_present")
		}
		if audit {
			gaps.partial(at+"/hostname_count", unread, configDoubt)
			gaps.partial(at+"/access_required_count", unread, configDoubt)
		}
		return out
	}
	if hostnames > 0 {
		out.HostnamesPresent = &yes
	} else {
		out.HostnamesPresent = &no
	}
	out.AccessRequiredPct = componentsdk.Percent(required, hostnames, componentsdk.RoundDown)
	if audit {
		out.HostnameCount = &hostnames
		out.AccessRequiredCount = &required
	}
	return out
}

// readTargets reads the hosts registered as targets for infrastructure
// applications. Everything here is audit evidence, so a run below that
// level does not make the call.
func readTargets(ctx context.Context, level componentsdk.Level, client *cloudflare.Client, gaps gapLog) *InfrastructureTargets {
	if !level.AtLeast(componentsdk.LevelAudit) {
		return nil
	}
	targets, err := client.ListInfrastructureTargets(ctx)
	if err != nil {
		gaps.notCollected(err, "/zero_trust/infrastructure_targets")
		return nil
	}
	internal := level.AtLeast(componentsdk.LevelInternal)
	rows := make([]InfrastructureTarget, len(targets.Items))
	for i, target := range targets.Items {
		row := InfrastructureTarget{ID: target.ID, Hostname: target.Hostname}
		if internal {
			row.IPAddresses = []string{}
			if target.IP != nil && target.IP.IPv4 != nil && target.IP.IPv4.Addr != "" {
				row.IPAddresses = append(row.IPAddresses, target.IP.IPv4.Addr)
			}
			if target.IP != nil && target.IP.IPv6 != nil && target.IP.IPv6.Addr != "" {
				row.IPAddresses = append(row.IPAddresses, target.IP.IPv6.Addr)
			}
		}
		rows[i] = row
	}
	total := len(rows)
	return &InfrastructureTargets{TotalCount: &total, Inventory: rows}
}
