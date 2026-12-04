package collector

import (
	"errors"
	"fmt"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// grants is what the collector knows of the permission groups its own token
// holds. Cloudflare answers some lists short or empty, with no error, for a
// token that lacks their group, so an answer alone cannot tell none from not
// shown. The collector can see its own groups in one place: the account's
// token list, when the account owns the token. groups is nil when they are
// not known, and doubt says why.
type grants struct {
	from   *cloudflare.AccountTokens
	groups map[string]bool
	doubt  error
}

// errUserOwned is why the groups of a token a user owns are not known: no
// call the collector makes lists that token.
var errUserOwned = componentsdk.CodeError(componentsdk.CodePermissionDenied,
	errors.New("the token belongs to a user, so the collector cannot see which permission groups it holds: sign in with a token the account owns that holds Account API Tokens Read"))

// ownGrants finds the collector's token in the account's token list. The
// groups are not known for a token a user owns, for a list that could not be
// read or does not hold the token, or for an entry whose policies the
// collector cannot read in full.
func ownGrants(token *cloudflare.Token, tokens *cloudflare.AccountTokens, err error) grants {
	if !token.AccountOwned {
		return grants{doubt: errUserOwned}
	}
	if err != nil {
		return grants{doubt: err}
	}
	for _, listed := range tokens.Items {
		if listed.ID != token.ID {
			continue
		}
		unreadable := grants{doubt: tokens.Missing("the permission groups of the collector's own token")}
		if len(listed.Policies) == 0 {
			return unreadable
		}
		groups := map[string]bool{}
		for _, policy := range listed.Policies {
			if policy.Effect != "allow" || len(policy.PermissionGroups) == 0 {
				return unreadable
			}
			for _, group := range policy.PermissionGroups {
				if group.Name == "" {
					return unreadable
				}
				groups[group.Name] = true
			}
		}
		return grants{from: tokens, groups: groups}
	}
	return grants{doubt: tokens.Missing("the collector's own token")}
}

// withheld says why a list that group fills cannot be taken as whole: the
// token is seen to lack the group, or its groups are not known. It returns
// nil when the token is seen to hold the group. what is what Cloudflare
// leaves out of the answer.
func (g grants) withheld(group, what string) error {
	if g.groups == nil {
		return fmt.Errorf("whether the token holds %s is not known, and without it Cloudflare leaves %s out of its answer and does not say so: %w", group, what, g.doubt)
	}
	if !g.groups[group] {
		return g.from.Lacking(group, what)
	}
	return nil
}
