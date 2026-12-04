package collector

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

// accessGroups builds a group list from each group's include rules, written
// as "kind" for a rule of that kind and "group:<id>" for one that names
// another group.
func accessGroups(rules map[string][]string) *cloudflare.AccessGroups {
	list := &cloudflare.AccessGroups{}
	for _, id := range []string{"a", "b", "c", "d"} {
		names, ok := rules[id]
		if !ok {
			continue
		}
		group := cloudflare.AccessGroup{ID: id, Name: id, Require: []cloudflare.AccessRule{}, Exclude: []cloudflare.AccessRule{}}
		for _, name := range names {
			var kind, ref string
			if n, _ := fmt.Sscanf(name, "group:%s", &ref); n == 1 {
				group.Include = append(group.Include, cloudflare.AccessRule{"group": json.RawMessage(fmt.Sprintf(`{"id":%q}`, ref))})
				continue
			}
			kind = name
			group.Include = append(group.Include, cloudflare.AccessRule{kind: json.RawMessage(`{}`)})
		}
		list.Items = append(list.Items, group)
	}
	return list
}

// The answer for a group is kept once it is worked out. It has to be the
// same whichever group is asked first, and a group reached twice, or a loop
// of groups that name each other, must not change it.
func TestNestedGroupsAnswerTheSameInAnyOrder(t *testing.T) {
	type want struct{ known, yes bool }
	cases := map[string]struct {
		rules map[string][]string
		want  map[string]want
	}{
		"a chain to a group at an identity provider": {
			rules: map[string][]string{"a": {"email", "group:b"}, "b": {"email", "group:c"}, "c": {"okta"}},
			want:  map[string]want{"a": {true, true}, "b": {true, true}, "c": {true, true}},
		},
		"a chain of listed emails": {
			rules: map[string][]string{"a": {"email", "group:b"}, "b": {"email"}},
			want:  map[string]want{"a": {true, false}, "b": {true, false}},
		},
		"two groups that name each other": {
			rules: map[string][]string{"a": {"email", "group:b"}, "b": {"email", "group:a"}},
			want:  map[string]want{"a": {true, false}, "b": {true, false}},
		},
		"a loop with a group at an identity provider in it": {
			rules: map[string][]string{"a": {"email", "group:b"}, "b": {"group:c"}, "c": {"group:a", "saml"}},
			want:  map[string]want{"a": {true, true}, "b": {true, true}, "c": {true, true}},
		},
		"one group reached two ways, which holds a rule the collector does not know": {
			rules: map[string][]string{"a": {"group:b", "group:c"}, "b": {"email", "group:d"}, "c": {"email", "group:d"}, "d": {"a_new_kind"}},
			want:  map[string]want{"a": {false, false}, "b": {false, false}, "c": {false, false}, "d": {false, false}},
		},
		"a loop beside a rule the collector does not know": {
			rules: map[string][]string{"a": {"email", "group:b"}, "b": {"group:a", "group:c"}, "c": {"a_new_kind"}},
			want:  map[string]want{"a": {false, false}, "b": {false, false}, "c": {false, false}},
		},
	}
	orders := [][]string{{"a", "b", "c", "d"}, {"d", "c", "b", "a"}, {"b", "a", "d", "c"}, {"c", "a", "b", "d"}}
	for name, tc := range cases {
		for _, order := range orders {
			list := accessGroups(tc.rules)
			index := newGroupIndex(list, nil)
			byID := map[string]cloudflare.AccessGroup{}
			for _, g := range list.Items {
				byID[g.ID] = g
			}
			// Ask twice in each order, so the second pass reads only kept answers.
			for pass := range 2 {
				for _, id := range order {
					w, ok := tc.want[id]
					if !ok {
						continue
					}
					got := index.ofGroup(byID[id])
					if got.known() != w.known || (w.known && got.yes != w.yes) {
						t.Errorf("%s, asked in order %v, pass %d: group %s is known=%v yes=%v, want known=%v yes=%v", name, order, pass+1, id, got.known(), got.yes, w.known, w.yes)
					}
				}
			}
		}
	}
}

// A list that lacks its groups' IDs still gets each group's own answer, since
// an answer kept by ID would otherwise be handed to every group.
func TestGroupsWithNoIDAreNotMixedUp(t *testing.T) {
	list := accessGroups(map[string][]string{"a": {"okta"}, "b": {"email"}})
	for i := range list.Items {
		list.Items[i].ID = ""
	}
	index := newGroupIndex(list, nil)
	for i, want := range []bool{true, false} {
		if got := index.ofGroup(list.Items[i]); !got.known() || got.yes != want {
			t.Errorf("group %d is known=%v yes=%v, want known and %v", i, got.known(), got.yes, want)
		}
	}
}
