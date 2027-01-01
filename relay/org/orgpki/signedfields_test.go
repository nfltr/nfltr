// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// A signed body's reader ignores a field it does not know, so a field that
// restricts (an end, a condition, a narrower place) would leave an older
// member admitting what the new one refuses. Each such body's fields are
// listed in testdata/signed-fields.txt under its signing prefix; a field
// not there fails here, and the file says what to do. The member log and
// its checkpoints need no list: their readers refuse a field they do not
// know (orglog's DisallowUnknownFields).
func TestARestrictingFieldNeedsANewPrefix(t *testing.T) {
	t.Parallel()
	const file = "testdata/signed-fields.txt"
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			listed[line] = true
		}
	}
	for prefix, body := range map[string]any{
		orgid.PolicyPrefix: orgid.Policy{}, statusPrefix: Status{}, orgid.GrantActPrefix: GrantAct{}, orderPrefix: Order{}, peoplePrefix: PeopleAct{},
		orghosted.DelegationPrefix: orghosted.Delegation{}, orghosted.StampPrefix: orghosted.Stamp{}, "nfltr-org-redate-v1": orghosted.Redating{},
	} {
		name := strings.TrimSuffix(prefix, "\x00")
		signedFields(reflect.TypeOf(body), func(path string) {
			line := name + " " + strings.TrimPrefix(path, ".")
			if !listed[line] {
				t.Errorf("%q is a new field of a signed body: read the top of %s before you add it there", line, file)
			}
			delete(listed, line)
		})
	}
	for line := range listed {
		t.Errorf("%s lists %q, which no signed body has any more", file, line)
	}
}

// signedFields calls each with the path of every field JSON writes of t.
func signedFields(t reflect.Type, each func(path string)) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || reflect.PointerTo(t).Implements(reflect.TypeFor[json.Marshaler]()) { // a time.Time
		return
	}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || !f.IsExported() {
			continue
		}
		if name == "" && !f.Anonymous {
			name = f.Name
		}
		if name != "" {
			name = "." + name
			each(name)
		}
		signedFields(f.Type, func(path string) { each(name + path) })
	}
}
