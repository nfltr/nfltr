// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The organisation in one file (web/docs/guides/organisations.md): its
// format, read strictly. Nothing here reaches the organisation: the plan of
// a file against it is orgfileplan.go's, the commands are orgfilecmd.go's.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// orgFileKind is the file's first line, which nfltr.yaml, the file of one
// machine, has not: the format and its version.
const (
	orgFileFormat = "nfltr-organisation-v"
	orgFileKind   = orgFileFormat + "1"
)

type orgFile struct {
	Kind         string            `yaml:"kind"`
	Organisation string            `yaml:"organisation"`
	Limit        int               `yaml:"machines_per_member"`
	People       []orgFilePerson   `yaml:"people"`
	Machines     []orgFileMachine  `yaml:"machines"`
	Rules        []orgFileRule     `yaml:"rules"`
	Approvers    []orgFileApprover `yaml:"approvers"`
}

// orgFilePerson: Groups are those of the person's machines, but for the
// machines the file lists; none: not said.
type orgFilePerson struct {
	Email  string   `yaml:"email"`
	Role   string   `yaml:"role"`
	Groups []string `yaml:"groups,omitempty"`
}

type orgFileMachine struct {
	Name   string   `yaml:"name"`
	Groups []string `yaml:"groups"`
}

// orgFileRule is an orgid.Rule, Use its Where/Service.
type orgFileRule struct {
	Who     string `yaml:"who"`
	Use     string `yaml:"use"`
	PassOn  int    `yaml:"pass_on,omitempty"`
	Outside bool   `yaml:"outside,omitempty"`
	line    int
}

func (r orgFileRule) rule() orgid.Rule {
	where, service, _ := strings.Cut(r.Use, "/")
	return orgid.Rule{Who: r.Who, Where: where, Service: service, Pass: r.PassOn, Outside: r.Outside}
}

type orgFileApprover struct {
	Use    string   `yaml:"use"`
	People []string `yaml:"people"`
	line   int
}

func (a orgFileApprover) approver() orgid.Approver {
	where, service, _ := strings.Cut(a.Use, "/")
	return orgid.Approver{Where: where, Service: service, People: a.People}
}

// yaml is f as export writes it.
func (f orgFile) yaml() ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	return b.Bytes(), enc.Close()
}

// at is a refusal of the file at n's line.
func at(n *yaml.Node, format string, a ...any) error {
	return fmt.Errorf("line %d: %s", n.Line, fmt.Sprintf(format, a...))
}

// readOrgFile reads a file, and refuses what it does not know: a line that is
// passed over would be a rule that nobody has.
func readOrgFile(data []byte) (orgFile, error) {
	var f orgFile
	var doc, more yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return f, errors.New("the file is empty: nfltr org export writes one")
	} else if err != nil {
		return f, err
	}
	if err := dec.Decode(&more); err == nil {
		return f, at(&more, "a second document: an organisation is one")
	} else if !errors.Is(err, io.EOF) {
		return f, err
	}
	root := doc.Content[0]
	if root.Kind == yaml.MappingNode { // the kind first: another version may have other fields
		if err := checkKind(root); err != nil {
			return f, err
		}
	}
	m, err := fieldsOf(root, "the file", "kind", "organisation", "machines_per_member", "people", "machines", "rules", "approvers")
	if err != nil {
		return f, err
	}
	for _, k := range []string{"organisation", "machines_per_member", "people", "machines", "rules", "approvers"} {
		if m[k] == nil {
			return f, at(root, "%s is missing: every section is written, an empty one as [], and no limit of machines as 0", k)
		}
	}
	f.Kind = orgFileKind
	if f.Organisation, err = text(m["organisation"], "organisation"); err != nil {
		return f, err
	}
	if f.Limit, err = number(m["machines_per_member"], "machines_per_member"); err != nil {
		return f, err
	}
	if err := each(m["people"], "people", func(n *yaml.Node) (string, error) {
		p, err := readPerson(n)
		f.People = append(f.People, p)
		return p.Email, err
	}); err != nil {
		return f, err
	}
	if err := each(m["machines"], "machines", func(n *yaml.Node) (string, error) {
		x, err := readFileMachine(n)
		f.Machines = append(f.Machines, x)
		return x.Name, err
	}); err != nil {
		return f, err
	}
	if err := each(m["rules"], "rules", func(n *yaml.Node) (string, error) {
		r, err := readRule(n)
		f.Rules = append(f.Rules, r)
		return "the rule for " + r.Who + " and " + r.Use, err
	}); err != nil {
		return f, err
	}
	if err := each(m["approvers"], "approvers", func(n *yaml.Node) (string, error) {
		a, err := readApprover(n)
		f.Approvers = append(f.Approvers, a)
		return a.Use, err
	}); err != nil {
		return f, err
	}
	return f, nil
}

func checkKind(root *yaml.Node) error {
	for i := 0; i < len(root.Content); i += 2 {
		if k, v := root.Content[i], root.Content[i+1]; k.Value == "kind" {
			if v.Value == orgFileKind {
				return nil
			}
			if n, ok := strings.CutPrefix(v.Value, orgFileFormat); ok {
				if ver, err := strconv.Atoi(n); err == nil && ver > 1 {
					return at(v, "kind %s is newer than this nfltr reads (%s): update it with nfltr update", v.Value, orgFileKind)
				}
			}
			return at(v, "kind %q is not an organisation's file: want kind: %s", v.Value, orgFileKind)
		}
	}
	return at(root, "no kind: an organisation's file has the line kind: %s (a machine's nfltr.yaml has none, and nfltr up reads it)", orgFileKind)
}

// fieldsOf is mapping n's values by field, each one of known and once.
func fieldsOf(n *yaml.Node, what string, known ...string) (map[string]*yaml.Node, error) {
	if n.Kind != yaml.MappingNode {
		return nil, at(n, "%s wants fields: %s", what, strings.Join(known, ", "))
	}
	m := map[string]*yaml.Node{}
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if !slices.Contains(known, k.Value) {
			return nil, at(k, "unknown field %q in %s: it has %s", k.Value, what, strings.Join(known, ", "))
		}
		if m[k.Value] != nil {
			return nil, at(k, "%s is there twice in %s", k.Value, what)
		}
		m[k.Value] = n.Content[i+1]
	}
	return m, nil
}

// need is fieldsOf with the fields that must be there.
func need(n *yaml.Node, what string, must []string, may ...string) (map[string]*yaml.Node, error) {
	m, err := fieldsOf(n, what, append(slices.Clone(must), may...)...)
	if err != nil {
		return nil, err
	}
	for _, k := range must {
		if m[k] == nil {
			return nil, at(n, "%s has no %s", what, k)
		}
	}
	return m, nil
}

func text(n *yaml.Node, field string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" || n.Value == "" {
		return "", at(n, "%s takes one value", field)
	}
	return n.Value, nil
}

func number(n *yaml.Node, field string) (int, error) {
	v, err := strconv.Atoi(n.Value)
	if n.Kind != yaml.ScalarNode || err != nil || v < 0 {
		return 0, at(n, "%s wants a number, 0 or more", field)
	}
	return v, nil
}

// each reads list n's items with read, which names each: none twice.
func each(n *yaml.Node, field string, read func(*yaml.Node) (string, error)) error {
	if n.Kind != yaml.SequenceNode {
		return at(n, "%s is a list, for one too: each item on a line of its own that starts with -, or [] for none", field)
	}
	seen := map[string]bool{}
	for _, item := range n.Content {
		name, err := read(item)
		if err != nil {
			return err
		}
		if seen[name] {
			return at(item, "%s is there twice under %s", name, field)
		}
		seen[name] = true
	}
	return nil
}

// names is the list of field, never an empty one: that says neither all nor
// none of them.
func names(n *yaml.Node, field string) ([]string, error) {
	var out []string
	err := each(n, field, func(item *yaml.Node) (string, error) {
		s, err := text(item, field)
		out = append(out, s)
		return s, err
	})
	if err == nil && len(out) == 0 {
		err = at(n, "%s is an empty list, which says neither all nor none: name them, or take the entry out", field)
	}
	return out, err
}

func readPerson(n *yaml.Node) (p orgFilePerson, err error) {
	m, err := need(n, "a person", []string{"email", "role"}, "groups")
	if err != nil {
		return p, err
	}
	if p.Email, err = text(m["email"], "email"); err != nil {
		return p, err
	}
	p.Email = strings.ToLower(p.Email)
	if !strings.Contains(p.Email, "@") || !plainName(orgid.KindPerson, p.Email) {
		return p, at(m["email"], "email %q is no address", p.Email)
	}
	if p.Role, err = text(m["role"], "role"); err != nil {
		return p, err
	}
	if p.Role != orgpki.RoleAdmin && p.Role != orgpki.RoleMember {
		return p, at(m["role"], "role %q: want admin or member (the owner is who holds the root, and is not in the file)", p.Role)
	}
	if m["groups"] != nil {
		p.Groups, err = groupNames(m["groups"])
	}
	return p, err
}

func readFileMachine(n *yaml.Node) (x orgFileMachine, err error) {
	m, err := need(n, "a machine", []string{"name", "groups"})
	if err != nil {
		return x, err
	}
	if x.Name, err = text(m["name"], "name"); err != nil {
		return x, err
	}
	if !plainName(orgid.KindMachine, x.Name) {
		return x, at(m["name"], "name %q is no machine's name", x.Name)
	}
	x.Groups, err = groupNames(m["groups"])
	return x, err
}

func groupNames(n *yaml.Node) ([]string, error) {
	gs, err := names(n, "groups")
	if err != nil {
		return nil, err
	}
	for i, g := range gs {
		if !plainName(orgid.KindGroup, g) {
			return nil, at(n.Content[i], "%q is no group's name (here it is written without group:)", g)
		}
	}
	return gs, nil
}

// plainName: name could stand in a rule as one of kind.
func plainName(kind, name string) bool {
	return validRules(orgid.Rule{Who: kind + ":" + name, Where: "group:x", Service: "x"}) == nil
}

// validRules is why the root would not sign r.
func validRules(r orgid.Rule) error {
	return orgid.Policy{OrgID: "o", Number: 1, Rules: []orgid.Rule{r}}.Valid()
}

func readRule(n *yaml.Node) (r orgFileRule, err error) {
	m, err := need(n, "a rule", []string{"who", "use"}, "pass_on", "outside")
	if err != nil {
		return r, err
	}
	r.line = n.Line
	if r.Who, err = text(m["who"], "who"); err != nil {
		return r, err
	}
	if r.Use, err = text(m["use"], "use"); err != nil {
		return r, err
	}
	if m["pass_on"] != nil {
		if r.PassOn, err = number(m["pass_on"], "pass_on"); err != nil {
			return r, err
		}
	}
	if o := m["outside"]; o != nil {
		if o.Kind != yaml.ScalarNode || o.Value != "true" && o.Value != "false" {
			return r, at(o, "outside wants true or false")
		}
		r.Outside = o.Value == "true"
	}
	if err := validRules(r.rule()); err != nil {
		return r, at(n, "%v (who: group:NAME, machine:NAME or person:EMAIL; use: group:NAME/SERVICE or machine:NAME/SERVICE, * for every service)", err)
	}
	return r, nil
}

func readApprover(n *yaml.Node) (a orgFileApprover, err error) {
	m, err := need(n, "an approvers entry", []string{"use", "people"})
	if err != nil {
		return a, err
	}
	a.line = n.Line
	if a.Use, err = text(m["use"], "use"); err != nil {
		return a, err
	}
	if a.People, err = names(m["people"], "people"); err != nil {
		return a, err
	}
	if err := (orgid.Policy{OrgID: "o", Number: 1, Approvers: []orgid.Approver{a.approver()}}).Valid(); err != nil {
		return a, at(n, "%v (use: group:NAME/SERVICE or machine:NAME/SERVICE, one service; people: addresses)", err)
	}
	return a, nil
}

// strangers names the addresses that rules and approvers name and people
// does not: right for the owner, and for a person who comes later, a typing
// mistake otherwise.
func (f orgFile) strangers() []string {
	var out []string
	say := func(line int, email string) {
		if !slices.ContainsFunc(f.People, func(p orgFilePerson) bool { return p.Email == email }) {
			out = append(out, fmt.Sprintf("line %d names %s, who is not under people: check the address", line, email))
		}
	}
	for _, r := range f.Rules {
		if email, ok := strings.CutPrefix(r.Who, orgid.KindPerson+":"); ok {
			say(r.line, email)
		}
	}
	for _, a := range f.Approvers {
		for _, email := range a.People {
			say(a.line, email)
		}
	}
	return out
}
