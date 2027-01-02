// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package doccheck

import (
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// yamlFile checks a YAML data file (web/site/products.yaml): every `code:`
// value is a code block, unless a sibling `lang:` names a data fence, and
// every other string is text whose `nfltr ...` inline code is checked.
func (c *Checker) yamlFile(name, text string) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		c.fail(name, 0, "%v", err)
		return
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		switch n.Kind {
		case yaml.ScalarNode:
			c.claim(name, n.Line, n.Value)
			for _, m := range mdInline.FindAllStringSubmatch(n.Value, -1) {
				c.command(name, n.Line, m[1])
			}
		case yaml.MappingNode:
			lang := ""
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == "lang" {
					lang = n.Content[i+1].Value
				}
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Value != "code" || v.Kind != yaml.ScalarNode {
					walk(v)
					continue
				}
				if slices.Contains(docsDataFences, lang) {
					continue
				}
				line := v.Line
				if v.Style == yaml.LiteralStyle || v.Style == yaml.FoldedStyle { // the text starts on the next line
					line++
				}
				c.block(name, line, strings.TrimRight(v.Value, "\n"))
			}
		default:
			for _, ch := range n.Content {
				walk(ch)
			}
		}
	}
	walk(&doc)
}
