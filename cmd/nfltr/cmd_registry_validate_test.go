// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"sort"
	"strings"
)

// validateRegistry checks that command metadata is internally consistent.
// The registry is static, so TestValidateRegistry_Default checks it here
// rather than every nfltr process at init.
func validateRegistry(cmds []cmdDef) error {
	if len(cmds) == 0 {
		return fmt.Errorf("registry is empty")
	}

	allowedCategories := map[cmdCategory]struct{}{
		catTunnel:     {},
		catManagement: {},
		catOther:      {},
	}

	seen := make(map[string]struct{}, len(cmds))
	hasHelp := false
	hasVersion := false

	for _, cmd := range cmds {
		if strings.TrimSpace(cmd.Name) == "" {
			return fmt.Errorf("command with empty name")
		}
		if _, ok := seen[cmd.Name]; ok {
			return fmt.Errorf("duplicate command name %q", cmd.Name)
		}
		seen[cmd.Name] = struct{}{}

		if strings.TrimSpace(cmd.Desc) == "" {
			return fmt.Errorf("command %q has empty description", cmd.Name)
		}
		if _, ok := allowedCategories[cmd.Category]; !ok {
			return fmt.Errorf("command %q has invalid category %q", cmd.Name, cmd.Category)
		}
		switch cmd.Audience {
		case audiencePublic, audienceOperator, audienceHidden:
		default:
			return fmt.Errorf("command %q has invalid audience %q (public, operator or hidden)", cmd.Name, cmd.Audience)
		}
		for _, g := range cmd.Guides {
			if strings.TrimSpace(g.Title) == "" || !strings.HasPrefix(g.URL, "/docs/") {
				return fmt.Errorf("command %q has a guide link without a title or a /docs/ URL", cmd.Name)
			}
		}

		if err := validateSubCommands(cmd.Name, cmd.SubCommands); err != nil {
			return err
		}

		if cmd.HelpDoc != nil {
			help := cmd.HelpDoc()
			if strings.TrimSpace(help.UsageLine) == "" {
				return fmt.Errorf("command %q help doc has empty usage", cmd.Name)
			}
			if len(help.SubCommands) > 0 {
				if err := validateSubCommands(cmd.Name+" help", help.SubCommands); err != nil {
					return err
				}
				if err := validateSubCommandMatch(cmd.Name, cmd.SubCommands, help.SubCommands); err != nil {
					return err
				}
			}
		}

		for _, ex := range cmd.HelpExamples {
			if strings.TrimSpace(ex.Command) == "" {
				return fmt.Errorf("command %q has empty top-level help example", cmd.Name)
			}
		}

		if cmd.Name == "help" {
			hasHelp = true
		}
		if cmd.Name == "version" {
			hasVersion = true
		}
	}

	if !hasHelp || !hasVersion {
		return fmt.Errorf("registry missing required built-in commands help/version")
	}

	if err := validateHelpExampleGroups(cmds); err != nil {
		return err
	}

	return nil
}

func validateSubCommands(owner string, subs []subCmd) error {
	seen := map[string]struct{}{}
	for _, sub := range subs {
		if strings.TrimSpace(sub.Name) == "" {
			return fmt.Errorf("%s has subcommand with empty name", owner)
		}
		if _, ok := seen[sub.Name]; ok {
			return fmt.Errorf("%s has duplicate subcommand %q", owner, sub.Name)
		}
		seen[sub.Name] = struct{}{}
		for _, alias := range sub.Aliases {
			if strings.TrimSpace(alias) == "" {
				return fmt.Errorf("%s subcommand %q has empty alias", owner, sub.Name)
			}
			if alias == sub.Name {
				return fmt.Errorf("%s subcommand %q alias duplicates name", owner, sub.Name)
			}
			if _, ok := seen[alias]; ok {
				return fmt.Errorf("%s alias %q conflicts with existing subcommand/alias", owner, alias)
			}
			seen[alias] = struct{}{}
		}
	}
	return nil
}

func validateSubCommandMatch(name string, fromCmd, fromHelp []subCmd) error {
	if len(fromCmd) == 0 {
		return nil
	}
	cmdNames := make([]string, 0, len(fromCmd))
	helpNames := make([]string, 0, len(fromHelp))
	for _, s := range fromCmd {
		cmdNames = append(cmdNames, s.Name)
	}
	for _, s := range fromHelp {
		helpNames = append(helpNames, s.Name)
	}
	sort.Strings(cmdNames)
	sort.Strings(helpNames)
	if strings.Join(cmdNames, ",") != strings.Join(helpNames, ",") {
		return fmt.Errorf("command %q help subcommands mismatch command subcommands", name)
	}
	return nil
}

func validateHelpExampleGroups(cmds []cmdDef) error {
	registered := map[string]struct{}{}
	for _, cmd := range cmds {
		registered[cmd.Name] = struct{}{}
	}
	declared := map[string]struct{}{}
	for _, group := range helpExampleGroups() {
		for _, name := range group.Commands {
			if _, ok := registered[name]; !ok {
				return fmt.Errorf("help example group %q names unregistered command %q", group.Title, name)
			}
			declared[name] = struct{}{}
		}
	}
	for _, cmd := range cmds {
		if len(cmd.HelpExamples) == 0 {
			continue
		}
		if _, ok := declared[cmd.Name]; !ok {
			return fmt.Errorf("command %q has top-level help examples but is missing from helpExampleGroups", cmd.Name)
		}
	}
	return nil
}
