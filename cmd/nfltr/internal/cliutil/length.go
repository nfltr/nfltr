// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"errors"
	"flag"
	"strconv"
	"time"

	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
)

// ErrLength is why a text is no length of time, with the ones that are.
var ErrLength = errors.New("a length of time is a number and its unit: 90m, 24h, 2d or 1w (1d12h is both)")

var daysWeeks = lazyregexp.New(`([0-9]+(?:\.[0-9]+)?)([dw])`)

// Length is time.ParseDuration that knows days and weeks too: 2d is 48h, 1w
// is 168h, by the clock and not the calendar.
func Length(s string) (time.Duration, error) {
	d, err := time.ParseDuration(daysWeeks.ReplaceAllStringFunc(s, func(part string) string {
		n, _ := strconv.ParseFloat(part[:len(part)-1], 64)
		hours := 24.0
		if part[len(part)-1] == 'w' {
			hours = 7 * 24
		}
		return strconv.FormatFloat(n*hours, 'f', -1, 64) + "h"
	}))
	if err != nil {
		return 0, ErrLength
	}
	return d, nil
}

// lengthValue is a duration flag's value while its command line is parsed:
// what Length takes, given to the flag as the hours it knows.
type lengthValue struct{ flag.Value }

func (v lengthValue) Set(s string) error {
	d, err := Length(s)
	if err != nil {
		return err
	}
	return v.Value.Set(d.String())
}

// takeLengths makes every duration flag of fs take what Length does, until
// the returned func gives the flags their own values back (the help prints
// a flag by its value's type).
func takeLengths(fs *flag.FlagSet) (restore func()) {
	var held []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) {
		if g, ok := f.Value.(flag.Getter); ok {
			if _, ok := g.Get().(time.Duration); ok {
				f.Value = lengthValue{f.Value}
				held = append(held, f)
			}
		}
	})
	return func() {
		for _, f := range held {
			f.Value = f.Value.(lengthValue).Value
		}
	}
}
