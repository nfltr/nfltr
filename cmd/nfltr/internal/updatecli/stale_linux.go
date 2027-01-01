// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"os"
	"strconv"
	"strings"
)

// procExe is pid's executable; a replaced one reads "<path> (deleted)".
func procExe(pid int) string {
	l, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(l, " (deleted)")
}
