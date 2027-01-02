// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"errors"
	"os"
)

func appendOnly(*os.File) error { return errors.ErrUnsupported } // no service there (Plan)
