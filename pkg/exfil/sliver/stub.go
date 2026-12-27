//go:build !sliver

// Package sliver provides exfiltration of findings to a Sliver C2 teamserver.
//
// The real implementation depends on github.com/bishopfox/sliver, which is
// licensed GPL-3.0-or-later. To keep the default pillager binaries free of
// GPL-licensed code (pillager itself is MIT), the Sliver exfiltrator is only
// compiled when the "sliver" build tag is set:
//
//	go build -tags sliver ./cmd/pillager
//
// Binaries built with the "sliver" tag embed GPL-3.0 code and must be
// distributed under the terms of the GPL-3.0. The default release binaries do
// not include it. This stub registers a placeholder so that selecting the
// "sliver" exfiltration type in a build without the tag fails with a clear
// message instead of an opaque "unsupported type" error.
package sliver

import (
	"fmt"

	"github.com/brittonhayes/pillager/pkg/exfil"
)

func init() {
	exfil.Register("sliver", func(cfg exfil.Config) (exfil.Exfiltrator, error) {
		return nil, fmt.Errorf("sliver exfiltration is not available in this build: " +
			"rebuild pillager with the 'sliver' build tag (go build -tags sliver ./cmd/pillager). " +
			"Note that sliver support links GPL-3.0-or-later code, so such binaries must be distributed under the GPL-3.0")
	})
}
