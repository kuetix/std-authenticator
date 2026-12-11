package modules

import (
	di "github.com/kuetix/container"
)

func init() {
	di.Boot()
}

// Enable wires this package's authenticator/* transitions (registered by
// this package's generated di.go init()). The package is self-contained -
// its own Redis client, no services/common or decision dependency - so
// there's nothing else to enable.
func Enable() {}
