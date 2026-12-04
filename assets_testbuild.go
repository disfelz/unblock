//go:build !production && !dev

package main

import "embed"

// Plain go test and go vet can compile the bindings without a frontend build.
var assets embed.FS
