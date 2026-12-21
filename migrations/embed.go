// Package migrations embeds ccproxy's SQL schema so the server applies it at
// startup from the binary itself.
package migrations

import "embed"

// FS holds every numbered migration; lexical filename order is version order.
//
//go:embed *.sql
var FS embed.FS

// LockName names the cluster-wide advisory lock replicas hold while migrating.
// Every replica must agree on it, so it must never change.
const LockName = "ccproxy-migrations"
