// Package migrations embeds the versioned SQL schema migrations.
package migrations

import "embed"

// FS holds the golang-migrate compatible migration files.
//
//go:embed *.sql
var FS embed.FS
