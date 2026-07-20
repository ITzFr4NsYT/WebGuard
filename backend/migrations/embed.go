package migrations

import "embed"

// Files contains the versioned database migrations shipped with the application.
//
//go:embed *.sql
var Files embed.FS
