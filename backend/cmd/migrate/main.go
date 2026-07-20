package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/webguard-auditor/webguard-auditor/backend/internal/config"
	"github.com/webguard-auditor/webguard-auditor/backend/internal/database"
)

const migrationTimeout = 2 * time.Minute

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) != 2 || (os.Args[1] != string(database.MigrateUp) && os.Args[1] != string(database.MigrateDown)) {
		logger.Error("usage: webguard-migrate <up|down>")
		os.Exit(2)
	}

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration rejected")
		os.Exit(1)
	}

	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, migrationTimeout)
	defer cancel()

	direction := database.MigrationDirection(os.Args[1])
	if err := database.Migrate(ctx, cfg.DatabaseURL, direction); err != nil {
		logger.Error("database migration failed", "direction", direction, "error", err.Error())
		os.Exit(1)
	}
	logger.Info("database migration completed", "direction", direction)
}
