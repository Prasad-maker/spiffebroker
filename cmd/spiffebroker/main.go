// Command spiffebroker runs the SpiffeBroker processes from one binary, so
// the production image ships a single executable:
//
//	spiffebroker serve                                 the broker (API and admin ports)
//	spiffebroker migrate [up | down N | version | force V]
//	spiffebroker healthcheck [url]                     container health probe
//	spiffebroker version
//
// Configuration is read from SPIFFEBROKER_* environment variables.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/app"
	"github.com/Prasad-maker/spiffebroker/internal/config"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/store/postgres"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const defaultHealthURL = "http://127.0.0.1:9090/readyz"

const usage = `usage: spiffebroker <command> [arguments]

commands:
  serve                                run the broker
  migrate [up | down N | version | force V]
                                       manage the database schema (default: up);
                                       SPIFFEBROKER_DATABASE_URL must be the schema owner's
  healthcheck [url]                    exit 0 if url returns 2xx (default ` + defaultHealthURL + `)
  version                              print the version

Configuration is read from SPIFFEBROKER_* environment variables.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		if len(rest) > 0 {
			fmt.Fprintf(stderr, "spiffebroker serve takes no arguments\n\n%s", usage)
			return 2
		}
		return app.Main(serve)
	case "migrate":
		return app.Main(func(ctx context.Context) error { return migrate(ctx, rest, stdout) })
	case "healthcheck":
		return healthcheck(rest, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "spiffebroker: unknown command %q\n\n%s", cmd, usage)
	return 2
}

func serve(ctx context.Context) error {
	cfg, err := config.LoadServe(os.LookupEnv)
	if err != nil {
		return err
	}
	logger := observability.NewLogger(os.Stdout, cfg.LogLevel, "spiffebroker", version)
	slog.SetDefault(logger)
	b, err := app.New(ctx, cfg, logger, version)
	if err != nil {
		return err
	}
	return b.Run(ctx)
}

const migrateUsage = "usage: spiffebroker migrate [up | down N | version | force V]"

func migrate(ctx context.Context, args []string, stdout io.Writer) error {
	name, n := "up", 0
	switch {
	case len(args) == 0:
	case len(args) == 1 && (args[0] == "up" || args[0] == "version"):
		name = args[0]
	case len(args) == 2 && (args[0] == "down" || args[0] == "force"):
		v, err := strconv.Atoi(args[1])
		if err != nil || v < 0 || args[0] == "down" && v == 0 {
			return fmt.Errorf("%s: invalid number %q\n%s", args[0], args[1], migrateUsage)
		}
		name, n = args[0], v
	default:
		return errors.New(migrateUsage)
	}
	cfg, err := config.LoadMigrate(os.LookupEnv)
	if err != nil {
		return err
	}
	logger := observability.NewLogger(stdout, cfg.LogLevel, "spiffebroker-migrate", version)
	mg, err := postgres.NewMigrator(cfg.DatabaseURL, logger)
	if err != nil {
		return err
	}
	defer mg.Close()
	var v uint
	switch name {
	case "up":
		v, err = mg.Up(ctx)
	case "down":
		v, err = mg.Down(ctx, n)
	case "force":
		if err = mg.Force(n); err == nil {
			v = uint(n)
		}
	case "version":
		var dirty bool
		if v, dirty, err = mg.Version(); err == nil && dirty {
			logger.WarnContext(ctx, "schema is dirty: repair the failed migration, then run force", "schema_version", v)
		}
	}
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "schema version", "command", name, "schema_version", v)
	return nil
}

// healthcheck probes an HTTP endpoint; it is the container health check of
// the distroless image, which has no shell or curl.
func healthcheck(args []string, stderr io.Writer) int {
	url := defaultHealthURL
	switch len(args) {
	case 0:
	case 1:
		url = args[0]
	default:
		fmt.Fprintln(stderr, "usage: spiffebroker healthcheck [url]")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck:", err)
		return 2
	}
	client := &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		fmt.Fprintf(stderr, "healthcheck: %s returned %s\n", url, resp.Status)
		return 1
	}
	return 0
}
