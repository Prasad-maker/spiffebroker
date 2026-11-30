package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/config"
)

const kek = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func lookup(env map[string]string) config.Lookup {
	return func(k string) (string, bool) { v, ok := env[k]; return v, ok }
}

func TestDefaults(t *testing.T) {
	cfg, err := config.LoadServe(lookup(map[string]string{
		"SPIFFEBROKER_DATABASE_URL":       "postgres://spiffebroker_broker:x@db/spiffebroker",
		"SPIFFEBROKER_KEY_ENCRYPTION_KEY": kek,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Store != config.StorePostgres || cfg.HTTPAddr != ":8080" || cfg.AdminAddr != ":9090" || len(cfg.KEK) != 32 ||
		cfg.Service.Limits.JWTMaxTTL != time.Hour || cfg.Service.PublicURL != "http://localhost:8080" ||
		cfg.DB.MaxConns != 20 || cfg.DB.StatementTimeout != 10*time.Second || cfg.ShutdownTimeout != 25*time.Second {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestSecretsFromFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := config.LoadServe(lookup(map[string]string{
		"SPIFFEBROKER_STORE":                        "memory",
		"SPIFFEBROKER_KEY_ENCRYPTION_KEY_FILE":      write("kek", kek),
		"SPIFFEBROKER_PLATFORM_ADMIN_TOKEN_FILE":    write("token", strings.Repeat("t", 40)),
		"SPIFFEBROKER_PREVIOUS_KEY_ENCRYPTION_KEYS": strings.Repeat("ab", 32) + "," + strings.Repeat("cd", 32),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Service.PlatformAdminToken != strings.Repeat("t", 40) || len(cfg.PreviousKEKs) != 2 {
		t.Fatalf("secrets = %+v", cfg)
	}
}

func TestEveryProblemIsReported(t *testing.T) {
	_, err := config.LoadServe(lookup(map[string]string{
		"SPIFFEBROKER_STORE":                    "postgres",
		"SPIFFEBROKER_EPHEMERAL_KEK":            "true",
		"SPIFFEBROKER_PUBLIC_URL":               "not a url",
		"SPIFFEBROKER_JWT_MAX_TTL":              "soon",
		"SPIFFEBROKER_PLATFORM_ADMIN_TOKEN":     "short",
		"SPIFFEBROKER_JWT_KEY_PREPUBLISH":       "1m",
		"SPIFFEBROKER_REVOCATION_MAX_STALENESS": "1s",
		"SPIFFEBROKER_TLS_CERT_FILE":            "cert.pem",
		"SPIFFEBROKER_AUDIT_RETENTION":          "1h",
	}))
	if err == nil {
		t.Fatal("invalid configuration accepted")
	}
	for _, want := range []string{
		"SPIFFEBROKER_DATABASE_URL is required",
		"SPIFFEBROKER_EPHEMERAL_KEK would make",
		"SPIFFEBROKER_PUBLIC_URL",
		"SPIFFEBROKER_JWT_MAX_TTL: invalid duration",
		"at least 32 characters",
		"SPIFFEBROKER_JWT_KEY_PREPUBLISH must be at least SPIFFEBROKER_BUNDLE_REFRESH_HINT",
		"SPIFFEBROKER_REVOCATION_MAX_STALENESS must exceed",
		"SPIFFEBROKER_TLS_KEY_FILE",
		"SPIFFEBROKER_AUDIT_RETENTION must be at least 24h",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestMigrateNeedsDatabaseURL(t *testing.T) {
	if _, err := config.LoadMigrate(lookup(nil)); err == nil {
		t.Fatal("missing database URL accepted")
	}
}
