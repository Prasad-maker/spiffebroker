// Package config loads the broker's settings from SPIFFEBROKER_*
// environment variables. Unset or empty variables select the documented
// defaults; every problem is reported at once, so a misconfigured
// deployment fails fast and completely.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/keys"
	"github.com/Prasad-maker/spiffebroker/internal/observability"
	"github.com/Prasad-maker/spiffebroker/internal/service"
	"github.com/Prasad-maker/spiffebroker/internal/store/postgres"
)

// Lookup returns an environment variable; os.LookupEnv satisfies it.
type Lookup func(key string) (string, bool)

// Stores.
const (
	StorePostgres = "postgres"
	StoreMemory   = "memory"
)

// Serve configures the broker process.
type Serve struct {
	LogLevel  slog.Level
	HTTPAddr  string
	AdminAddr string
	// TLSCertFile and TLSKeyFile enable TLS on the API port; without them
	// it serves HTTP/1.1 and HTTP/2 cleartext (h2c) for a mesh or ingress
	// to terminate TLS in front.
	TLSCertFile string
	TLSKeyFile  string
	Store       string
	DB          postgres.Config
	// KEK seals signing keys; PreviousKEKs only unseal (KEK rotation).
	KEK          []byte
	PreviousKEKs [][]byte
	EphemeralKEK bool
	// DrainDelay keeps serving after readiness fails, so load balancers
	// stop routing first; ShutdownTimeout bounds the drain of requests.
	DrainDelay      time.Duration
	ShutdownTimeout time.Duration
	MaxRequestBytes int
	// MemoryLimit is the container memory limit in bytes (downward API),
	// from which the Go runtime's soft limit is derived; 0 when unknown.
	MemoryLimit int64
	Service     service.Options
}

// Migrate configures the migration tool.
type Migrate struct {
	LogLevel    slog.Level
	DatabaseURL string
}

type parser struct {
	lookup Lookup
	errs   []error
}

func (p *parser) fail(format string, args ...any) {
	p.errs = append(p.errs, fmt.Errorf(format, args...))
}

func (p *parser) err() error { return errors.Join(p.errs...) }

func (p *parser) str(key, def string) string {
	if v, ok := p.lookup(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// secret reads KEY or the file named by KEY_FILE.
func (p *parser) secret(key string) string {
	v := p.str(key, "")
	file := p.str(key+"_FILE", "")
	switch {
	case v != "" && file != "":
		p.fail("set only one of %s and %s_FILE", key, key)
	case file != "":
		b, err := os.ReadFile(file) //nolint:gosec // G304: the operator names the secret file.
		if err != nil {
			p.fail("%s_FILE: %v", key, err)
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	return v
}

func (p *parser) boolean(key string, def bool) bool {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		p.fail("%s: invalid boolean %q", key, v)
	}
	return b
}

func (p *parser) integer(key string, def int) int {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		p.fail("%s: must be a positive integer, got %q", key, v)
		return def
	}
	return n
}

// duration parses a Go duration; zero selects the default.
func (p *parser) duration(key string, def time.Duration) time.Duration {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		p.fail("%s: invalid duration %q", key, v)
		return def
	}
	return d
}

func (p *parser) level() slog.Level {
	l, err := observability.ParseLevel(p.str("SPIFFEBROKER_LOG_LEVEL", "info"))
	if err != nil {
		p.fail("SPIFFEBROKER_LOG_LEVEL: %v", err)
	}
	return l
}

// LoadServe reads the broker configuration.
func LoadServe(lookup Lookup) (Serve, error) {
	p := &parser{lookup: lookup}
	cfg := Serve{
		LogLevel:        p.level(),
		HTTPAddr:        p.str("SPIFFEBROKER_HTTP_ADDR", ":8080"),
		AdminAddr:       p.str("SPIFFEBROKER_ADMIN_ADDR", ":9090"),
		TLSCertFile:     p.str("SPIFFEBROKER_TLS_CERT_FILE", ""),
		TLSKeyFile:      p.str("SPIFFEBROKER_TLS_KEY_FILE", ""),
		Store:           p.str("SPIFFEBROKER_STORE", StorePostgres),
		DrainDelay:      p.duration("SPIFFEBROKER_DRAIN_DELAY", 0),
		ShutdownTimeout: p.duration("SPIFFEBROKER_SHUTDOWN_TIMEOUT", 25*time.Second),
		MaxRequestBytes: p.integer("SPIFFEBROKER_MAX_REQUEST_BYTES", 1<<20),
		EphemeralKEK:    p.boolean("SPIFFEBROKER_EPHEMERAL_KEK", false),
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		p.fail("set both SPIFFEBROKER_TLS_CERT_FILE and SPIFFEBROKER_TLS_KEY_FILE, or neither")
	}
	if cfg.HTTPAddr == cfg.AdminAddr && !strings.HasSuffix(cfg.HTTPAddr, ":0") {
		p.fail("SPIFFEBROKER_HTTP_ADDR and SPIFFEBROKER_ADMIN_ADDR must differ")
	}
	if v := p.str("SPIFFEBROKER_MEMORY_LIMIT", ""); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			p.fail("SPIFFEBROKER_MEMORY_LIMIT: must be a byte count, got %q", v)
		}
		cfg.MemoryLimit = n
	}

	switch cfg.Store {
	case StorePostgres:
		cfg.DB = postgres.Config{
			URL:              p.secret("SPIFFEBROKER_DATABASE_URL"),
			MaxConns:         int32(p.integer("SPIFFEBROKER_DB_MAX_CONNS", 20)), //nolint:gosec // G115: small configured value.
			MinConns:         int32(p.integer("SPIFFEBROKER_DB_MIN_CONNS", 2)),  //nolint:gosec // G115: small configured value.
			MaxConnLifetime:  p.duration("SPIFFEBROKER_DB_MAX_CONN_LIFETIME", 30*time.Minute),
			MaxConnIdleTime:  p.duration("SPIFFEBROKER_DB_MAX_CONN_IDLE_TIME", 5*time.Minute),
			StatementTimeout: p.duration("SPIFFEBROKER_DB_STATEMENT_TIMEOUT", 10*time.Second),
			ConnectAttempts:  p.integer("SPIFFEBROKER_DB_CONNECT_ATTEMPTS", 10),
		}
		if cfg.DB.URL == "" {
			p.fail("SPIFFEBROKER_DATABASE_URL is required with the postgres store")
		}
		if cfg.EphemeralKEK {
			p.fail("SPIFFEBROKER_EPHEMERAL_KEK would make the stored signing keys unreadable after a restart; use it only with SPIFFEBROKER_STORE=memory")
		}
	case StoreMemory:
	default:
		p.fail("SPIFFEBROKER_STORE: must be postgres or memory, got %q", cfg.Store)
	}

	if kek := p.secret("SPIFFEBROKER_KEY_ENCRYPTION_KEY"); kek != "" {
		k, err := keys.ParseKEK(kek)
		if err != nil {
			p.fail("SPIFFEBROKER_KEY_ENCRYPTION_KEY: %v", err)
		}
		cfg.KEK = k
	}
	for i, s := range strings.Split(p.secret("SPIFFEBROKER_PREVIOUS_KEY_ENCRYPTION_KEYS"), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		k, err := keys.ParseKEK(s)
		if err != nil {
			p.fail("SPIFFEBROKER_PREVIOUS_KEY_ENCRYPTION_KEYS[%d]: %v", i, err)
		}
		cfg.PreviousKEKs = append(cfg.PreviousKEKs, k)
	}
	switch {
	case cfg.KEK != nil && cfg.EphemeralKEK:
		p.fail("set only one of SPIFFEBROKER_KEY_ENCRYPTION_KEY and SPIFFEBROKER_EPHEMERAL_KEK")
	case cfg.EphemeralKEK:
		cfg.KEK = make([]byte, 32)
		if _, err := rand.Read(cfg.KEK); err != nil {
			p.fail("generate a key encryption key: %v", err)
		}
	case cfg.KEK == nil:
		p.fail("SPIFFEBROKER_KEY_ENCRYPTION_KEY is required (32 bytes, hex or base64: openssl rand -hex 32)")
	}

	publicURL := p.str("SPIFFEBROKER_PUBLIC_URL", "http://localhost:8080")
	if u, err := url.Parse(publicURL); err != nil || !u.IsAbs() || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		p.fail("SPIFFEBROKER_PUBLIC_URL: must be an absolute URL without query or fragment, got %q", publicURL)
	}
	cfg.Service = service.Options{
		BrokerAudience: p.str("SPIFFEBROKER_BROKER_AUDIENCE", service.DefaultBrokerAudience),
		PublicURL:      publicURL,
		Leeway:         p.duration("SPIFFEBROKER_CLOCK_SKEW_LEEWAY", service.DefaultLeeway),
	}
	o := &cfg.Service
	o.Limits.JWTDefaultTTL = p.duration("SPIFFEBROKER_JWT_DEFAULT_TTL", service.DefaultLimits.JWTDefaultTTL)
	o.Limits.JWTMaxTTL = p.duration("SPIFFEBROKER_JWT_MAX_TTL", service.DefaultLimits.JWTMaxTTL)
	o.Limits.X509DefaultTTL = p.duration("SPIFFEBROKER_X509_DEFAULT_TTL", service.DefaultLimits.X509DefaultTTL)
	o.Limits.X509MaxTTL = p.duration("SPIFFEBROKER_X509_MAX_TTL", service.DefaultLimits.X509MaxTTL)
	o.Limits.SessionDefaultTTL = p.duration("SPIFFEBROKER_SESSION_DEFAULT_TTL", service.DefaultLimits.SessionDefaultTTL)
	o.Limits.SessionMaxTTL = p.duration("SPIFFEBROKER_SESSION_MAX_TTL", service.DefaultLimits.SessionMaxTTL)
	o.JWTRotation.Period = p.duration("SPIFFEBROKER_JWT_KEY_ROTATION_PERIOD", 24*time.Hour)
	o.JWTRotation.Prepublish = p.duration("SPIFFEBROKER_JWT_KEY_PREPUBLISH", time.Hour)
	o.X509Rotation.Period = p.duration("SPIFFEBROKER_X509_CA_ROTATION_PERIOD", 7*24*time.Hour)
	o.X509Rotation.Prepublish = p.duration("SPIFFEBROKER_X509_CA_PREPUBLISH", 24*time.Hour)
	o.KeyringTTL = p.duration("SPIFFEBROKER_KEYRING_TTL", service.DefaultKeyringTTL)
	o.KeyCheckInterval = p.duration("SPIFFEBROKER_KEY_CHECK_INTERVAL", service.DefaultKeyCheckInterval)
	o.RevocationPollInterval = p.duration("SPIFFEBROKER_REVOCATION_POLL_INTERVAL", service.DefaultRevocationPoll)
	o.RevocationMaxStaleness = p.duration("SPIFFEBROKER_REVOCATION_MAX_STALENESS", service.DefaultRevocationMaxStaleness)
	o.WatchHeartbeat = p.duration("SPIFFEBROKER_WATCH_HEARTBEAT", service.DefaultWatchHeartbeat)
	o.BundleRefreshHint = p.duration("SPIFFEBROKER_BUNDLE_REFRESH_HINT", service.DefaultBundleRefreshHint)
	o.PurgeInterval = p.duration("SPIFFEBROKER_PURGE_INTERVAL", service.DefaultPurgeInterval)
	o.AuditRetention = p.duration("SPIFFEBROKER_AUDIT_RETENTION", 0)
	o.AllowInsecureJWKS = p.boolean("SPIFFEBROKER_ALLOW_INSECURE_JWKS", false)
	o.PlatformAdminToken = p.secret("SPIFFEBROKER_PLATFORM_ADMIN_TOKEN")

	if o.PlatformAdminToken != "" && len(o.PlatformAdminToken) < 32 {
		p.fail("SPIFFEBROKER_PLATFORM_ADMIN_TOKEN must be at least 32 characters (openssl rand -hex 32)")
	}
	if o.Limits.JWTMaxTTL < time.Minute || o.Limits.X509MaxTTL < time.Minute {
		p.fail("SPIFFEBROKER_JWT_MAX_TTL and SPIFFEBROKER_X509_MAX_TTL must be at least 1m")
	}
	if o.Leeway > 5*time.Minute {
		p.fail("SPIFFEBROKER_CLOCK_SKEW_LEEWAY must be at most 5m")
	}
	if o.RevocationMaxStaleness <= o.RevocationPollInterval {
		p.fail("SPIFFEBROKER_REVOCATION_MAX_STALENESS must exceed SPIFFEBROKER_REVOCATION_POLL_INTERVAL")
	}
	for _, r := range []struct {
		name               string
		period, prepublish time.Duration
	}{
		{"JWT_KEY", o.JWTRotation.Period, o.JWTRotation.Prepublish},
		{"X509_CA", o.X509Rotation.Period, o.X509Rotation.Prepublish},
	} {
		if r.prepublish >= r.period {
			p.fail("SPIFFEBROKER_%s_PREPUBLISH must be shorter than its rotation period", r.name)
		}
		if r.prepublish < o.BundleRefreshHint {
			p.fail("SPIFFEBROKER_%s_PREPUBLISH must be at least SPIFFEBROKER_BUNDLE_REFRESH_HINT, so relying parties learn new keys before they sign", r.name)
		}
	}
	if o.AuditRetention > 0 && o.AuditRetention < 24*time.Hour {
		p.fail("SPIFFEBROKER_AUDIT_RETENTION must be at least 24h (or 0 to keep audit events forever)")
	}
	return cfg, p.err()
}

// LoadMigrate reads the migration tool's configuration.
func LoadMigrate(lookup Lookup) (Migrate, error) {
	p := &parser{lookup: lookup}
	cfg := Migrate{LogLevel: p.level(), DatabaseURL: p.secret("SPIFFEBROKER_DATABASE_URL")}
	if cfg.DatabaseURL == "" {
		p.fail("SPIFFEBROKER_DATABASE_URL is required (the schema owner's connection URL)")
	}
	return cfg, p.err()
}
