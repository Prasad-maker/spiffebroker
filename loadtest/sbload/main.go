// Command sbload is SpiffeBroker's load generator. It provisions a fresh
// tenant on a running broker (trust source, entries, sessions), drives one
// scenario at a fixed concurrency (closed loop) or a fixed arrival rate
// (open loop), and reports throughput and latency percentiles.
//
// In open-loop mode a request's latency is measured from the moment it was
// scheduled, not from when a worker picked it up, so queueing delay under
// overload shows up in the percentiles (no coordinated omission).
//
// Scenarios:
//
//	exchange        broker JWT-SVID -> JWT-SVID for an audience (the steady-state issuance path)
//	attest          Kubernetes token -> broker JWT-SVID (a new session per call)
//	renew           broker JWT-SVID -> its successor (each worker follows its own chain)
//	x509            broker JWT-SVID + CSR -> X.509-SVID
//	validate        TrustService.ValidateJWTSVID over the network
//	validate-local  sdk.Validator.Validate in process (no network)
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"connectrpc.com/connect"

	brokerv1 "github.com/Prasad-maker/spiffebroker/gen/spiffebroker/v1"
	"github.com/Prasad-maker/spiffebroker/sdk"
)

type config struct {
	broker, validateBroker string
	devissuer, secret      string
	issuerInToken          string
	platformToken          string
	scenario               string
	concurrency            int
	rate                   float64
	duration, warmup       time.Duration
	grpc                   bool
	markdown               bool
}

func main() {
	var c config
	flag.StringVar(&c.broker, "broker", env("SBLOAD_BROKER", "http://localhost:8080"), "broker URL")
	flag.StringVar(&c.validateBroker, "validate-broker", "", "broker URL for validation (default -broker); another replica tests propagation paths")
	flag.StringVar(&c.devissuer, "devissuer", env("SBLOAD_DEVISSUER", "http://localhost:8081"), "development issuer URL, as sbload reaches it")
	flag.StringVar(&c.issuerInToken, "devissuer-issuer", env("SBLOAD_DEVISSUER_ISSUER", ""), "issuer the development issuer puts in tokens (default -devissuer)")
	flag.StringVar(&c.secret, "devissuer-secret", os.Getenv("SBLOAD_DEVISSUER_SECRET"), "development issuer secret")
	flag.StringVar(&c.platformToken, "platform-token", os.Getenv("SBLOAD_PLATFORM_TOKEN"), "platform administrator token")
	flag.StringVar(&c.scenario, "scenario", "exchange", "exchange, attest, renew, x509, validate or validate-local")
	flag.IntVar(&c.concurrency, "concurrency", 32, "workers (closed loop) or maximum requests in flight (open loop)")
	flag.Float64Var(&c.rate, "rate", 0, "open loop: requests per second (0: closed loop)")
	flag.DurationVar(&c.duration, "duration", 30*time.Second, "measured duration")
	flag.DurationVar(&c.warmup, "warmup", 5*time.Second, "unmeasured warm-up")
	flag.BoolVar(&c.grpc, "grpc", false, "use the gRPC protocol (h2c)")
	flag.BoolVar(&c.markdown, "markdown", false, "print a markdown table row")
	flag.Parse()
	if c.validateBroker == "" {
		c.validateBroker = c.broker
	}
	if c.issuerInToken == "" {
		c.issuerInToken = c.devissuer
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, c); err != nil {
		fmt.Fprintln(os.Stderr, "sbload:", err)
		os.Exit(1)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func httpClient(c config) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = 4 * c.concurrency
	t.MaxIdleConnsPerHost = 4 * c.concurrency
	if c.grpc {
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		t.Protocols = &p
	}
	return &http.Client{Transport: t}
}

func newClient(c config, url string, opts ...sdk.Option) *sdk.Client {
	opts = append([]sdk.Option{sdk.WithHTTPClient(httpClient(c))}, opts...)
	if c.grpc {
		opts = append(opts, sdk.WithGRPC())
	}
	return sdk.New(url, opts...)
}

// fixture is a freshly provisioned tenant.
type fixture struct {
	td       string
	client   *sdk.Client
	k8s      []string
	sessions []sdk.JWTSVID
	tokens   []string
	csrs     [][]byte
}

func (c config) kubernetesToken(ctx context.Context, td string) (string, error) {
	body, _ := json.Marshal(map[string]any{"namespace": "bench", "service_account": "api", "audience": "spiffe://" + td, "ttl_seconds": 3600})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.devissuer, "/")+"/token/kubernetes", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Token string `json:"token"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("devissuer: %w", err)
	}
	if out.Token == "" {
		return "", fmt.Errorf("devissuer: %s", out.Error)
	}
	return out.Token, nil
}

func provision(ctx context.Context, c config) (*fixture, error) {
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	f := &fixture{td: "bench-" + hex.EncodeToString(suffix) + ".test", client: newClient(c, c.broker)}
	admin := newClient(c, c.broker, sdk.WithAdminToken(c.platformToken)).Admin
	if _, err := admin.CreateTenant(ctx, connect.NewRequest(&brokerv1.CreateTenantRequest{Name: "sbload", TrustDomain: f.td})); err != nil {
		return nil, fmt.Errorf("create tenant: %w", err)
	}
	if _, err := admin.CreateTrustSource(ctx, connect.NewRequest(&brokerv1.CreateTrustSourceRequest{TrustDomain: f.td,
		TrustSource: &brokerv1.TrustSource{Name: "dev", Kind: brokerv1.TrustSourceKind_TRUST_SOURCE_KIND_KUBERNETES,
			Issuer: c.issuerInToken, JwksUrl: strings.TrimSuffix(c.issuerInToken, "/") + "/jwks"}})); err != nil {
		return nil, fmt.Errorf("create trust source: %w", err)
	}
	if _, err := admin.CreateEntry(ctx, connect.NewRequest(&brokerv1.CreateEntryRequest{TrustDomain: f.td, Entry: &brokerv1.Entry{
		SpiffeId: "spiffe://" + f.td + "/ns/bench/sa/api", TrustSource: "dev", Selectors: []string{"k8s:ns:bench", "k8s:sa:api"},
		Grants: []*brokerv1.Grant{{Audience: "bench-api", Scopes: []string{"bench:read", "bench:write"}}}}})); err != nil {
		return nil, fmt.Errorf("create entry: %w", err)
	}
	for range 8 {
		t, err := c.kubernetesToken(ctx, f.td)
		if err != nil {
			return nil, err
		}
		f.k8s = append(f.k8s, t)
	}
	for i := range c.concurrency {
		s, err := f.client.MintJWT(ctx, f.td, sdk.Credential{OIDCToken: f.k8s[i%len(f.k8s)]}, []string{sdk.BrokerAudience})
		if err != nil {
			return nil, fmt.Errorf("attest: %w", err)
		}
		f.sessions = append(f.sessions, s)
	}
	for i := range min(c.concurrency, 64) {
		t, err := f.client.MintJWT(ctx, f.td, sdk.Credential{SVID: f.sessions[i].Token}, []string{"bench-api"}, "bench:read")
		if err != nil {
			return nil, fmt.Errorf("exchange: %w", err)
		}
		f.tokens = append(f.tokens, t.Token)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			return nil, err
		}
		f.csrs = append(f.csrs, csr)
	}
	return f, nil
}

// op performs one operation for worker w.
type op func(ctx context.Context, w int) error

func scenario(ctx context.Context, c config, f *fixture) (op, func(), error) {
	switch c.scenario {
	case "exchange":
		return func(ctx context.Context, w int) error {
			_, err := f.client.MintJWT(ctx, f.td, sdk.Credential{SVID: f.sessions[w].Token}, []string{"bench-api"}, "bench:read")
			return err
		}, nil, nil
	case "attest":
		return func(ctx context.Context, w int) error {
			_, err := f.client.MintJWT(ctx, f.td, sdk.Credential{OIDCToken: f.k8s[w%len(f.k8s)]}, []string{sdk.BrokerAudience})
			return err
		}, nil, nil
	case "renew":
		chains := slices.Clone(f.sessions)
		var mu sync.Mutex
		return func(ctx context.Context, w int) error {
			mu.Lock()
			cur := chains[w]
			mu.Unlock()
			next, err := f.client.RenewJWT(ctx, cur.Token)
			if err != nil {
				return err
			}
			mu.Lock()
			chains[w] = next
			mu.Unlock()
			return nil
		}, nil, nil
	case "x509":
		return func(ctx context.Context, w int) error {
			_, err := f.client.MintX509(ctx, f.td, sdk.Credential{SVID: f.sessions[w].Token}, f.csrs[w%len(f.csrs)], 0)
			return err
		}, nil, nil
	case "validate":
		v := newClient(c, c.validateBroker)
		return func(ctx context.Context, w int) error {
			_, err := v.Validate(ctx, f.tokens[w%len(f.tokens)], "bench-api", f.td, "bench:read")
			return err
		}, nil, nil
	case "validate-local":
		v, err := sdk.NewValidator(ctx, sdk.ValidatorConfig{Client: newClient(c, c.validateBroker), TrustDomains: []string{f.td}})
		if err != nil {
			return nil, nil, err
		}
		return func(ctx context.Context, w int) error {
			_, err := v.Validate(ctx, f.tokens[w%len(f.tokens)], "bench-api", "bench:read")
			return err
		}, v.Close, nil
	}
	return nil, nil, fmt.Errorf("unknown scenario %q", c.scenario)
}

type recorder struct {
	mu        sync.Mutex
	latencies []time.Duration
	errors    map[string]int
}

func (r *recorder) add(lat []time.Duration, errs map[string]int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.latencies = append(r.latencies, lat...)
	for k, v := range errs {
		r.errors[k] += v
	}
}

func errKey(err error) string {
	if r := sdk.Reason(err); r != "" {
		return r
	}
	if c := connect.CodeOf(err); c != connect.CodeUnknown {
		return c.String()
	}
	return "transport"
}

// requestTimeout bounds a single request, so a stuck one cannot hang the run.
const requestTimeout = 10 * time.Second

// call runs one operation under its own deadline. The run's end is not a
// request deadline: Connect forwards deadlines to the server, which would
// then cancel requests still in flight when the window closes.
func call(ctx context.Context, do op, w int) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	return do(ctx, w)
}

// drive runs the operation until end. A request is measured when it starts
// (closed loop) or is scheduled (open loop) inside [measureFrom, end); the
// end stops new requests and lets in-flight ones finish, so none is cut short.
func drive(ctx context.Context, c config, do op, measureFrom, end time.Time, rec *recorder) {
	var wg sync.WaitGroup
	if c.rate <= 0 {
		for w := range c.concurrency {
			wg.Go(func() {
				var lat []time.Duration
				errs := map[string]int{}
				for ctx.Err() == nil {
					began := time.Now()
					if !began.Before(end) {
						break
					}
					err := call(ctx, do, w)
					if ctx.Err() != nil {
						break
					}
					if began.Before(measureFrom) {
						continue
					}
					if err != nil {
						errs[errKey(err)]++
						continue
					}
					lat = append(lat, time.Since(began))
				}
				rec.add(lat, errs)
			})
		}
		wg.Wait()
		return
	}
	// Open loop: requests are scheduled at a constant rate; latency counts
	// from the scheduled time, including time spent waiting for a worker.
	jobs := make(chan time.Time, c.concurrency*4)
	var dropped atomic.Int64
	for w := range c.concurrency {
		wg.Go(func() {
			var lat []time.Duration
			errs := map[string]int{}
			for scheduled := range jobs {
				if ctx.Err() != nil {
					continue
				}
				err := call(ctx, do, w)
				if ctx.Err() != nil || scheduled.Before(measureFrom) {
					continue
				}
				if err != nil {
					errs[errKey(err)]++
					continue
				}
				lat = append(lat, time.Since(scheduled))
			}
			rec.add(lat, errs)
		})
	}
	interval := time.Duration(float64(time.Second) / c.rate)
	start := time.Now()
	for i := 0; ctx.Err() == nil; i++ {
		at := start.Add(time.Duration(i) * interval)
		if !at.Before(end) {
			break
		}
		if d := time.Until(at); d > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
		select {
		case jobs <- at:
		default:
			if !at.Before(measureFrom) {
				dropped.Add(1)
			}
		}
	}
	close(jobs)
	wg.Wait()
	if n := dropped.Load(); n > 0 {
		rec.add(nil, map[string]int{"dropped_by_generator": int(n)})
	}
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted)-1) * p)
	return sorted[i]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.2f", float64(d.Microseconds())/1000) }

func run(ctx context.Context, c config) error {
	f, err := provision(ctx, c)
	if err != nil {
		return err
	}
	do, cleanup, err := scenario(ctx, c, f)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}
	rec := &recorder{errors: map[string]int{}}
	measureFrom := time.Now().Add(c.warmup)
	drive(ctx, c, do, measureFrom, measureFrom.Add(c.duration), rec)
	if err := ctx.Err(); err != nil {
		return err
	}

	slices.Sort(rec.latencies)
	n := len(rec.latencies)
	throughput := float64(n) / c.duration.Seconds()
	errCount := 0
	var errs []string
	for k, v := range rec.errors {
		errCount += v
		errs = append(errs, fmt.Sprintf("%s=%d", k, v))
	}
	slices.Sort(errs)
	mode := fmt.Sprintf("closed loop, %d workers", c.concurrency)
	if c.rate > 0 {
		mode = fmt.Sprintf("open loop, %.0f req/s offered, %d in flight max", c.rate, c.concurrency)
	}
	proto := "connect"
	if c.grpc {
		proto = "grpc"
	}
	out := io.Writer(os.Stdout)
	if c.markdown {
		fmt.Fprintf(out, "| %s | %s | %s | %.0f | %s | %s | %s | %s | %d |\n", c.scenario, proto, mode, throughput,
			ms(percentile(rec.latencies, 0.5)), ms(percentile(rec.latencies, 0.9)), ms(percentile(rec.latencies, 0.99)),
			ms(percentile(rec.latencies, 0.999)), errCount)
		return nil
	}
	fmt.Fprintf(out, "scenario      %s (%s, %s, GOMAXPROCS %d)\n", c.scenario, proto, mode, runtime.GOMAXPROCS(0))
	fmt.Fprintf(out, "measured      %s after %s warm-up, %d operations\n", c.duration, c.warmup, n)
	fmt.Fprintf(out, "throughput    %.0f ops/s\n", throughput)
	fmt.Fprintf(out, "latency (ms)  p50 %s  p90 %s  p99 %s  p99.9 %s  max %s\n", ms(percentile(rec.latencies, 0.5)),
		ms(percentile(rec.latencies, 0.9)), ms(percentile(rec.latencies, 0.99)), ms(percentile(rec.latencies, 0.999)),
		ms(percentile(rec.latencies, 1)))
	fmt.Fprintf(out, "errors        %d %s\n", errCount, strings.Join(errs, " "))
	if n == 0 {
		return errors.New("no successful operations")
	}
	return nil
}
