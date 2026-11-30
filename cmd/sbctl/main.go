// Command sbctl is the SpiffeBroker command-line client: it administers
// trust domains, obtains and validates SVIDs, revokes credentials and
// rotates keys.
//
// Global settings come from flags or the environment:
//
//	--broker   SPIFFEBROKER_URL     broker base URL (default http://localhost:8080)
//	--token    SPIFFEBROKER_TOKEN   admin bearer token: the platform admin token or a broker JWT-SVID
//	--ca-file  SPIFFEBROKER_CA_FILE PEM bundle that signed the broker's TLS certificate
//	--grpc                          use the gRPC protocol (h2c for http:// URLs)
//	-o text|json                    output format
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Prasad-maker/spiffebroker/sdk"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type cli struct {
	stdout, stderr io.Writer
	broker         string
	token          string
	tokenFile      string
	caFile         string
	grpc           bool
	output         string
	trustDomain    string
}

// command is one sbctl subcommand.
type command struct {
	path    string
	summary string
	run     func(ctx context.Context, c *cli, args []string) error
}

var commands []command

func register(path, summary string, run func(ctx context.Context, c *cli, args []string) error) {
	commands = append(commands, command{path: path, summary: summary, run: run})
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: sbctl <command> [flags]\n\ncommands:")
	for _, cmd := range commands {
		fmt.Fprintf(w, "  %-22s %s\n", cmd.path, cmd.summary)
	}
	fmt.Fprintln(w, "\nRun sbctl <command> -h for the flags of a command.")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(stdout)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	for _, cmd := range commands {
		words := strings.Fields(cmd.path)
		if len(args) < len(words) || strings.Join(args[:len(words)], " ") != cmd.path {
			continue
		}
		c := &cli{stdout: stdout, stderr: stderr}
		if err := cmd.run(ctx, c, args[len(words):]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			msg := err.Error()
			if r := sdk.Reason(err); r != "" {
				msg += " (reason: " + r + ")"
			}
			fmt.Fprintln(stderr, "sbctl:", msg)
			var usageErr usageError
			if errors.As(err, &usageErr) {
				return 2
			}
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "sbctl: unknown command %q\n\n", strings.Join(args, " "))
	usage(stderr)
	return 2
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// flags returns a flag set with the global flags; withTD adds --trust-domain.
func (c *cli) flags(name string, withTD bool) *flag.FlagSet {
	fs := flag.NewFlagSet("sbctl "+name, flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	fs.StringVar(&c.broker, "broker", envOr("SPIFFEBROKER_URL", "http://localhost:8080"), "broker base URL")
	fs.StringVar(&c.token, "token", os.Getenv("SPIFFEBROKER_TOKEN"), "admin bearer token")
	fs.StringVar(&c.tokenFile, "token-file", "", "file holding the admin bearer token")
	fs.StringVar(&c.caFile, "ca-file", os.Getenv("SPIFFEBROKER_CA_FILE"), "PEM CA bundle for the broker's TLS certificate")
	fs.BoolVar(&c.grpc, "grpc", false, "use the gRPC protocol")
	fs.StringVar(&c.output, "o", "text", "output format: text or json")
	// Every command accepts --trust-domain, so it can be set once for a
	// session (SPIFFEBROKER_TRUST_DOMAIN); withTD marks commands that use it.
	usage := "trust domain (env SPIFFEBROKER_TRUST_DOMAIN)"
	if !withTD {
		usage = "ignored by this command"
	}
	fs.StringVar(&c.trustDomain, "trust-domain", os.Getenv("SPIFFEBROKER_TRUST_DOMAIN"), usage)
	return fs
}

func (c *cli) parse(fs *flag.FlagSet, args []string, required ...string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " "))}
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, name := range required {
		if f := fs.Lookup(name); f != nil && f.Value.String() == "" && !set[name] {
			return usageError{"--" + name + " is required"}
		}
	}
	if c.output != "text" && c.output != "json" {
		return usageError{"-o must be text or json"}
	}
	return nil
}

func (c *cli) httpClient() (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if c.caFile != "" {
		pem, err := os.ReadFile(c.caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificates", c.caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	if c.grpc && strings.HasPrefix(c.broker, "http://") {
		// gRPC needs HTTP/2: speak it in cleartext (h2c).
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		transport.Protocols = &p
	}
	return &http.Client{Transport: transport, Timeout: 0}, nil
}

func (c *cli) client() (*sdk.Client, error) {
	hc, err := c.httpClient()
	if err != nil {
		return nil, err
	}
	opts := []sdk.Option{sdk.WithHTTPClient(hc)}
	if c.grpc {
		opts = append(opts, sdk.WithGRPC())
	}
	token := c.token
	if c.tokenFile != "" {
		b, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return nil, err
		}
		token = strings.TrimSpace(string(b))
	}
	if token != "" {
		opts = append(opts, sdk.WithAdminToken(token))
	}
	return sdk.New(c.broker, opts...), nil
}

// print writes msg as JSON, or calls text for the text format.
func (c *cli) print(msg proto.Message, text func(w io.Writer)) error {
	if c.output == "json" {
		b, err := protojson.MarshalOptions{Multiline: true, Indent: "  ", EmitUnpopulated: false}.Marshal(msg)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(c.stdout, string(b))
		return err
	}
	text(c.stdout)
	return nil
}

func req[T any](m *T) *connect.Request[T] { return connect.NewRequest(m) }

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func readFile(path string) (string, error) {
	if path == "-" {
		b, err := io.ReadAll(os.Stdin)
		return strings.TrimSpace(string(b)), err
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the user names the file.
	return strings.TrimSpace(string(b)), err
}

func ts(t interface{ AsTime() time.Time }) string {
	return t.AsTime().UTC().Format(time.RFC3339)
}

// list joins values for table output, showing "-" rather than a blank cell.
func list(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ",")
}

func init() {
	register("version", "print the version", func(_ context.Context, c *cli, _ []string) error {
		_, err := fmt.Fprintln(c.stdout, version)
		return err
	})
}
