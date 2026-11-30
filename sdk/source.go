package sdk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Prasad-maker/spiffebroker/pkg/spiffeid"
	"github.com/Prasad-maker/spiffebroker/pkg/x509svid"
)

// SourceConfig configures a Source.
type SourceConfig struct {
	Client      *Client
	TrustDomain string
	Attestor    Attestor
	// SPIFFEID selects the identity when several registration entries
	// match the workload.
	SPIFFEID string
	// X509 also maintains an X.509-SVID, for mTLS.
	X509    bool
	X509TTL time.Duration
	// RenewAt is the fraction of a credential's lifetime after which it is
	// renewed; default 0.5.
	RenewAt float64
	Logger  *slog.Logger
}

// Source keeps a workload's SVIDs current. It is safe for concurrent use.
type Source struct {
	cfg    SourceConfig
	client *Client
	td     spiffeid.TrustDomain

	mu       sync.RWMutex
	broker   JWTSVID
	gen      uint64 // increments with every attestation
	x509     *X509SVID
	bundle   []*x509.Certificate
	lastErr  error
	cache    map[string]JWTSVID
	inflight map[string]chan struct{}

	attestMu sync.Mutex
	kick     chan struct{}
	cancel   context.CancelFunc
	done     chan struct{}
}

// NewSource attests and obtains the first SVIDs, then keeps them renewed in
// the background until Close.
func NewSource(ctx context.Context, cfg SourceConfig) (*Source, error) {
	if cfg.Client == nil || cfg.Attestor == nil {
		return nil, errors.New("sdk: Client and Attestor are required")
	}
	td, err := spiffeid.TrustDomainFromString(cfg.TrustDomain)
	if err != nil {
		return nil, fmt.Errorf("sdk: %w", err)
	}
	if cfg.RenewAt <= 0 || cfg.RenewAt >= 1 {
		cfg.RenewAt = 0.5
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Source{cfg: cfg, client: cfg.Client, td: td, cache: map[string]JWTSVID{}, inflight: map[string]chan struct{}{},
		kick: make(chan struct{}, 1), done: make(chan struct{})}
	if err := s.attest(ctx, 0); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancel = cancel
	go s.run(runCtx)
	return s, nil
}

// Close stops renewing.
func (s *Source) Close() error {
	s.cancel()
	<-s.done
	return nil
}

// BrokerSVID returns the current broker JWT-SVID, which authenticates the
// workload to the broker (and administrators to the AdminService).
func (s *Source) BrokerSVID() (JWTSVID, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if time.Now().After(s.broker.ExpiresAt) {
		return JWTSVID{}, s.errLocked("the broker SVID has expired")
	}
	return s.broker, nil
}

// SPIFFEID returns the workload's identity.
func (s *Source) SPIFFEID() spiffeid.ID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.broker.SPIFFEID
}

// X509SVID returns the current X.509-SVID.
func (s *Source) X509SVID() (*X509SVID, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.x509 == nil {
		return nil, errors.New("sdk: the source does not maintain an X.509-SVID")
	}
	if time.Now().After(s.x509.Certificates[0].NotAfter) {
		return nil, s.errLocked("the X.509-SVID has expired")
	}
	return s.x509, nil
}

// X509Authorities returns the trust domain's X.509 authorities.
func (s *Source) X509Authorities() []*x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bundle
}

func (s *Source) errLocked(msg string) error {
	if s.lastErr != nil {
		return fmt.Errorf("sdk: %s: %w", msg, s.lastErr)
	}
	return errors.New("sdk: " + msg)
}

func cacheKey(audience string, scopes []string) string {
	sorted := slices.Clone(scopes)
	slices.Sort(sorted)
	return audience + "\x00" + strings.Join(sorted, " ")
}

func (s *Source) fresh(t JWTSVID, now time.Time) bool {
	return now.Before(t.IssuedAt.Add(time.Duration(float64(t.ExpiresAt.Sub(t.IssuedAt)) * s.cfg.RenewAt)))
}

// JWTSVID returns a JWT-SVID for audience with the given scopes, exchanged
// for the broker SVID and cached until it is due for renewal. Concurrent
// requests for the same token share one exchange.
func (s *Source) JWTSVID(ctx context.Context, audience string, scopes ...string) (JWTSVID, error) {
	key := cacheKey(audience, scopes)
	for attempt := 0; ; attempt++ {
		s.mu.Lock()
		if t, ok := s.cache[key]; ok && s.fresh(t, time.Now()) {
			s.mu.Unlock()
			return t, nil
		}
		if ch, ok := s.inflight[key]; ok {
			s.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return JWTSVID{}, ctx.Err()
			}
		}
		ch := make(chan struct{})
		s.inflight[key] = ch
		broker, gen := s.broker, s.gen
		s.mu.Unlock()

		t, err := s.client.MintJWT(ctx, s.cfg.TrustDomain, Credential{SVID: broker.Token}, []string{audience}, scopes...)
		s.mu.Lock()
		delete(s.inflight, key)
		close(ch)
		if err == nil && s.gen == gen {
			s.cache[key] = t
		}
		s.mu.Unlock()
		if err == nil {
			return t, nil
		}
		// A revoked or expired session is repaired by attesting again; a
		// policy refusal is not.
		if attempt > 0 || !needsAttestation(err) {
			return JWTSVID{}, err
		}
		if aerr := s.attest(ctx, gen); aerr != nil {
			return JWTSVID{}, errors.Join(err, aerr)
		}
	}
}

// attest starts a new session, unless one already replaced generation gen.
func (s *Source) attest(ctx context.Context, gen uint64) error {
	s.attestMu.Lock()
	defer s.attestMu.Unlock()
	s.mu.RLock()
	current := s.gen
	s.mu.RUnlock()
	if current != gen {
		return nil
	}
	cred, err := s.cfg.Attestor(ctx)
	if err != nil {
		return s.fail(fmt.Errorf("sdk: attest: %w", err))
	}
	broker, err := s.client.MintJWT(ctx, s.cfg.TrustDomain, cred, []string{s.client.audience})
	if err != nil {
		return s.fail(fmt.Errorf("sdk: attest: %w", err))
	}
	var svid *X509SVID
	var bundle []*x509.Certificate
	if s.cfg.X509 {
		if svid, bundle, err = s.mintX509(ctx, broker); err != nil {
			return s.fail(err)
		}
	}
	s.mu.Lock()
	s.broker, s.gen, s.lastErr = broker, s.gen+1, nil
	clear(s.cache)
	if svid != nil {
		s.x509, s.bundle = svid, bundle
	}
	s.mu.Unlock()
	s.cfg.Logger.InfoContext(ctx, "attested", "spiffe_id", broker.SPIFFEID.String(), "session_id", broker.SessionID)
	return nil
}

func (s *Source) fail(err error) error {
	s.mu.Lock()
	s.lastErr = err
	s.mu.Unlock()
	return err
}

func (s *Source) mintX509(ctx context.Context, broker JWTSVID) (*X509SVID, []*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.client.MintX509(ctx, s.cfg.TrustDomain, Credential{SVID: broker.Token}, csr, s.cfg.X509TTL)
	if err != nil {
		return nil, nil, fmt.Errorf("sdk: X.509-SVID: %w", err)
	}
	var chain, bundle []*x509.Certificate
	for _, der := range resp.GetSvid().GetCertChain() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		chain = append(chain, c)
	}
	for _, der := range resp.GetBundle() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		bundle = append(bundle, c)
	}
	if len(chain) == 0 {
		return nil, nil, errors.New("sdk: empty X.509-SVID")
	}
	id, err := x509svid.Verify(chain, s.td, bundle, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("sdk: the broker returned an X.509-SVID that does not verify: %w", err)
	}
	return &X509SVID{ID: id, Certificates: chain, PrivateKey: key, Serial: resp.GetSvid().GetSerial(),
		SessionID: resp.GetSvid().GetSessionId()}, bundle, nil
}

// due returns when the broker SVID and the X.509-SVID need renewal.
func (s *Source) due() (broker, cert time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	at := func(from, to time.Time) time.Time {
		return from.Add(time.Duration(float64(to.Sub(from)) * s.cfg.RenewAt))
	}
	broker = at(s.broker.IssuedAt, s.broker.ExpiresAt)
	if s.x509 != nil {
		leaf := s.x509.Certificates[0]
		cert = at(leaf.NotBefore.Add(x509svid.Backdate), leaf.NotAfter)
	}
	return broker, cert
}

func (s *Source) run(ctx context.Context) {
	defer close(s.done)
	backoff := time.Second
	var retryAt time.Time
	for {
		brokerDue, certDue := s.due()
		next := brokerDue
		if !certDue.IsZero() && certDue.Before(next) {
			next = certDue
		}
		if !retryAt.IsZero() && retryAt.Before(next) {
			next = retryAt
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.kick:
		case <-timer.C:
		}
		timer.Stop()
		if err := s.renew(ctx); err != nil && ctx.Err() == nil {
			s.cfg.Logger.WarnContext(ctx, "renewal failed; retrying", "err", err, "in", backoff.String())
			retryAt = time.Now().Add(backoff)
			backoff = min(2*backoff, 30*time.Second)
			continue
		}
		retryAt, backoff = time.Time{}, time.Second
	}
}

// renew renews what is due. A session that can no longer be renewed is
// replaced by attesting again.
func (s *Source) renew(ctx context.Context) error {
	brokerDue, certDue := s.due()
	now := time.Now()
	s.mu.RLock()
	broker, gen := s.broker, s.gen
	s.mu.RUnlock()
	if !now.Before(brokerDue) {
		renewed, err := s.client.RenewJWT(ctx, broker.Token)
		switch {
		case err == nil:
			s.mu.Lock()
			if s.gen == gen {
				s.broker = renewed
			}
			s.mu.Unlock()
			broker = renewed
		case needsAttestation(err):
			s.cfg.Logger.WarnContext(ctx, "session ended; attesting again", "reason", Reason(err))
			return s.attest(ctx, gen)
		default:
			return s.fail(fmt.Errorf("sdk: renew: %w", err))
		}
	}
	if !certDue.IsZero() && !now.Before(certDue) {
		svid, bundle, err := s.mintX509(ctx, broker)
		switch {
		case err == nil:
			s.mu.Lock()
			s.x509, s.bundle = svid, bundle
			s.mu.Unlock()
		case needsAttestation(err):
			return s.attest(ctx, gen)
		default:
			return s.fail(err)
		}
	}
	return nil
}
