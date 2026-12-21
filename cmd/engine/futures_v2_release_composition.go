package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dex/matching-engine/internal/matching"
)

var errV2ReleaseComposition = errors.New("Futures V2 candidate withheld: boot proofs, isolated TLS listener, exact hold and release roles are required")

// Never sourced from .env or passed as an ordinary activation flag. Runtime
// composition is separate from authority provisioning and feature approval.
type standardV2PrivateListenerConfig struct {
	Address, ServerURI                       string
	ServerCertPEM, ServerKeyPEM, ClientCAPEM []byte
	Gateway, CloseGateway                    standardV2PrivateGatewayIdentity
	ClosePins                                map[string]standardV2PairedClosePins
}

func (standardV2PrivateListenerConfig) String() string {
	return "private Futures V2 candidate listener configuration"
}
func (c standardV2PrivateListenerConfig) GoString() string { return c.String() }
func (standardV2PrivateListenerConfig) MarshalJSON() ([]byte, error) {
	return nil, errV2ReleaseComposition
}

func strictlyPrivateIdentity(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u != nil && u.Scheme == "spiffe" && u.Hostname() != "" && u.Port() == "" && u.User == nil &&
		u.Path != "" && u.Path != "/" && u.RawPath == "" && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && u.String() == s
}

func sameCandidatePeer(c standardV2PrivateGatewayIdentity, a string) bool {
	return strictlyPrivateIdentity(c.URI) && a != c.URI && validStandardV2Digest(c.PublicKeyDigest)
}

func candidateListenerAddress(s string) bool {
	a, e := netip.ParseAddrPort(s)
	return e == nil && a.Port() > 0 && (a.Addr().IsLoopback() || (a.Addr().Is4() && a.Addr().IsPrivate())) && a.Addr().Zone() == ""
}

func candidateListenerTLS(c standardV2PrivateListenerConfig) (*tls.Config, error) {
	if !candidateListenerAddress(c.Address) || !strictlyPrivateIdentity(c.ServerURI) ||
		!sameCandidatePeer(c.Gateway, c.ServerURI) || !sameCandidatePeer(c.CloseGateway, c.ServerURI) ||
		c.Gateway.URI == c.CloseGateway.URI || c.Gateway.PublicKeyDigest == c.CloseGateway.PublicKeyDigest {
		return nil, errV2ReleaseComposition
	}
	cert, e := tls.X509KeyPair(c.ServerCertPEM, c.ServerKeyPEM)
	if e != nil || cert.Leaf == nil || len(cert.Leaf.URIs) != 1 || cert.Leaf.URIs[0].String() != c.ServerURI {
		return nil, errV2ReleaseComposition
	}
	serverKey := standardV2PreflightDigest(cert.Leaf.RawSubjectPublicKeyInfo)
	cas := x509.NewCertPool()
	if c.Gateway.PublicKeyDigest == serverKey || c.CloseGateway.PublicKeyDigest == serverKey || !cas.AppendCertsFromPEM(c.ClientCAPEM) {
		return nil, errV2ReleaseComposition
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas, Certificates: []tls.Certificate{cert}}, nil
}

// An admission gate for all candidate *private* routes, in addition to each
// wallet-owned transaction fence. Drain closes new order admission before
// waiting for already admitted calls. Cancel, paired close and reconciliation
// are not restarts into V1, and still require their original canonical authority.
type standardV2CandidateAdmission struct {
	mu       sync.Mutex
	draining bool
	active   int
	done     chan struct{}
}

func (a *standardV2CandidateAdmission) place(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if a.draining {
			a.mu.Unlock()
			http.Error(w, "owned admission is draining", http.StatusServiceUnavailable)
			return
		}
		if a.active == 0 {
			a.done = make(chan struct{})
		}
		a.active++
		a.mu.Unlock()
		defer func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.active--
			if a.active == 0 {
				close(a.done)
			}
		}()
		h(w, r)
	}
}
func (a *standardV2CandidateAdmission) drain(ctx context.Context) error {
	if ctx == nil {
		return errV2ReleaseComposition
	}
	a.mu.Lock()
	a.draining = true
	ch, active := a.done, a.active
	a.mu.Unlock()
	if active == 0 {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type standardV2CandidateService struct {
	startup               *standardV2PreparedStartup
	http                  *http.Server
	admission             *standardV2CandidateAdmission
	legacy                *matching.Registry
	hostRef, release      string
	gateway, closeGateway standardV2PrivateGatewayIdentity
	bindState             atomic.Uint32 // 0=unbound, 1=separate listener, 2=claimed by held candidate
}

func (s *standardV2CandidateService) drain(ctx context.Context) error {
	if s == nil || s.admission == nil {
		return errV2ReleaseComposition
	}
	return s.admission.drain(ctx)
}
func (s *standardV2CandidateService) close(ctx context.Context) error {
	if s == nil || ctx == nil {
		return errV2ReleaseComposition
	}
	e := s.drain(ctx)
	if s.http != nil {
		if x := s.http.Shutdown(ctx); x != nil {
			_ = s.http.Close()
			e = errors.Join(e, x)
		}
	}
	s.startup.Close()
	// No registry recreation, empty default, or legacy release is permitted
	// during failed startup, shutdown, drain or publication uncertainty.
	return e
}

func candidatePrivateHandler(startup *standardV2PreparedStartup, c standardV2PrivateListenerConfig) (http.Handler, *standardV2CandidateAdmission, error) {
	if startup == nil || startup.dispatch == nil || startup.dispatch.closed.Load() || len(startup.dispatch.lanes) == 0 ||
		len(startup.delivery) != len(startup.dispatch.lanes) {
		return nil, nil, errV2ReleaseComposition
	}
	pins := make(map[string]standardV2PairedClosePins, len(c.ClosePins))
	for symbol, p := range c.ClosePins {
		d := startup.delivery[symbol]
		if d == nil || len(p.Key) != ed25519.PublicKeySize || bytes.Equal(p.Key, make([]byte, ed25519.PublicKeySize)) ||
			p.Key.Equal(d.pins.AuthorityKey) || p.Key.Equal(d.pins.DeliveryKey) || p.Key.Equal(d.pins.VerifierKey) ||
			p.Key.Equal(startup.recoverySigners[symbol]) || !v2DispatchID.MatchString(p.FeePolicyRef) {
			return nil, nil, errV2ReleaseComposition
		}
		p.Key = append(ed25519.PublicKey(nil), p.Key...)
		pins[symbol] = p
	}
	ord, e := startup.privateHeldOrderHandler(c.Gateway)
	if e != nil {
		return nil, nil, errV2ReleaseComposition
	}
	cancel, e := startup.privateHeldCancelHandler(c.Gateway)
	if e != nil {
		return nil, nil, errV2ReleaseComposition
	}
	paired, e := startup.privateHeldCloseHandler(c.CloseGateway, pins)
	if e != nil {
		return nil, nil, errV2ReleaseComposition
	}
	a := new(standardV2CandidateAdmission)
	order := a.place(ord)
	// Never attach this router to public /order, /cancel or another mux with
	// path normalization redirects that might relocate a private credential.
	f := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case standardV2PrivateHeldOrderPath:
			order(w, r)
		case standardV2PrivateHeldCancelPath:
			cancel(w, r)
		case standardV2PrivateHeldClosePath:
			paired(w, r)
		default:
			http.NotFound(w, r)
		}
	}
	return http.HandlerFunc(f), a, nil
}

// Candidate composition executes the same protected single-instance book,
// held routes, journal, Kafka writer and external observer from one process.
// Preparation reads dependencies and keeps application routes unserved until
// bind; configuration/identity must already be independently verified.
func composeStandardV2Candidate(ctx context.Context, registry *matching.Registry, cfg standardV2CandidateConfig,
	p *standardV2SignedRuntimeProvider, c standardV2PrivateListenerConfig, now time.Time) (*standardV2CandidateService, error) {
	if cfg.Mode != "prepare" || ctx == nil || registry == nil || p == nil || !registry.HasHeldFuturesContracts() {
		return nil, errV2ReleaseComposition
	}
	cfgTLS, e := candidateListenerTLS(c)
	if e != nil {
		return nil, e
	}
	prepared, e := registerStandardFuturesV2Runtime(ctx, registry, cfg, p, now)
	if e != nil {
		return nil, e
	}
	h, a, e := candidatePrivateHandler(prepared, c)
	if e != nil {
		prepared.Close()
		return nil, e
	}
	private := &http.Server{Addr: c.Address, Handler: h, TLSConfig: cfgTLS, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	return &standardV2CandidateService{startup: prepared, http: private, admission: a, legacy: registry, hostRef: cfg.HostRef, release: cfg.Release, gateway: c.Gateway, closeGateway: c.CloseGateway}, nil
}

// This explicit operation is not called by default main. Every route requires
// its externally pinned gateway client identity over TLS on a private address.
func (s *standardV2CandidateService) listen() error {
	if s == nil || s.http == nil || s.http.TLSConfig == nil || s.startup == nil || s.startup.dispatch.closed.Load() ||
		!candidateListenerAddress(s.http.Addr) || !s.bindState.CompareAndSwap(0, 1) {
		return errV2ReleaseComposition
	}
	return s.http.ListenAndServeTLS("", "")
}
