//go:build linux || darwin

package bi2xstandingreader

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/standingmark"
)

const key = "v2mark:BI2X"
const quote = "BI2XUSD"
const source = "bitdxfeed:BI2X"
const contract = "BI2X-BI2XUSD"
const maxMarkAge = 4 * time.Second
const maxFrame = 4096

var (
	errReaderScope  = errors.New("standing BI2X reader denied")
	errReadWithheld = errors.New("standing BI2X mark unavailable")
	id              = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
	dnsName         = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
)

type policy struct {
	Version           int               `json:"version"`
	Role              string            `json:"role"`
	HostRef           string            `json:"hostRef"`
	ReleaseRef        string            `json:"releaseRef"`
	Contract          string            `json:"contract"`
	Key               string            `json:"key"`
	Source            string            `json:"source"`
	Quote             string            `json:"quote"`
	Address           string            `json:"address"`
	ServerName        string            `json:"serverName"`
	ServerSPKISHA256  string            `json:"serverSpkiSha256"`
	ServerCAPEM       []byte            `json:"serverCaPem"`
	ReaderUsername    string            `json:"readerUsername"`
	ReaderPassword    string            `json:"readerPassword"`
	LeaseIssuer       ed25519.PublicKey `json:"leaseIssuer"`
	InitialGeneration uint64            `json:"initialGeneration"`
}

func (policy) String() string     { return "protected BI2X reader policy" }
func (p policy) GoString() string { return p.String() }

func digest(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s && !bytes.Equal(b, make([]byte, 32))
}
func exactJSON(raw []byte, x any) bool {
	if json.Unmarshal(raw, x) != nil {
		return false
	}
	b, e := json.Marshal(x)
	return e == nil && bytes.Equal(bytes.TrimSpace(raw), b)
}
func loadPolicy(path, sha string) (policy, *tls.Config, error) {
	var p policy
	b, e := standingmark.ReadPinnedConfig(path, sha, 128<<10)
	if e != nil || !exactJSON(b, &p) || p.Version != 1 || p.Role != standingmark.Reader || !id.MatchString(p.HostRef) ||
		!id.MatchString(p.ReleaseRef) || p.Contract != contract || p.Key != key || p.Source != source || p.Quote != quote ||
		!validDigest(p.ServerSPKISHA256) || (!dnsName.MatchString(p.ServerName) && p.ServerName != "::1") ||
		!id.MatchString(p.ReaderUsername) || p.ReaderUsername == "default" || p.ReaderUsername == "bitdx-v2-bi2x-writer" || len(p.ReaderPassword) < 32 || len(p.ReaderPassword) > 256 ||
		p.InitialGeneration == 0 || len(p.LeaseIssuer) != ed25519.PublicKeySize || bytes.Equal(p.LeaseIssuer, make([]byte, ed25519.PublicKeySize)) {
		return policy{}, nil, errReaderScope
	}
	a, e := netip.ParseAddrPort(p.Address)
	if e != nil || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || (!a.Addr().IsLoopback() && !a.Addr().IsPrivate()) {
		return policy{}, nil, errReaderScope
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(p.ServerCAPEM) {
		return policy{}, nil, errReaderScope
	}
	pin := p.ServerSPKISHA256
	c := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: p.ServerName, RootCAs: ca, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || digest(s.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return errReaderScope
		}
		return nil
	}}
	return p, c, nil
}

// Reader owns the existing single protected standing lease/floor session.
// The exported handle has no caller-settable fetch, clock, policy or Redis
// command surface. All observation and close operations serialize here.
type Reader struct{ core *reader }

const configDir = "/etc/bitdx/bi2x-mark-reader"
const stateDir = "/var/lib/bitdx/bi2x-mark-reader"

type reader struct {
	mu         sync.Mutex
	closed     bool
	floor      *floorStore
	lease      *standingmark.Store
	fetch      func(context.Context) ([]byte, error)
	now        func() time.Time
	lastWallMS int64
}

// Open opens the same owner-private policy/lease/floor session as the
// original CLI. No path or pin supplied by an untrusted request is admissible.
func Open(sha string) (*Reader, error) {
	if os.Geteuid() == 0 {
		return nil, errReaderScope
	}
	core, e := openReader(filepath.Join(configDir, "policy.json"), filepath.Join(configDir, "lease.json"), stateDir, sha)
	if e != nil {
		return nil, e
	}
	return &Reader{core: core}, nil
}

// Copies of this handle still refer to the same serialized core and floor;
// no alternate production path, caller clock or duplicate floor owner.
func (r *Reader) Observe(ctx context.Context) (*wallet.BI2XStandingObservationV1, error) {
	if r == nil || r.core == nil {
		return nil, errReaderScope
	}
	return r.core.Observe(ctx)
}

// NativeObservation is an opaque exact mark and original signed lease
// envelope from the same protected floor owner. It cannot be fabricated
// from caller-supplied fields and is never exposed by the redacted CLI.
type NativeObservation struct {
	mark  wallet.BI2XStandingObservationV1
	lease []byte
}

func (NativeObservation) String() string               { return "private verified BI2X standing observation" }
func (o NativeObservation) GoString() string           { return o.String() }
func (NativeObservation) MarshalJSON() ([]byte, error) { return nil, errReaderScope }
func (o *NativeObservation) Exact() (wallet.BI2XStandingObservationV1, []byte, bool) {
	if o == nil || len(o.lease) == 0 || len(o.lease) > 8192 {
		return wallet.BI2XStandingObservationV1{}, nil, false
	}
	return o.mark, bytes.Clone(o.lease), true
}
func (r *Reader) ObserveWithLease(ctx context.Context) (*NativeObservation, error) {
	if r == nil || r.core == nil {
		return nil, errReaderScope
	}
	m, raw, e := r.core.observeLocked(ctx, true)
	if e != nil || m == nil {
		return nil, e
	}
	if len(raw) == 0 || len(raw) > 8192 {
		return nil, errReaderScope
	}
	return &NativeObservation{*m, bytes.Clone(raw)}, nil
}
func (r *Reader) Close() {
	if r != nil && r.core != nil {
		r.core.close()
	}
}

func ValidPolicyDigest(s string) bool { return validDigest(s) }

func openReader(policyPath, leasePath, dir, sha string) (*reader, error) {
	p, c, e := loadPolicy(policyPath, sha)
	if e != nil {
		return nil, e
	}
	s, e := standingmark.Open(standingmark.Pins{Role: p.Role, HostRef: p.HostRef, ReleaseRef: p.ReleaseRef, PolicySHA256: sha,
		LeasePath: leasePath, StateDir: dir, Issuer: p.LeaseIssuer, InitialGeneration: p.InitialGeneration})
	if e != nil {
		return nil, errReaderScope
	}
	f, e := openFloor(dir, sha)
	if e != nil {
		s.Close()
		return nil, e
	}
	// A consumed generation cannot silently recommence if its independent
	// signed high-water record was removed. Only the explicit fixture seed
	// permits a first start without that record.
	if f.state.LeaseGeneration != 0 {
		if _, e := readOwned(f.root, "highwater.json"); e != nil {
			f.close()
			s.Close()
			return nil, errReaderScope
		}
	}
	return &reader{floor: f, lease: s, now: time.Now, lastWallMS: f.state.WallUnixMS,
		fetch: func(ctx context.Context) ([]byte, error) { return readOneTLS(ctx, p, c) }}, nil
}
func (r *reader) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	r.floor.close()
	r.lease.Close()
}
func (r *reader) check(wantEnvelope bool) (standingmark.Claims, []byte, error) {
	n := r.now().UTC()
	ms := n.UnixMilli()
	if n.IsZero() || ms < r.lastWallMS || r.floor.check() != nil {
		return standingmark.Claims{}, nil, errReaderScope
	}
	r.lastWallMS = ms
	raw := r.floor.state
	if raw.Revoked {
		return standingmark.Claims{}, nil, standingmark.ErrRevoked
	}
	var c standingmark.Claims
	var exact []byte
	var e error
	if wantEnvelope {
		c, exact, e = r.lease.CheckReaderEnvelope(n)
	} else {
		c, e = r.lease.Check(n)
	}
	if errors.Is(e, standingmark.ErrRevoked) {
		raw.Revoked, raw.WallUnixMS = true, ms
		if r.floor.save(raw) != nil {
			return standingmark.Claims{}, nil, errReaderScope
		}
		return standingmark.Claims{}, nil, standingmark.ErrRevoked
	}
	if e != nil || c.Generation < raw.LeaseGeneration || (c.Generation == raw.LeaseGeneration && c.ExpiresUnixMS != raw.LeaseExpiresUnixMS) {
		return standingmark.Claims{}, nil, errReaderScope
	}
	if c.Generation > raw.LeaseGeneration {
		raw.LeaseGeneration, raw.LeaseExpiresUnixMS, raw.WallUnixMS = c.Generation, c.ExpiresUnixMS, ms
		if r.floor.save(raw) != nil {
			return standingmark.Claims{}, nil, errReaderScope
		}
	}
	return c, exact, nil
}

// Observe returns the exact typed internal result only after the same
// durable monotonic floor save, current unchanged signed lease and final
// source-age check. A duplicate source or refusal cannot yield a sample.
// No raw mark/frame is logged or exposed by the CLI.
func (r *reader) Observe(ctx context.Context) (*wallet.BI2XStandingObservationV1, error) {
	m, _, e := r.observeLocked(ctx, false)
	return m, e
}
func (r *reader) observeLocked(ctx context.Context, wantEnvelope bool) (*wallet.BI2XStandingObservationV1, []byte, error) {
	if r == nil {
		return nil, nil, errReaderScope
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.floor == nil || r.lease == nil || r.now == nil || r.fetch == nil {
		return nil, nil, errReaderScope
	}
	return r.observe(ctx, wantEnvelope)
}
func (r *reader) observe(ctx context.Context, wantEnvelope bool) (*wallet.BI2XStandingObservationV1, []byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, errReaderScope
	}
	a, first, e := r.check(wantEnvelope)
	if e != nil {
		return nil, nil, e
	}
	work, stop := context.WithDeadline(ctx, a.Deadline())
	raw, readErr := r.fetch(work)
	readCanceled := work.Err() != nil
	stop()
	// Authenticate exact same lease again after the network read. A newer
	// standing lease starts the next poll, not authority for this sample.
	b, second, e := r.check(wantEnvelope)
	if e != nil {
		return nil, nil, e
	}
	if a != b || (wantEnvelope && !bytes.Equal(first, second)) || readErr != nil || readCanceled || ctx.Err() != nil {
		return nil, nil, errReadWithheld
	}
	checkedAt := r.now().UTC()
	if checkedAt.UnixMilli() < r.lastWallMS || !checkedAt.Before(b.Deadline()) {
		return nil, nil, errReadWithheld
	}
	r.lastWallMS = checkedAt.UnixMilli()
	m, e := parseMark(raw, checkedAt)
	if e != nil {
		return nil, nil, errReadWithheld
	}
	st := r.floor.state
	if m.SourceUnixMS < st.MarkUnixMS || (m.SourceUnixMS == st.MarkUnixMS && m.RawDigest != st.MarkDigest) {
		return nil, nil, errReadWithheld
	}
	if m.SourceUnixMS == st.MarkUnixMS {
		return nil, nil, nil
	}
	st.MarkUnixMS, st.MarkDigest, st.WallUnixMS = m.SourceUnixMS, m.RawDigest, r.lastWallMS
	if r.floor.save(st) != nil {
		return nil, nil, errReaderScope
	}
	confirmed, final, gateErr := r.check(wantEnvelope)
	if gateErr != nil {
		return nil, nil, gateErr
	}
	if confirmed != b || (wantEnvelope && (len(final) == 0 || len(final) > 8192 || !bytes.Equal(second, final))) || ctx.Err() != nil || r.lastWallMS >= m.SourceUnixMS+maxMarkAge.Milliseconds() {
		return nil, nil, errReadWithheld
	}
	return &wallet.BI2XStandingObservationV1{
		HostRef: confirmed.HostRef, ReleaseRef: confirmed.ReleaseRef, ReaderPolicySHA256: confirmed.PolicySHA256,
		ReaderLeaseGeneration: confirmed.Generation, ReaderLeaseStartMillis: confirmed.NotBeforeUnixMS, ReaderLeaseEndMillis: confirmed.ExpiresUnixMS,
		PriceRaw: int64(m.Price), SourceTimestampMillis: m.SourceUnixMS, ReadAtMillis: r.lastWallMS, RawFrameSHA256: m.RawDigest,
	}, final, nil
}

func paths(root string) (string, string, string) {
	return filepath.Join(root, "policy.json"), filepath.Join(root, "lease.json"), filepath.Join(root, "state")
}
