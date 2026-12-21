package futuresv2wallet

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"time"
)

const (
	BI2XHeldSymbol       = "BI2X-BI2XUSD"
	BI2XHeldRecoveryPath = "/internal/v2/futures/bi2x/held/recovery"
)

// BI2XHeldRecoveryClient has no standard settlement client, transferable
// Lease, Kafka provenance or write methods. Its only route is the separately
// granted origin's exact held recovery path. Credentials are never returned.
type BI2XHeldRecoveryClient struct {
	target   string
	http     *http.Client
	identity Lease // private transport header fields; never a public standard Lease
	expect   RecoveryExpectation
}

func (*BI2XHeldRecoveryClient) String() string     { return "private held BI2X recovery reader" }
func (c *BI2XHeldRecoveryClient) GoString() string { return c.String() }

type BI2XHeldRecoverySnapshot struct {
	Symbol, Release, Writer, Checkpoint, Digest string
	ReleaseEpoch, WriterGeneration, Sequence    int64
	Orders                                      []RecoveryOrder
	Positions                                   []RecoveryPosition
	Effects                                     []RecoveryEffect
	Outbox                                      []RecoveryEvent
}

func NewBI2XHeldRecoveryClient(cfg Config, spki string, generation int64, opaque, leaseDigest string, p RecoveryExpectation) (*BI2XHeldRecoveryClient, error) {
	if cfg.Symbol != BI2XHeldSymbol || !writerID.MatchString(cfg.Writer) || generation < 1 ||
		!leaseToken.MatchString(opaque) || !validRecoveryDigest(spki) || !validRecoveryExpectation(p) {
		return nil, ErrAuthority
	}
	l := Lease{symbol: BI2XHeldSymbol, owner: cfg.Writer, epoch: generation, token: opaque}
	if !l.MatchesCommitment(leaseDigest) {
		return nil, ErrAuthority
	}
	u, h, e := privateAuthorityTransportWithPin(cfg, BI2XHeldRecoveryPath, spki)
	if e != nil {
		return nil, e
	}
	p.Signer = append(ed25519.PublicKey(nil), p.Signer...)
	return &BI2XHeldRecoveryClient{target: u, http: h, identity: l, expect: p}, nil
}
func (c *BI2XHeldRecoveryClient) Close() {
	if c != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *BI2XHeldRecoveryClient) Read(ctx context.Context) (BI2XHeldRecoverySnapshot, error) {
	return c.read(ctx, false, false)
}

// ReadForCancel exactly extends held recovery with canonical cancellation
// evidence. The normal opening-only startup reader still rejects these effects.
func (c *BI2XHeldRecoveryClient) ReadForCancel(ctx context.Context) (BI2XHeldRecoverySnapshot, error) {
	return c.read(ctx, true, false)
}

// Closing recovery requires an independently approved exact exit mirror.
// Normal opening staging and cancellation-only recovery cannot use it.
func (c *BI2XHeldRecoveryClient) ReadForClose(ctx context.Context) (BI2XHeldRecoverySnapshot, error) {
	return c.read(ctx, true, true)
}

func (c *BI2XHeldRecoveryClient) read(ctx context.Context, cancelled, closed bool) (BI2XHeldRecoverySnapshot, error) {
	s, e := c.verifyHeldSnapshot(ctx, cancelled, closed)
	if e != nil {
		return BI2XHeldRecoverySnapshot{}, e
	}
	// Deliberately does not copy RecoverySnapshot's private publication seal.
	return BI2XHeldRecoverySnapshot{Symbol: s.Symbol, Release: s.ReleaseRef, Writer: s.Writer, Checkpoint: s.CheckpointRef, Digest: s.SnapshotSHA256,
		ReleaseEpoch: s.ReleaseEpoch, WriterGeneration: s.WriterGeneration, Sequence: s.Sequence, Orders: s.Orders, Positions: s.Positions,
		Effects: s.Effects, Outbox: s.Outbox}, nil
}

// Verify over the held wallet client before projecting into a read-only mirror.
func (c *BI2XHeldRecoveryClient) verifyHeldSnapshot(ctx context.Context, cancelled, closed bool) (RecoverySnapshot, error) {
	var z RecoverySnapshot
	if c == nil || ctx == nil {
		return z, ErrAuthority
	}
	w, e := readRecoveryEnvelope(ctx, c.http, c.target, c.identity, c.expect)
	if e != nil {
		return z, e
	}
	s, e := verifyRecoverySnapshot(w, c.identity, c.expect, time.Now().UTC())
	if e != nil {
		return z, e
	}
	return narrowBI2XSnapshot(s, cancelled, closed)
}

func narrowBI2XSnapshot(s RecoverySnapshot, cancelled, closed bool) (RecoverySnapshot, error) {
	var z RecoverySnapshot
	if s.Symbol != BI2XHeldSymbol || s.publication == nil {
		return z, ErrAuthority
	}
	// An opening-only caller cannot read close/cancel history. Even an
	// exact signed snapshot never supplies evidence from an unrelated scope.
	for _, o := range s.Orders {
		if o.Leverage > 50 {
			return z, ErrAuthority
		}
	}
	for _, f := range s.Effects {
		var prefix string
		switch f.Kind {
		case "reserve":
			prefix = "reserve-v2-"
		case "opening":
			prefix = "book-"
		case "closing":
			if !closed {
				return z, ErrAuthority
			}
			prefix = "close-"
		case "cancel":
			if !cancelled {
				return z, ErrAuthority
			}
			prefix = "cancel-v2-"
		default:
			return z, ErrAuthority
		}
		if !strings.HasPrefix(f.ID, prefix) || !validRecoveryDigest(strings.TrimPrefix(f.ID, prefix)) {
			return z, ErrAuthority
		}
	}
	return s, nil
}
