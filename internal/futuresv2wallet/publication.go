package futuresv2wallet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
)

var ErrPublicationUnknown = errors.New("Futures V2 outbox delivery or cursor not confirmed")

// PublicationStream identifies one approved release for one Futures book.
// Reconciliation never rolls an older release into a new stream implicitly.
type PublicationStream struct {
	Symbol, ReleaseRef string
	ReleaseEpoch       int64
}

// PublicationReference is the complete immutable receiver reference carried by
// the signed recovery ABI. It is NOT a price/size/matching-engine event. The
// consumer may use this to retrieve a separately authorized canonical payload;
// the relay does not invent one or emit directly to legacy Kafka/WebSockets.
type PublicationReference struct {
	Stream                             PublicationStream
	EffectID, TradeID, CandidateSHA256 string
	CommandSHA256, Kind                string
}

func (r PublicationReference) Digest() string {
	raw, _ := json.Marshal(r) // fixed strings and integers, no error path
	d := sha256.Sum256(raw)
	return hex.EncodeToString(d[:])
}

type recoveryPublicationSeal struct {
	stream    PublicationStream
	writer    string
	sequence  int64
	digest    string
	expiresAt time.Time
	refs      []PublicationReference
}

func sealRecoveryPublication(m recoveryManifest, s recoveryView) *recoveryPublicationSeal {
	stream := PublicationStream{Symbol: m.Symbol, ReleaseRef: m.ReleaseRef, ReleaseEpoch: m.ReleaseEpoch}
	confirmed := make(map[string]RecoveryEffect, len(s.Effects))
	for _, effect := range s.Effects {
		confirmed[effect.ID] = effect
	}
	refs := make([]PublicationReference, 0, len(s.Outbox))
	for _, e := range s.Outbox {
		effect := confirmed[e.EffectID]
		refs = append(refs, PublicationReference{Stream: stream, EffectID: e.EffectID, TradeID: e.TradeID,
			CandidateSHA256: e.CandidateDigest, CommandSHA256: effect.Digest, Kind: effect.Kind})
	}
	// Recovery provides a complete set, not a globally ordered event log.
	// Sort solely to compare sets/fingerprints deterministically across restarts.
	slices.SortFunc(refs, func(a, b PublicationReference) int { return strings.Compare(a.EffectID, b.EffectID) })
	return &recoveryPublicationSeal{stream: stream, writer: m.Writer, sequence: m.Sequence, digest: m.SnapshotSHA256,
		expiresAt: m.ExpiresAt, refs: refs}
}

// PublicationGrant is independent of a matcher/wallet writer lease. A valid
// shape is not authority. Both adapters MUST authenticate the exact owner,
// generation, secret, stream and approved checkpoint under their own clock in
// the same durable operation as each read/write. Never log the credential.
type PublicationGrant struct {
	Stream                PublicationStream
	Publisher, ApprovalID string
	Generation, Sequence  int64
	SnapshotSHA256        string
	ExpiresAt             time.Time
	Credential            string
}

// PublicationHead is the cursor for the last fully acknowledged checkpoint,
// including its exact set to enforce append-only reconciliation. Sequence is
// the recovery checkpoint, not a trade offset or timestamp.
type PublicationHead struct {
	Sequence       int64
	SnapshotSHA256 string
	Delivered      []PublicationReference
}

type PublicationAck struct {
	ReferenceSHA256  string
	DurablyCommitted bool
}

// PublicationCursor must check the independent grant on Load, and atomically
// verify both the current grant and CompareAndSet's complete previous head.
// Reading a cursor must never initialize or advance it.
type PublicationCursor interface {
	Load(context.Context, PublicationGrant) (PublicationHead, error)
	CompareAndSet(context.Context, PublicationGrant, PublicationHead, PublicationHead) error
}

// PublicationReceiver must authenticate the grant and atomically persist one
// logical event per stream/effect and stream/trade. It returns the original
// acknowledgment for an exact repeat and rejects conflicting payloads; a
// broker API which only acknowledges sending does not satisfy this interface.
type PublicationReceiver interface {
	ReceiveOnce(context.Context, PublicationGrant, PublicationReference) (PublicationAck, error)
}

// ReconcilePublication crosses a narrow durable boundary for exact signed
// wallet outbox references. If a reply is lost, no cursor advances on an
// ambiguous acknowledgement. Re-running with the current approved checkpoint
// relies on the independent receiver's durable idempotence, not process memory.
// This component is not mounted without an approved receiver and cursor.
func ReconcilePublication(ctx context.Context, snapshot RecoverySnapshot, g PublicationGrant, c PublicationCursor, receiver PublicationReceiver) (PublicationHead, error) {
	var zero PublicationHead
	p := snapshot.publication
	now := time.Now().UTC()
	if ctx == nil || c == nil || receiver == nil || p == nil || !futuresv2scope.EligibleContract(p.stream.Symbol) || p.stream != g.Stream ||
		!recoveryID.MatchString(g.Publisher) || g.Publisher == p.writer || !recoveryID.MatchString(g.ApprovalID) ||
		g.Generation <= 0 || g.Sequence != p.sequence || g.SnapshotSHA256 != p.digest ||
		!g.ExpiresAt.After(now) || !p.expiresAt.After(now) || len(g.Credential) < 32 || len(g.Credential) > 256 {
		return zero, ErrAuthority
	}
	old, err := c.Load(ctx, g)
	if err != nil {
		return zero, err
	}
	if !validPublicationHead(old, g.Stream) || old.Sequence > p.sequence || (old.Sequence == p.sequence && old.SnapshotSHA256 != p.digest) ||
		!extendsPublicationHead(old.Delivered, p.refs) {
		return zero, ErrAuthority
	}
	if old.Sequence == p.sequence {
		if !slices.Equal(old.Delivered, p.refs) {
			return zero, ErrAuthority
		}
		return old, nil
	}
	acknowledged := make(map[string]bool, len(old.Delivered))
	for _, k := range old.Delivered {
		acknowledged[k.EffectID] = true
	}
	for _, record := range p.refs {
		if acknowledged[record.EffectID] {
			continue
		}
		if !p.expiresAt.After(time.Now().UTC()) {
			return zero, ErrAuthority
		}
		ack, err := receiver.ReceiveOnce(ctx, g, record)
		if err != nil {
			if errors.Is(err, ErrAuthority) {
				return zero, ErrAuthority
			}
			return zero, ErrPublicationUnknown
		}
		if !ack.DurablyCommitted || ack.ReferenceSHA256 != record.Digest() {
			return zero, ErrPublicationUnknown
		}
	}
	if !p.expiresAt.After(time.Now().UTC()) {
		return zero, ErrAuthority
	}
	next := PublicationHead{Sequence: p.sequence, SnapshotSHA256: p.digest, Delivered: slices.Clone(p.refs)}
	if err := c.CompareAndSet(ctx, g, old, next); err != nil {
		if errors.Is(err, ErrAuthority) {
			return zero, ErrAuthority
		}
		return zero, ErrPublicationUnknown
	}
	return next, nil
}

func validPublicationHead(head PublicationHead, stream PublicationStream) bool {
	if head.Sequence == 0 {
		return head.SnapshotSHA256 == "" && len(head.Delivered) == 0
	}
	if head.Sequence < 0 || !validRecoveryDigest(head.SnapshotSHA256) || len(head.Delivered) > 2048 {
		return false
	}
	seen := make(map[string]bool, len(head.Delivered))
	var prior string
	for _, k := range head.Delivered {
		if k.Stream != stream || k.EffectID <= prior || !recoveryID.MatchString(k.EffectID) ||
			!recoveryID.MatchString(k.TradeID) || seen[k.TradeID] ||
			!validRecoveryDigest(k.CommandSHA256) || !validRecoveryDigest(k.CandidateSHA256) ||
			(k.Kind != "opening" && k.Kind != "closing") {
			return false
		}
		seen[k.TradeID], prior = true, k.EffectID
	}
	return true
}

func extendsPublicationHead(old, next []PublicationReference) bool {
	i := 0
	for _, r := range next {
		if i < len(old) && old[i].EffectID == r.EffectID {
			if old[i] != r {
				return false
			}
			i++
		}
	}
	return i == len(old)
}
