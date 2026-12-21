package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
)

// A deployment operator must pin this independent key and the admitted
// release/fee policy. The matcher cannot sign or invent an approval.
type standardV2PairedClosePins struct {
	Scope        futuresV2Scope
	ReleaseEpoch int64
	ApprovalRef  string
	FeePolicyRef string
	Key          ed25519.PublicKey
}

// The independent canonical issuer must attest after verifying two separately
// authenticated voluntary intents, owned full unmodified lots and the exact
// current zero-closing-fee policy. The wallet verifies these again at commit.
// Neither HTTP service authentication nor an arbitrary pair is a substitute.
type standardV2PairedCloseApproval struct {
	Version                          int
	Pair                             standardV2ClosePair
	ReleaseEpoch                     int64
	ApprovalRef, FeePolicyRef        string
	LongConsentRef, ShortConsentRef  string
	OrderType, MarginMode, TIF       string
	Voluntary, FullLot, ReduceOnly   bool
	MakerClosingFee, TakerClosingFee int64
	NotBefore, Expires               int64
}

type standardV2SignedPairedClose struct {
	Approval  standardV2PairedCloseApproval
	Signature []byte
}

func standardV2PairedCloseApprovalBytes(a standardV2PairedCloseApproval) []byte {
	body, _ := json.Marshal(a)
	return append([]byte("BITDX_FUTURES_V2_PAIRED_CLOSE_APPROVAL_V1\n"), body...)
}

func verifyStandardV2PairedCloseApproval(p standardV2PairedClosePins, v standardV2SignedPairedClose, now time.Time) error {
	return verifyExactHeldPairedApproval(p, v, now, v.Approval.Pair.valid(p.Scope))
}

func verifyExactHeldPairedApproval(p standardV2PairedClosePins, v standardV2SignedPairedClose, now time.Time, validPair bool) error {
	a := v.Approval
	if len(p.Key) != ed25519.PublicKeySize || len(v.Signature) != ed25519.SignatureSize ||
		p.ReleaseEpoch < 1 || now.IsZero() || a.Version != 1 || !validPair ||
		a.ReleaseEpoch != p.ReleaseEpoch || a.ApprovalRef != p.ApprovalRef || a.FeePolicyRef != p.FeePolicyRef ||
		!v2DispatchID.MatchString(p.ApprovalRef) || !v2DispatchID.MatchString(p.FeePolicyRef) ||
		!v2DispatchID.MatchString(a.LongConsentRef) || !v2DispatchID.MatchString(a.ShortConsentRef) ||
		a.LongConsentRef == a.ShortConsentRef || a.LongConsentRef == a.ApprovalRef || a.ShortConsentRef == a.ApprovalRef ||
		a.OrderType != "LIMIT" || a.MarginMode != "ISOLATED" || a.TIF != "GTC" ||
		!a.Voluntary || !a.FullLot || !a.ReduceOnly || a.MakerClosingFee != 0 || a.TakerClosingFee != 0 ||
		a.NotBefore < 1 || a.NotBefore > now.Unix() || a.Expires <= now.Unix() || a.Expires-a.NotBefore > 120 ||
		!ed25519.Verify(p.Key, standardV2PairedCloseApprovalBytes(a), v.Signature) {
		return errV2LaneAuthority
	}
	return nil
}

type standardV2ApprovedPairedCloseAuthority interface {
	AssertCurrent(context.Context, futuresV2Scope) error
	// The canonical proof owner independently verifies signed approval and
	// both owned lot versions before preparing an immutable execute command.
	// The matcher deliberately does not supply a signing key or DB privilege.
	PrepareApprovedPairedClose(context.Context, standardV2PairedCloseCandidate, string, standardV2SignedPairedClose) (standardV2PreparedExecution, error)
	ConfirmPairedClose(context.Context, futuresV2Scope, string) (standardV2CommittedExecution, error)
}

type boundStandardV2PairedCloseAuthority struct {
	standardV2ApprovedPairedCloseAuthority
	signed standardV2SignedPairedClose
}

func (b boundStandardV2PairedCloseAuthority) PreparePairedClose(ctx context.Context, c standardV2PairedCloseCandidate, digest string) (standardV2PreparedExecution, error) {
	if c.Pair != b.signed.Approval.Pair {
		return standardV2PreparedExecution{}, errV2LaneAuthority
	}
	return b.PrepareApprovedPairedClose(ctx, c, digest, b.signed)
}

// runApprovedPairedClose is a private held-lane entry point, not a dispatcher
// route. A single canonical authority must own both the recovered opening
// lane and close proof preparation/confirmation. An empty recovered resting book is
// mandatory: this dedicated pair must not bypass public price-time priority.
// Passing a matcher-generated
// proof, adding a second authority, or using the default startup cannot turn
// this on. Close effects exclusively use the canonical outbox.
func (s *standardV2PreparedStartup) runApprovedPairedClose(ctx context.Context, pins standardV2PairedClosePins,
	v standardV2SignedPairedClose) (*models.Trade, error) {
	if s == nil || s.dispatch == nil || s.dispatch.closed.Load() || ctx == nil ||
		verifyStandardV2PairedCloseApproval(pins, v, time.Now().UTC()) != nil {
		return nil, errV2LaneAuthority
	}
	recovered, ok := s.dispatch.lanes[pins.Scope.Symbol]
	if !ok || recovered.scope != pins.Scope {
		return nil, errV2LaneAuthority
	}
	book, ok := recovered.authority.(*standardV2OwnedBook)
	if !ok || book == nil {
		return nil, errV2LaneAuthority
	}
	book.mu.Lock()
	defer book.mu.Unlock()
	a, ok := book.a.(standardV2ApprovedPairedCloseAuthority)
	client, clientOK := book.exec.(*wallet.Client)
	if !ok || !clientOK || book.blocked || book.ref == nil || book.ref.IsHalted() || len(book.ref.AllOrders()) != 0 || book.recoveryPin == nil ||
		book.recoveryPin.approvalRef != pins.ApprovalRef || s.dispatch.closed.Load() ||
		book.ctx.Err() != nil || !client.MatchesBinding(pins.Scope.Symbol, pins.Scope.Writer) {
		return nil, errV2LaneAuthority
	}
	exp := time.Unix(v.Approval.Expires, 0)
	work, stop := context.WithDeadline(ctx, exp)
	defer stop()
	stopOnShutdown := context.AfterFunc(book.ctx, stop)
	defer stopOnShutdown()
	if verifyStandardV2PairedCloseApproval(pins, v, time.Now().UTC()) != nil || work.Err() != nil {
		return nil, errV2LaneAuthority
	}
	tr, err := matchStandardV2PairedClose(work, s.dispatch.legacy, v.Approval.Pair, boundStandardV2PairedCloseAuthority{a, v}, client, book.lease)
	// Until a new sealed snapshot is recovered, do not admit later orders
	// against a stale mirror after an applied or potentially committed close.
	// No retry on an unknown response or alternate V1 routing here.
	if tr != nil || errors.Is(err, wallet.ErrUnknown) {
		book.blocked = true
	}
	return tr, err
}
