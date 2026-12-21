package main

import (
	"context"
	"crypto/ed25519"
	"slices"
	"sort"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

type standardV2LaneRecoveryPin struct{ approvalRef, bookDigest string }

// Candidate preparation is not live authorization. In particular, this
// structure is never parsed from ambient env or taken as evidence by itself.
// Its pinned approvals must be supplied by a trusted operator channel.
type standardV2CandidateConfig struct {
	Mode, HostRef, Release string
	HoldInventoryJSON      []byte
	Contracts              []standardV2CandidateEvidence
}
type standardV2CandidateEvidence struct {
	ManifestJSON        []byte
	ApprovedManifestSHA string // from the independent operator channel, never the evidence bundle
	Chain               []standardV2DryRunEnvelope
	CustodyJSON         []byte
}
type standardV2ProviderRequest struct {
	Scope                                                                                 futuresV2Scope
	HostRef, ApprovalRef, HeadDigest, BookDigest, WalletAuthorityRef, LeaseIdentityDigest string
	CustodyDigest, ReceiptDigest                                                          string
	Receipts, PublishedCursor, OutboxCursor, ExpiresUnix                                  int64
}
type standardV2ProviderBinding struct {
	// Independent canonical service's attestation for this precise admitted
	// scope. A transport adapter must authenticate the service's identity,
	// assert current wallet custody and include a committed outbox watermark.
	Attestation    standardV2ProviderRequest
	OwnedAdmission *standardV2PrivateOwnedAdmission
	Authority      standardV2OwnedBookAuthority
	Client         *wallet.Client
	Lease          wallet.Lease
	Close          func()
	Delivery       *standardV2ReleaseDelivery
	RecoverySigner ed25519.PublicKey
}
type standardV2CandidateProvider interface {
	OpenApprovedLane(context.Context, standardV2ProviderRequest) (standardV2ProviderBinding, error)
}

type standardV2PreparedStartup struct {
	dispatch        *futuresV2OrderDispatch
	once            sync.Once
	cancel          context.CancelFunc
	close           []func()
	delivery        map[string]*standardV2ReleaseDelivery
	recoverySigners map[string]ed25519.PublicKey
}

func (s *standardV2PreparedStartup) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.dispatch.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		for i := len(s.close) - 1; i >= 0; i-- {
			s.close[i]()
		}
	})
}

// prepareStandardFuturesV2Startup is the standard registration seam. It is
// all-or-nothing and returns a deny dispatcher on any error. A caller can
// abort startup entirely; if it elects to continue with that dispatcher,
// every held contract still fails closed and other V1 symbols stay intact.
func prepareStandardFuturesV2Startup(ctx context.Context, legacy *matching.Registry, cfg standardV2CandidateConfig,
	provider standardV2CandidateProvider, now time.Time) (result *standardV2PreparedStartup, err error) {
	started := time.Now()
	unavailable, e := recoverFuturesV2OrderDispatch(ctx, legacy, nil)
	if e != nil {
		return nil, e
	}
	denied := &standardV2PreparedStartup{dispatch: unavailable}
	if cfg.Mode == "" || cfg.Mode == "disabled" {
		if len(cfg.Contracts) != 0 || cfg.HostRef != "" || cfg.Release != "" || len(cfg.HoldInventoryJSON) != 0 || provider != nil {
			return denied, errV2LaneAuthority
		}
		return denied, nil
	}
	if cfg.Mode != "prepare" || provider == nil || !v2DispatchID.MatchString(cfg.HostRef) || !v2DispatchID.MatchString(cfg.Release) || len(cfg.Contracts) == 0 || len(cfg.Contracts) > 9 {
		return denied, errV2LaneAuthority
	}
	// A separately protected BI2X recovery exclusion is not one of the
	// standard eligibility grants and must not enter the owned dispatcher.
	standardHeld := slices.DeleteFunc(legacy.HeldFuturesSymbols(), func(s string) bool { return s == standardV2BI2XContract })
	contracts := make([]string, 0, len(cfg.Contracts))
	requests := make(map[string]standardV2ProviderRequest, len(cfg.Contracts))
	for _, item := range cfg.Contracts {
		var pins standardV2PreflightPins
		if len(item.ManifestJSON) == 0 || len(item.ManifestJSON) > 8192 || !validStandardV2Digest(item.ApprovedManifestSHA) ||
			standardV2PreflightDigest(item.ManifestJSON) != item.ApprovedManifestSHA ||
			standardV2PreflightDecode(item.ManifestJSON, &pins) != nil {
			return denied, errV2LaneAuthority
		}
		p := pins.DryRun
		if pins.Version != 1 || pins.Topology != "SINGLE_HOST_SINGLE_MATCHER" || pins.HostRef != cfg.HostRef ||
			!v2DispatchID.MatchString(pins.CustodyApprovalRef) || p.Release != cfg.Release {
			return denied, errV2LaneAuthority
		}
		held, e := verifyStandardV2HoldExport(cfg.HoldInventoryJSON, pins)
		if e != nil {
			return denied, errV2LaneAuthority
		}
		sortedHeld := append([]string(nil), held.HeldSymbols...)
		sort.Strings(sortedHeld)
		if !slices.Equal(sortedHeld, standardHeld) {
			return denied, errV2LaneAuthority
		}
		if _, dup := requests[p.Symbol]; dup {
			return denied, errV2LaneAuthority
		}
		dry, e := verifyStandardV2RolloutDryRun(p, now, legacy, item.Chain)
		if e != nil || dry.Step != v2DryRunCandidate {
			return denied, errV2LaneAuthority
		}
		last := item.Chain[len(item.Chain)-1].State
		if last.Locks.V2UnresolvedEffects != 0 || last.Locks.V2PendingLiabilityRaw != 0 || last.PublishedCursor != last.OutboxCursor {
			return denied, errV2LaneAuthority
		}
		cash, e := verifyStandardV2CustodyExport(item.CustodyJSON, pins, last)
		if e != nil {
			return denied, errV2LaneAuthority
		}
		req := standardV2ProviderRequest{
			Scope:   futuresV2Scope{Symbol: p.Symbol, Release: p.Release, Writer: last.WriterID, Checkpoint: last.WalletCheckpoint, Epoch: last.WriterGeneration},
			HostRef: cfg.HostRef, ApprovalRef: p.ApprovalRef, HeadDigest: dry.EvidenceDigest, BookDigest: last.OwnedBookDigest,
			WalletAuthorityRef: cash.WalletAuthorityRef, LeaseIdentityDigest: last.LeaseIdentityDigest,
			CustodyDigest: last.CustodyDigest, ReceiptDigest: last.ReceiptDigest, Receipts: last.Receipts,
			PublishedCursor: last.PublishedCursor, OutboxCursor: last.OutboxCursor, ExpiresUnix: last.ExpiresUnix,
		}
		requests[p.Symbol] = req
		contracts = append(contracts, p.Symbol)
	}
	sort.Strings(contracts)
	if !slices.Equal(contracts, standardHeld) {
		return denied, errV2LaneAuthority
	}
	run, stop := context.WithCancel(ctx)
	out := &standardV2PreparedStartup{dispatch: unavailable, cancel: stop, delivery: map[string]*standardV2ReleaseDelivery{}, recoverySigners: map[string]ed25519.PublicKey{}}
	prepareCtx, finishPrep := context.WithTimeout(run, 20*time.Second)
	defer finishPrep()
	defer func() {
		if err != nil {
			out.Close()
		}
	}()
	lanes := make(map[string]futuresV2OrderLane, len(contracts))
	owned := make([]*standardV2OwnedBook, 0, len(contracts))
	for _, symbol := range contracts {
		req := requests[symbol]
		// Budget the entire series from the parent's single deadline; a provider
		// is read-only here and may not create wallets, grants or orders.
		b, e := provider.OpenApprovedLane(prepareCtx, req)
		if b.Close != nil {
			out.close = append(out.close, b.Close)
		}
		if b.Client != nil {
			out.close = append(out.close, b.Client.Close)
		}
		if e != nil || b.Close == nil || b.Attestation != req || b.Authority == nil || b.Client == nil ||
			!b.Client.MatchesBinding(req.Scope.Symbol, req.Scope.Writer) || !b.Lease.MatchesCommitment(req.LeaseIdentityDigest) {
			return denied, errV2LaneAuthority
		}
		lane, e := newStandardV2OwnedBook(run, req.Scope, b.Authority, b.Client, b.Lease)
		if e != nil {
			return denied, errV2LaneAuthority
		}

		if b.Delivery != nil {
			if len(b.RecoverySigner) != ed25519.PublicKeySize {
				return denied, errV2LaneAuthority
			}
			out.delivery[symbol] = b.Delivery
			out.recoverySigners[symbol] = append(ed25519.PublicKey(nil), b.RecoverySigner...)
		}
		lane.ownedAdmission = b.OwnedAdmission
		lane.recoveryPin = &standardV2LaneRecoveryPin{req.ApprovalRef, req.BookDigest}
		out.close = append(out.close, lane.Close)
		lanes[symbol] = lane
		owned = append(owned, lane)
	}
	restored, e := recoverFuturesV2OrderDispatch(prepareCtx, legacy, lanes)
	if e != nil {
		return denied, errV2LaneAuthority
	}
	// Establish the earlier recovered lanes did not lose their fence while
	// the last Book was being read. Nothing is exposed before this barrier.
	for _, lane := range owned {
		if lane.AssertCurrent(prepareCtx, lane.scope) != nil || now.Add(time.Since(started)).Unix() >= requests[lane.scope.Symbol].ExpiresUnix {
			return denied, errV2LaneAuthority
		}
	}
	out.dispatch = restored
	return out, nil
}
