package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type heldCloseWalletFixture struct {
	t                                      *testing.T
	approved                               standardV2SignedPairedClose
	prep                                   standardV2PairedCloseCandidate
	evidence                               wallet.PairedCloseEvidence
	effect                                 string
	prepared, executed, reads              int
	active, pending, lose, unfunded, wrong bool
}

func (w *heldCloseWalletFixture) PreparePairedClose(_ context.Context, l wallet.Lease, in wallet.PairedCloseProof) (wallet.PairedCloseEvidence, error) {
	w.prepared++
	if json.Unmarshal(in.Candidate, &w.prep) != nil || in.CandidateDigest != standardV2Hash(w.prep) || w.prep.Pair != w.approved.Approval.Pair {
		return wallet.PairedCloseEvidence{}, wallet.ErrAuthority
	}
	var a standardV2PairedCloseApproval
	if json.Unmarshal(in.Approval, &a) != nil || a != w.approved.Approval || len(in.ApprovalSignature) != 64 {
		return wallet.PairedCloseEvidence{}, wallet.ErrAuthority
	}
	w.evidence = wallet.PairedCloseEvidence{EffectID: w.effect, EvidenceID: "isolated-paired-close-proof", TradeID: w.prep.TradeID, CandidateDigest: in.CandidateDigest}
	return w.evidence, nil
}
func (w *heldCloseWalletFixture) LookupPairedClose(_ context.Context, l wallet.Lease, in wallet.PairedCloseLookup) (wallet.PairedCloseCommit, error) {
	w.reads++
	if in.Symbol != w.approved.Approval.Pair.Scope.Symbol || in.EffectID != w.effect {
		return wallet.PairedCloseCommit{}, wallet.ErrAuthority
	}
	var out wallet.PairedCloseCommit
	if w.pending {
		return out, wallet.ErrUnknown
	}
	gen := w.approved.Approval.Pair.Scope.Epoch
	if !w.active {
		return wallet.PairedCloseCommit{State: "absent", EffectID: w.effect, WriterGeneration: gen}, nil
	}
	out = wallet.PairedCloseCommit{State: "committed", EffectID: w.effect, EvidenceID: w.evidence.EvidenceID, TradeID: w.evidence.TradeID,
		CandidateDigest: w.evidence.CandidateDigest, PriceRaw: w.prep.PriceRaw, QtyRaw: w.prep.QuantityRaw, ExecutedAt: w.prep.ExecutedAt, WriterGeneration: gen}
	if w.wrong {
		out.PriceRaw++
	}
	return out, nil
}
func (w *heldCloseWalletFixture) ExecutePairedClose(_ context.Context, l wallet.Lease, c wallet.Command) (wallet.Receipt, error) {
	w.executed++
	if c.EffectID != w.effect || c.EvidenceID != w.evidence.EvidenceID {
		return wallet.Receipt{}, wallet.ErrAuthority
	}
	if w.unfunded {
		return wallet.Receipt{}, &wallet.Rejected{Status: 409}
	}
	w.active = true
	if w.lose {
		return wallet.Receipt{}, wallet.ErrUnknown
	}
	return wallet.Receipt{EffectID: c.EffectID, EvidenceID: c.EvidenceID, Kind: c.Kind, Symbol: c.Symbol, Version: 1, Status: "applied"}, nil
}

func TestPrivateHeldPairedCloseReturnsDurableTradeAcrossResumedRead(t *testing.T) {
	p := standardPairedFixture()
	pins, v, _ := syntheticPairedCloseApproval(t, p, time.Now().UTC())
	lease, e := wallet.NewLease(p.Scope.Symbol, p.Scope.Writer, p.Scope.Epoch, "fixture-held-close-lease-proof-012345")
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"normal", "lost response", "unfunded", "pending", "bad receipt", "resting Book"} {
		t.Run(mode, func(t *testing.T) {
			w := &heldCloseWalletFixture{t: t, approved: v, effect: p.effectID()}
			if mode == "pending" {
				w.pending = true
			}
			if mode == "lost response" {
				w.lose = true
			}
			if mode == "unfunded" {
				w.unfunded = true
			}
			if mode == "bad receipt" {
				w.wrong = true
			}
			a := standardV2CanonicalPairedClose{w, lease, p.Scope, v, func(context.Context, futuresV2Scope) error { return nil }}
			h := 0
			hld := func() error { h++; return wallet.ErrUnknown }
			legacy := dispatchRegistry(t)
			out, e := applyPrivatePairedClose(t.Context(), legacy, pins, v, a, false, func() bool { return mode != "resting Book" }, hld)
			switch mode {
			case "normal":
				if e != nil || out.Replayed || out.QtyRaw != p.QtyRaw || out.TradeID == "" || w.executed != 1 || w.prepared != 1 || h != 1 {
					t.Fatal("exact native Book close failed", e)
				}
				again, e := applyPrivatePairedClose(t.Context(), legacy, pins, v, a, true, func() bool { return false }, hld)
				if e != nil || !again.Replayed || again.TradeID != out.TradeID || again.EffectID != out.EffectID || w.executed != 1 || w.prepared != 1 {
					t.Fatal("cold authoritative read prepared or executed twice", e)
				}
			case "lost response":
				if !errors.Is(e, wallet.ErrUnknown) || out.TradeID != "" || h != 1 || w.executed != 1 {
					t.Fatal("ambiguous response was published", e)
				}
				again, e := applyPrivatePairedClose(t.Context(), legacy, pins, v, a, true, func() bool { return false }, hld)
				if e != nil || !again.Replayed || again.TradeID != w.prep.TradeID || w.executed != 1 || w.prepared != 1 {
					t.Fatal("lost response not reconciled from original trade", e)
				}
			case "unfunded":
				if e == nil || out.TradeID != "" || w.active || w.executed != 1 {
					t.Fatal("unfunded close was accepted", e)
				}
			case "pending", "resting Book":
				if e == nil || out.TradeID != "" || w.prepared != 0 || w.executed != 0 {
					t.Fatal("new close attempted for pending or competing resting order", e)
				}
			case "bad receipt":
				if !errors.Is(e, wallet.ErrUnknown) || out.TradeID != "" || h != 1 || w.executed != 1 {
					t.Fatal("wrong trade audit exposed successful Book outcome", e)
				}
			}
		})
	}
}
