package main

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestBI2XHeldClosePolicyDoesNotExpandStandardOrSignedScope(t *testing.T) {
	now := time.Now().UTC()
	scope := futuresV2Scope{Symbol: standardV2BI2XContract, Release: "btc-eth-and-platform", Writer: "independent-writer", Checkpoint: "proof-checkpoint", Epoch: 15}
	pair := standardV2ClosePair{Scope: scope, QtyRaw: 100, LongMaker: true,
		Long:  standardV2CloseLeg{LotID: "long-lot", Account: "long-account", OrderID: "long-close", Version: 1, LimitRaw: 110},
		Short: standardV2CloseLeg{LotID: "short-lot", Account: "short-account", OrderID: "short-close", Version: 1, LimitRaw: 110}}
	pins, v, priv := syntheticPairedCloseApproval(t, pair, now)
	l := &bi2xHeldCloseLane{pins: pins}
	if verifyStandardV2PairedCloseApproval(pins, v, now) == nil || !l.verify(v) {
		t.Fatal("shared close accidentally entered standard scope or failed dedicated exact policy")
	}
	for _, edit := range []func(*standardV2PairedCloseApproval){
		func(a *standardV2PairedCloseApproval) { a.OrderType = "MARKET" },
		func(a *standardV2PairedCloseApproval) { a.MarginMode = "CROSS" },
		func(a *standardV2PairedCloseApproval) { a.FullLot = false },
		func(a *standardV2PairedCloseApproval) { a.MakerClosingFee = 1 },
		func(a *standardV2PairedCloseApproval) { a.ShortConsentRef = a.LongConsentRef },
		func(a *standardV2PairedCloseApproval) { a.Pair.Long.Version++ },
		func(a *standardV2PairedCloseApproval) { a.Pair.Scope.Checkpoint = "foreign-checkpoint" },
		func(a *standardV2PairedCloseApproval) { a.Expires = now.Unix() },
	} {
		bad := v
		edit(&bad.Approval)
		bad.Signature = ed25519.Sign(priv, standardV2PairedCloseApprovalBytes(bad.Approval))
		if l.verify(bad) {
			t.Fatal("correctly signed but disallowed paired-close scope accepted")
		}
	}
}
