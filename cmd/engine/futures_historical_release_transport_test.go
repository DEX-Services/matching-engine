package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"strings"
	"testing"
	"time"
)

func TestHistoricalReleaseTransportOneAttemptAndRecoveryOnly(t *testing.T) {
	now := time.Now().Unix()
	s := standardExecutionScope()
	d := strings.Repeat("a", 64)
	token := strings.Repeat("c", 43)
	p := wallet.HistoricalReleasePlanV1{Version: 1, Lane: wallet.NativeStockPlanLaneV1, ActionRef: "historical-action", EffectID: "historical-effect", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, OwnerID: "fixture-owner", ClientID: "fixture-client", OrderVersion: 2, OriginalPlanSHA256: d, OriginalReserveReceiptSHA256: strings.Repeat("b", 64), OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d, RemainingQtyRaw: 5, RiskRaw: 2, PositionFeeRaw: 1, Asset: "BI2XUSD", CustodyRef: "fixture-custody", CustodyVersion: 1, CustodySHA256: d, TotalRaw: "20", HeldRaw: "10", OriginalWriterID: s.Writer, OriginalWriterGeneration: s.Epoch, SourceSequence: 5, BookSequence: 4, SourceSHA256: d, BookSHA256: d, ReleaseAuthorityRef: "release-only", ReleaseAuthoritySHA256: d, CancelWriterID: "cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: v3RecoveryTestDigest([]byte(token)), CheckpointRef: "cancel-checkpoint", ObservedUnix: now - 5, ExpiresUnix: now + 25}
	p.OrderID = wallet.OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID)
	mk := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	owner, release, cp, recovery := mk(1), mk(2), mk(3), mk(4)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	makeReq := func(p wallet.HistoricalReleasePlanV1) (wallet.HistoricalReleaseCancelRequestV1, wallet.HistoricalReleasePinV1) {
		plan, e := wallet.EncodeHistoricalReleasePlanV1(p)
		if e != nil {
			t.Fatal(e)
		}
		sg := func(k ed25519.PrivateKey, role string) []byte {
			return ed25519.Sign(k, append([]byte(wallet.HistoricalReleaseDomainV1+role+"\n"), plan...))
		}
		return wallet.HistoricalReleaseCancelRequestV1{Symbol: p.Symbol, Plan: plan, OwnerSignature: sg(owner, "owner"), ReleaseSignature: sg(release, "release"), CheckpointSignature: sg(cp, "checkpoint")}, wallet.HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner", ReleaseSignerRef: "release", CheckpointSignerRef: "checkpoint", Owner: pub(owner), Release: pub(release), Checkpoint: pub(cp), Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, WriterGeneration: p.CancelWriterGeneration, LatestExpiryUnix: p.ExpiresUnix}
	}
	request, orig := makeReq(p)
	l, e := wallet.NewHistoricalReleaseLeaseV1(p.Lane, p.ReleaseRef, p.Symbol, p.ReleaseAuthorityRef, p.CancelWriterID, p.ReleaseEpoch, p.CancelWriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/release-only/matcher", false)
	cfg := wallet.HistoricalReleaseClientConfigV1{TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/release-only/wallet", WriterURI: "spiffe://fixture.local/release-only/matcher", Symbol: p.Symbol, Writer: p.CancelWriterID, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: d, Original: orig, OrderID: p.OrderID, ActionRef: p.ActionRef, CurrentAuthorityRef: p.ReleaseAuthorityRef, CurrentLatestExpiryUnix: now + 35, CurrentRelease: wallet.HistoricalReleaseSignerPinV1{Ref: "release", Key: pub(release)}, CurrentCheckpoint: wallet.HistoricalReleaseSignerPinV1{Ref: "checkpoint", Key: pub(cp)}, Recovery: wallet.HistoricalReleaseSignerPinV1{Ref: "recovery", Key: pub(recovery)}, ExecuteEnabled: true}
	c, e := wallet.NewHistoricalReleaseClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	bad := cfg
	bad.Recovery = bad.CurrentRelease
	if x, e := wallet.NewHistoricalReleaseClientV1(bad); e == nil {
		if x != nil {
			x.Close()
		}
		t.Fatal("recovery signer reused")
	}
	badReq := request
	badReq.OwnerSignature = bytes.Clone(badReq.OwnerSignature)
	badReq.OwnerSignature[0] ^= 1
	if a, e := newStandardHistoricalReleaseTransportAttempt(c, l, badReq); e == nil || a != nil {
		t.Fatal("bad original consent accepted")
	}
	gate, e := newStandardHistoricalReleaseTransportAttempt(c, l, request)
	if e != nil {
		t.Fatal(e)
	}
	sends := 0
	gate.send = func(ctx context.Context, lease wallet.HistoricalReleaseLeaseV1, r wallet.HistoricalReleaseCancelRequestV1) (wallet.HistoricalReleaseSubmittedOriginalV1, error) {
		sends++
		if ctx.Err() != nil || !lease.MatchesCommitment(p.CancelLeaseSHA256) || !bytes.Equal(r.Plan, request.Plan) {
			t.Fatal("one exact release-only send")
		}
		return wallet.HistoricalReleaseSubmittedOriginalV1{}, wallet.ErrUnknown
	}
	if digest, e := gate.submit(t.Context()); e != wallet.ErrUnknown || digest != v3RecoveryTestDigest(request.Plan) || sends != 1 {
		t.Fatal("unknown original identity", e)
	}
	if digest, e := gate.submit(t.Context()); e != wallet.ErrUnknown || digest != v3RecoveryTestDigest(request.Plan) || sends != 1 {
		t.Fatal("ambiguous release-only retried", e)
	}
	// Rotate only the separate release role authority; expired historical
	// original approval may be read, never submitted with the new capability.
	p.ObservedUnix, p.ExpiresUnix = now-30, now-20
	oldReq, oldPin := makeReq(p)
	cfg.Original = oldPin
	cfg.ExecuteEnabled = false
	cfg.CurrentAuthorityRef = "current-release-only"
	cfg.TLS.Writer = "current-cancel-writer"
	currentToken := strings.Repeat("d", 43)
	cur, e := wallet.NewHistoricalReleaseLeaseV1(p.Lane, p.ReleaseRef, p.Symbol, cfg.CurrentAuthorityRef, cfg.TLS.Writer, p.ReleaseEpoch, p.CancelWriterGeneration+1, currentToken)
	if e != nil {
		t.Fatal(e)
	}
	readOnly, e := wallet.NewHistoricalReleaseClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer readOnly.Close()
	old, e := newStandardHistoricalReleaseTransportAttempt(readOnly, cur, oldReq)
	if e != nil {
		t.Fatal("historical recovery-only binder", e)
	}
	old.send = gate.send
	if digest, e := old.submit(t.Context()); e == nil || digest != "" || sends != 1 || old.used {
		t.Fatal("expired old action admitted for new mutation")
	}
	cfg.ExecuteEnabled = true
	if x, e := wallet.NewHistoricalReleaseClientV1(cfg); e == nil {
		if x != nil {
			x.Close()
		}
		t.Fatal("rotated old original enabled for execution")
	}
}
