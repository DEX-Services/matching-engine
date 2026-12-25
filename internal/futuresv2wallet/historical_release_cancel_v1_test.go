package futuresv2wallet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

func TestHistoricalReleaseOnlyV1(t *testing.T) {
	d := func(s string) string { return ownerModeDigestV3([]byte(s)) }
	p := HistoricalReleasePlanV1{Version: 1, Lane: "STOCK_FEE_V1", ActionRef: "historical-action", EffectID: "historical-effect", ReleaseRef: "original-release", ReleaseEpoch: 4, Symbol: "BTC-BI2XUSD", OwnerID: "owner-a", ClientID: "client-a", OrderVersion: 8, OriginalPlanSHA256: d("old plan"), OriginalReserveReceiptSHA256: d("old reserve"), OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d("original terms"), OriginalFeeTermsSHA256: d("original fee escrow"), RemainingQtyRaw: 3000000, RiskRaw: 300, PositionFeeRaw: 51, OpeningFeeRaw: 17, Asset: "BI2XUSD", CustodyRef: "original-custody", CustodyVersion: 6, CustodySHA256: d("current custody"), TotalRaw: "1000", HeldRaw: "468", OriginalWriterID: "old-writer", OriginalWriterGeneration: 10, SourceSequence: 22, BookSequence: 21, SourceSHA256: d("old physical source"), BookSHA256: d("current book"), ReleaseAuthorityRef: "current-release-only", ReleaseAuthoritySHA256: d("new independent release only"), CancelWriterID: "new-cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: d("current cancel lease"), CheckpointRef: "current-checkpoint", ObservedUnix: 100, ExpiresUnix: 110}
	id, _ := json.Marshal([4]string{p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID})
	p.OrderID = "v2-" + d(string(id))
	raw, e := EncodeHistoricalReleasePlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	mk := func(s string) (ed25519.PublicKey, ed25519.PrivateKey) {
		z := sha256.Sum256([]byte(s))
		k := ed25519.NewKeyFromSeed(z[:])
		return k.Public().(ed25519.PublicKey), k
	}
	owner, okey := mk("synthetic owner")
	release, rkey := mk("synthetic release")
	checkpoint, ckey := mk("synthetic checkpoint")
	pin := HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner-sign", ReleaseSignerRef: "release-sign", CheckpointSignerRef: "checkpoint-sign", Owner: owner, Release: release, Checkpoint: checkpoint, Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, WriterGeneration: p.CancelWriterGeneration, LatestExpiryUnix: 111}
	sign := func(k ed25519.PrivateKey, role string, b []byte) []byte {
		return ed25519.Sign(k, append([]byte(HistoricalReleaseDomainV1+role+"\n"), b...))
	}
	proof := HistoricalReleaseProofV1{sign(okey, "owner", raw), sign(rkey, "release", raw), sign(ckey, "checkpoint", raw)}
	if _, e = VerifyHistoricalReleasePlanV1(raw, proof, pin, 105); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyHistoricalReleasePlanV1(raw, proof, pin, 110); e == nil {
		t.Fatal("expired CURRENT release consent accepted")
	}
	for _, mut := range []func(*HistoricalReleasePlanV1){func(q *HistoricalReleasePlanV1) { q.OrderVersion++ }, func(q *HistoricalReleasePlanV1) { q.CustodyVersion++ }, func(q *HistoricalReleasePlanV1) { q.CancelLeaseSHA256 = d("different lease") }, func(q *HistoricalReleasePlanV1) { q.OriginalPolicySHA256 = d("repriced policy") }, func(q *HistoricalReleasePlanV1) { q.OpeningFeeRaw++ }, func(q *HistoricalReleasePlanV1) { q.OwnerID = "other-owner" }} {
		q := p
		mut(&q)
		b, _ := EncodeHistoricalReleasePlanV1(q)
		if _, e := VerifyHistoricalReleasePlanV1(b, proof, pin, 105); e == nil {
			t.Fatal("changed authorization accepted")
		}
	}
	r := HistoricalReleaseReceiptV1{Version: 1, Lane: p.Lane, PlanSHA256: d(string(raw)), ActionRef: p.ActionRef, EffectID: p.EffectID, OrderID: p.OrderID, OwnerID: p.OwnerID, OrderVersionBefore: p.OrderVersion, OrderVersionAfter: p.OrderVersion + 1, CustodyVersionBefore: p.CustodyVersion, CustodyVersionAfter: p.CustodyVersion + 1, CustodySHA256Before: p.CustodySHA256, CustodySHA256After: d("new native custody"), TotalBeforeRaw: p.TotalRaw, TotalAfterRaw: p.TotalRaw, HeldBeforeRaw: p.HeldRaw, HeldAfterRaw: "100", CanceledQtyRaw: p.RemainingQtyRaw, RiskReleasedRaw: p.RiskRaw, PositionFeeReleasedRaw: p.PositionFeeRaw, OpeningFeeReleasedRaw: p.OpeningFeeRaw, Status: "CANCELED"}
	out, _ := json.Marshal(r)
	if _, e = VerifyHistoricalReleaseReceiptV1(raw, out); e != nil {
		t.Fatal(e)
	}
	for _, mut := range []func(*HistoricalReleaseReceiptV1){func(q *HistoricalReleaseReceiptV1) { q.HeldAfterRaw = "99" }, func(q *HistoricalReleaseReceiptV1) { q.TotalAfterRaw = "999" }, func(q *HistoricalReleaseReceiptV1) { q.OpeningFeeReleasedRaw++ }, func(q *HistoricalReleaseReceiptV1) { q.RevenueRaw = 1 }, func(q *HistoricalReleaseReceiptV1) { q.FeeRaw = 1 }, func(q *HistoricalReleaseReceiptV1) { q.TreasuryRaw = 1 }, func(q *HistoricalReleaseReceiptV1) { q.Status = "FILLED" }, func(q *HistoricalReleaseReceiptV1) { q.CustodyVersionAfter++ }} {
		q := r
		mut(&q)
		b, _ := json.Marshal(q)
		if _, e := VerifyHistoricalReleaseReceiptV1(raw, b); e == nil {
			t.Fatal("non-release-only receipt accepted")
		}
	}
	// Historical policy expiry is intentionally not an authorization field;
	// current release-only approval and original immutable policy identity
	// remain exact. One atom unrelated hold release is always denied.
}
