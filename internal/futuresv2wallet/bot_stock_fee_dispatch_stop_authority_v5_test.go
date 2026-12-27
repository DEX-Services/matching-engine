package futuresv2wallet

import (
	"bytes"
	"testing"
)

func stockFeeStopSignedFixtureV5(t *testing.T) (StockFeeBotDispatchStopPinsV5, StockFeeBotDispatchStopProofV5, int64) {
	t.Helper()
	pins, raw, _, now := stockFeeBotPositiveMatcherFixtureV5(t)
	req, err := DecodeStockFeeBotPositivePrivateRequestV5(raw)
	if err != nil {
		t.Fatal(err)
	}
	f := struct {
		pins    StockFeeBotPositivePrivatePinsV5
		request StockFeeBotPositivePrivateRequestV5
		now     int64
	}{pins, req, now}
	r := f.pins.Registry.Scope
	var rawReg stockFeeBotCurrentRegistryOriginalV5
	var rd stockFeeBotRegistryReadV5
	if !ownerModeDecodeV3(f.request.RegistryCurrentOriginal, &rawReg, 20<<20) || !ownerModeDecodeV3(rawReg.RegistryReadProof, &rd, 16384) {
		t.Fatal("signed registry original")
	}
	authority, ak := v8FixtureSigner(196, "paid-dispatch-independent-issuer")
	observer, ok := v8FixtureSigner(197, "paid-dispatch-independent-observer")
	a := StockFeeBotDispatchStopAuthorityV5{Version: 1, Kind: StockFeeBotDispatchAdmissionKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", Role: StockFeeBotDispatchAdmissionRoleV5,
		RootSHA256: r.Root.RootSHA256, LaneEnrollmentSHA256: r.LaneEnrollmentSHA256, ClaimSHA256: rd.DurableChildClaimSHA256, RegistryProofSHA256: r.RegistryReadProofSHA256,
		RegistrySnapshotSHA256: r.RegistrySnapshotSHA256, DispatchSHA256: ownerModeDigestV3(f.request.DispatchOriginal), OwnerID: r.Root.OwnerID,
		PlanRef: f.pins.Publication.PlanRef, OrderID: r.OrderID, ClientID: r.ClientID, WorkerID: r.WorkerID, WorkerGeneration: r.WorkerGeneration, WorkerLeaseSHA256: r.WorkerLeaseSHA256,
		WriterID: r.Head.WriterID, WriterGeneration: r.Head.WriterGeneration, WriterLeaseSHA256: r.Head.LeaseSHA256, ReleaseRef: r.Root.ReleaseRef, ReleaseEpoch: r.Root.ReleaseEpoch, Symbol: r.Root.Symbol,
		ExpectedRevision: rd.Revision, ApprovalRef: "paid-dispatch-independent-approval", SignerRef: authority.Ref, SignerKeySHA256: ownerModeDigestV3(authority.Key), Nonce: "dispatch-nonce",
		ObservedUnix: f.now - 2, ExpiresUnix: min(f.now+4, r.RegistryReadExpiresUnix)}
	ar := feeRecoveryTestRawV5(t, a)
	row := StockFeeBotDispatchStopRowV5{Version: 1, Kind: StockFeeBotDispatchRowKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", AuthorityOriginal: ar, AuthoritySignature: v8FixtureSign(ak, StockFeeBotDispatchAdmissionDomainV5, ar),
		Revision: a.ExpectedRevision + 1, RegisteredUnix: f.now - 1, TransactionID: "4294967301"}
	rr := feeRecoveryTestRawV5(t, row)
	o := StockFeeBotDispatchStopCommittedV5{Version: 1, Kind: StockFeeBotDispatchCommittedKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", Role: StockFeeBotDispatchCommittedRoleV5,
		ApprovalRef: "paid-dispatch-independent-observe-approval", SignerRef: observer.Ref, SignerKeySHA256: ownerModeDigestV3(observer.Key), Nonce: "observe-nonce",
		RowSHA256: ownerModeDigestV3(rr), AuthoritySHA256: ownerModeDigestV3(ar), RootSHA256: a.RootSHA256, TransactionID: row.TransactionID, Revision: row.Revision, RegisteredUnix: row.RegisteredUnix,
		ObservedUnix: f.now, ExpiresUnix: a.ExpiresUnix}
	or := feeRecoveryTestRawV5(t, o)
	p := StockFeeBotDispatchStopPinsV5{Expected: a, Registry: f.pins.Registry, Authority: authority, Observer: observer, ObserverApprovalRef: o.ApprovalRef, RegistryDecisionUnix: rd.ObservedUnix, ApprovedUntilUnix: a.ExpiresUnix,
		AdditionalAuthorities: []OwnerFeeSignerPinV1{f.pins.Preadmission.Signer}, AdditionalApprovalRefs: []string{f.pins.Preadmission.ApprovalRef}}
	return p, StockFeeBotDispatchStopProofV5{RegistryOriginal: f.request.RegistryCurrentOriginal, DispatchOriginal: f.request.DispatchOriginal, RowOriginal: rr, ObserverOriginal: or, ObserverSignature: v8FixtureSign(ok, StockFeeBotDispatchCommittedDomainV5, or)}, f.now
}
func TestStockFeeBotDispatchStopCommittedV5(t *testing.T) {
	for _, mode := range []string{"valid", "bad-observer-signature", "bad-registry-time", "bad-root", "prior-role-alias", "observer-role-alias", "bad-row", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			p, proof, now := stockFeeStopSignedFixtureV5(t)
			switch mode {
			case "bad-observer-signature":
				proof.ObserverSignature = bytes.Clone(proof.ObserverSignature)
				proof.ObserverSignature[0] ^= 1
			case "bad-registry-time":
				p.RegistryDecisionUnix++
			case "bad-root":
				p.Expected.RootSHA256 = ownerModeDigestV3([]byte("other"))
			case "prior-role-alias":
				p.AdditionalApprovalRefs = append(p.AdditionalApprovalRefs, p.Expected.ApprovalRef)
			case "observer-role-alias":
				p.Observer = p.Authority
			case "bad-row":
				proof.RowOriginal = bytes.Clone(proof.RowOriginal)
				proof.RowOriginal[0] ^= 1
			case "expiry":
				now = p.Expected.ExpiresUnix
			}
			v, e := VerifyStockFeeBotDispatchStopCommittedV5(p, proof, now)
			a, r, _, ret, ok := v.OriginalsAt(now)
			if mode != "valid" {
				if e == nil || ok {
					t.Fatal("undeserved committed proof")
				}
				return
			}
			if e != nil || !ok || a != p.Expected || !bytes.Equal(ret.RowOriginal, proof.RowOriginal) || r.TransactionID != "4294967301" {
				t.Fatal("complete signed local admission not retained", e)
			}
		})
	}
}
func TestStockFeeBotDispatchStopHistoricalPairV5(t *testing.T) {
	p, proof, now := stockFeeStopSignedFixtureV5(t)
	prior := p.Expected
	old := proof
	stop, sk := v8FixtureSigner(198, "paid-stop-independent-signer")
	observer, ok := v8FixtureSigner(197, p.Observer.Ref)
	a := prior
	a.Kind, a.Role = StockFeeBotDispatchStopKindV5, StockFeeBotDispatchStopRoleV5
	a.AdmissionSHA256 = ownerModeDigestV3(old.RowOriginal)
	a.ApprovalRef, a.SignerRef, a.SignerKeySHA256, a.Nonce = "separate-stop-approval", stop.Ref, ownerModeDigestV3(stop.Key), "stop-nonce"
	a.ObservedUnix, a.ExpiresUnix = now+120, now+145
	ar := feeRecoveryTestRawV5(t, a)
	row := StockFeeBotDispatchStopRowV5{Version: 1, Kind: StockFeeBotDispatchRowKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", AuthorityOriginal: ar, AuthoritySignature: v8FixtureSign(sk, StockFeeBotDispatchStopDomainV5, ar),
		Revision: a.ExpectedRevision + 1, RegisteredUnix: a.ObservedUnix, TransactionID: "4294967302"}
	rr := feeRecoveryTestRawV5(t, row)
	o := StockFeeBotDispatchStopCommittedV5{Version: 1, Kind: StockFeeBotDispatchCommittedKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", Role: StockFeeBotDispatchCommittedRoleV5, ApprovalRef: p.ObserverApprovalRef, SignerRef: observer.Ref, SignerKeySHA256: ownerModeDigestV3(observer.Key), Nonce: "stop-observer-nonce", RowSHA256: ownerModeDigestV3(rr), AuthoritySHA256: ownerModeDigestV3(ar), RootSHA256: a.RootSHA256, TransactionID: row.TransactionID, Revision: row.Revision, RegisteredUnix: row.RegisteredUnix, ObservedUnix: a.ObservedUnix + 1, ExpiresUnix: a.ExpiresUnix}
	or := feeRecoveryTestRawV5(t, o)
	p.PriorExpected, p.PriorAuthority, p.PriorObserver, p.PriorObserverApprovalRef, p.PriorApprovedUntilUnix = &prior, p.Authority, p.Observer, p.ObserverApprovalRef, p.ApprovedUntilUnix
	p.Expected, p.Authority, p.ObserverApprovalRef, p.ApprovedUntilUnix = a, stop, o.ApprovalRef, o.ExpiresUnix
	proof.RowOriginal, proof.ObserverOriginal, proof.ObserverSignature = rr, or, v8FixtureSign(ok, StockFeeBotDispatchCommittedDomainV5, or)
	proof.PriorRowOriginal, proof.PriorObserverOriginal, proof.PriorObserverSignature = old.RowOriginal, old.ObserverOriginal, old.ObserverSignature
	v, e := VerifyStockFeeBotDispatchStopCommittedV5(p, proof, o.ObservedUnix)
	if e != nil {
		t.Fatal("historical exact STOP pair", e)
	}
	got, _, _, _, valid := v.OriginalsAt(o.ObservedUnix)
	if !valid || got.Kind != StockFeeBotDispatchStopKindV5 {
		t.Fatal("verified STOP original missing")
	}
	for _, mode := range []string{"authority-reused-nonce", "observer-reused-nonce", "observer-reused-prior-authority-nonce", "other-historian-approval"} {
		t.Run(mode, func(t *testing.T) {
			changed, changedRow, changedObserver := a, row, o
			switch mode {
			case "authority-reused-nonce":
				changed.Nonce = prior.Nonce
			case "observer-reused-nonce":
				changedObserver.Nonce = "observe-nonce"
			case "observer-reused-prior-authority-nonce":
				changedObserver.Nonce = prior.Nonce
			case "other-historian-approval":
				changedObserver.ApprovalRef = "different-historical-approval"
			}
			changedP, changedProof := p, proof
			changedP.Expected = changed
			changedP.ObserverApprovalRef = changedObserver.ApprovalRef
			changedRow.AuthorityOriginal = feeRecoveryTestRawV5(t, changed)
			changedRow.AuthoritySignature = v8FixtureSign(sk, StockFeeBotDispatchStopDomainV5, changedRow.AuthorityOriginal)
			changedProof.RowOriginal = feeRecoveryTestRawV5(t, changedRow)
			changedObserver.RowSHA256 = ownerModeDigestV3(changedProof.RowOriginal)
			changedObserver.AuthoritySHA256 = ownerModeDigestV3(changedRow.AuthorityOriginal)
			changedProof.ObserverOriginal = feeRecoveryTestRawV5(t, changedObserver)
			changedProof.ObserverSignature = v8FixtureSign(ok, StockFeeBotDispatchCommittedDomainV5, changedProof.ObserverOriginal)
			if _, e := VerifyStockFeeBotDispatchStopCommittedV5(changedP, changedProof, o.ObservedUnix); e == nil {
				t.Fatal("fully re-signed reused prior nonce admitted")
			}
		})
	}
	proof.PriorRowOriginal = nil
	if _, e = VerifyStockFeeBotDispatchStopCommittedV5(p, proof, o.ObservedUnix); e == nil {
		t.Fatal("digest-only prior admission should not qualify")
	}
}
