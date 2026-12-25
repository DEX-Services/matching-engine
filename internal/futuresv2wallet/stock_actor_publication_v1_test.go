package futuresv2wallet

import (
	"bytes"
	"testing"
)

func TestStockActorPublicationAdmissionClaimReceiptV1(t *testing.T) {
	for _, actor := range []string{"OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL"} {
		t.Run(actor, func(t *testing.T) {
			r, review, raw := unionOldFixtureV1(t, actor, true)
			h := r.Head
			k := StockActorPublicationKeyV1{1, StockActorPublicationLaneV1, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, r.DispatchNo, r.Actor, r.ItemRef, r.NativeTxID, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256}
			key, e := EncodeStockActorPublicationKeyV1(k)
			if e != nil {
				t.Fatal(e)
			}
			headers, headersRaw, e := StockActorPublicationHeadersV1(key, r.Destination)
			if e != nil || len(headers) != 4 || headers[0].Value != ownerModeDigestV3(key) || headers[3].Value != "2" {
				t.Fatal("canonical ordered headers", e)
			}
			signer, verifier := protectPinV1(3, "independent-publication-admission"), protectPinV1(4, "independent-broker-verifier")
			proof := []byte(`{"independentlyVerifiedOriginal":"synthetic fixture only"}`)
			a := StockActorPublicationAdmissionV1{Version: 1, Role: StockActorPublicationAdmissionRoleV1, SignerRef: signer.Ref, ApprovalRef: "publisher-approval", Purpose: "CLAIM", AttemptRef: "one-attempt", ReviewApprovalRef: review.ReadApprovalRef, ReviewApprovalSHA256: review.ReadApprovalSHA256, ReviewSHA256: ownerModeDigestV3(raw), IndependentOriginalProofSHA256: ownerModeDigestV3(proof), KeySHA256: ownerModeDigestV3(key), HeadersSHA256: ownerModeDigestV3(headersRaw), Head: h, GrantEpoch: r.GrantEpoch, GrantSHA256: r.GrantSHA256, Destination: r.Destination, PreviousDispatch: r.PreviousDispatch, PreviousEventSHA256: r.PreviousEventSHA256, PreviousReceiptSHA256: rnTestHash("actual prior independent broker receipt"), ProducerRef: "independent-producer", ReceiptVerifierRef: verifier.Ref, ReceiptVerifierKeySHA256: ownerModeDigestV3(verifier.Key), ClusterID: "approved-cluster", Topic: StockActorPublicationTopicPrefixV1 + "btc", Partition: 0, IssuedUnix: 105, ExpiresUnix: 114}
			pin := StockActorPublicationAdmissionPinV1{review, a, signer, verifier}
			approve := func(a StockActorPublicationAdmissionV1) (StockActorPublicationAdmissionPinV1, StockActorPublicationAdmissionInputsV1) {
				ap := recoveryJSONV3(t, a)
				p := pin
				p.Expected = a
				return p, StockActorPublicationAdmissionInputsV1{ap, protectSignV1(3, StockActorPublicationAdmissionDomainV1, ap), raw, proof, key}
			}
			pin, in := approve(a)
			ad, e := VerifyStockActorPublicationAdmissionV1(pin, in, 106)
			if e != nil {
				t.Fatal("signed admission", e)
			}
			claimRequest := StockActorPublicationClaimRequestV1{h.Symbol, in}
			if q, e := DecodeStockActorPublicationClaimRequestV1(recoveryJSONV3(t, claimRequest)); e != nil || q.Symbol != h.Symbol || !bytes.Equal(q.Admission.KeyOriginal, key) {
				t.Fatal("canonical protected claim request", e)
			}
			if _, e := DecodeStockActorPublicationClaimRequestV1(recoveryJSONV3(t, StockActorPublicationClaimRequestV1{"BI2X-BI2XUSD", in})); e == nil {
				t.Fatal("BI2X claim fallback")
			}
			if stockActorTopicV1(StockActorPublicationTopicPrefixV1+"bad.topic") || stockActorTopicV1(StockActorPublicationTopicPrefixV1+"bad_topic") {
				t.Fatal("unsupported legacy broker grammar widened")
			}
			claim := StockActorPublicationClaimV1{1, "CLAIMED", a.AttemptRef, a.ApprovalRef, "91", 106, key, headersRaw, r.EventOriginal, a.ReviewSHA256, a.GrantEpoch, a.GrantSHA256, a.PreviousDispatch, a.PreviousEventSHA256, a.PreviousReceiptSHA256, a.ExpiresUnix}
			got, e := DecodeStockActorPublicationClaimV1(recoveryJSONV3(t, claim), ad, 106)
			if e != nil || got.Status != "CLAIMED" {
				t.Fatal("fresh native reply shape", e)
			}
			claim.Status = "RECONCILE_ONLY"
			got, e = DecodeStockActorPublicationClaimV1(recoveryJSONV3(t, claim), ad, 107)
			if e != nil || got.Status != "RECONCILE_ONLY" {
				t.Fatal("original reconcile-only reply", e)
			}
			badClaim := claim
			badClaim.AttemptRef = "different-attempt"
			if _, e = DecodeStockActorPublicationClaimV1(recoveryJSONV3(t, badClaim), ad, 107); e == nil {
				t.Fatal("wrong original attempt")
			}
			badClaim = claim
			badClaim.EventOriginal = []byte("reconstructed")
			if _, e = DecodeStockActorPublicationClaimV1(recoveryJSONV3(t, badClaim), ad, 107); e == nil {
				t.Fatal("wrong original event")
			}
			badIn := in
			badIn.IndependentOriginalProof = []byte("{}")
			if _, e = VerifyStockActorPublicationAdmissionV1(pin, badIn, 106); e == nil {
				t.Fatal("review proof substituted")
			}
			badIn = in
			badIn.ApprovalSignature = bytes.Clone(in.ApprovalSignature)
			badIn.ApprovalSignature[0] ^= 1
			if _, e = VerifyStockActorPublicationAdmissionV1(pin, badIn, 106); e == nil {
				t.Fatal("unsigned review cannot authorize")
			}
			for _, ref := range []string{review.CurrentCheckpointSigner.Ref, review.ReadApprovalSignerRef} {
				alias := a
				alias.ProducerRef = ref
				ap, ai := approve(alias)
				if _, e = VerifyStockActorPublicationAdmissionV1(ap, ai, 106); e == nil {
					t.Fatal("producer aliases independent current approval")
				}
			}
			badA := a
			badA.GrantEpoch++
			bp, bi := approve(badA)
			if _, e = VerifyStockActorPublicationAdmissionV1(bp, bi, 106); e == nil {
				t.Fatal("rotated grant")
			}
			current := a
			current.ApprovalRef = "receipt-approval"
			current.ClaimApprovalRef = a.ApprovalRef
			current.Purpose = "RECEIPT"
			current.IssuedUnix = 109

			observation := StockActorPublicationReadbackProofV1{1, StockActorPublicationReadbackRoleV1, verifier.Ref, current.ApprovalRef, a.ApprovalRef, a.AttemptRef, a.GrantEpoch, a.GrantSHA256, a.Destination, a.ProducerRef, a.ClusterID, a.Topic, 0, 40, key, r.EventOriginal, headersRaw, 108, "independent-durable-observation"}
			bro := recoveryJSONV3(t, observation)
			rc := StockActorPublicationReceiptV1{1, StockActorPublicationReceiptRoleV1, verifier.Ref, a.ApprovalRef, a.AttemptRef, current.ApprovalRef, a.GrantEpoch, a.GrantSHA256, a.Destination, a.KeySHA256, k.EventSHA256, a.ProducerRef, a.ClusterID, a.Topic, 0, 40, a.KeySHA256, k.EventSHA256, a.HeadersSHA256, ownerModeDigestV3(bro), 108, 112}
			receiptInputs := func(rr StockActorPublicationReceiptV1, proof []byte) StockActorPublicationReceiptInputsV1 {
				orig := recoveryJSONV3(t, rr)
				return StockActorPublicationReceiptInputsV1{orig, protectSignV1(4, StockActorPublicationReceiptDomainV1, orig), proof}
			}
			ri := receiptInputs(rc, bro)
			current.ReceiptEvidenceSHA256 = ownerModeDigestV3(append(append([]byte(StockActorPublicationReceiptDomainV1), ri.ReceiptOriginal...), ri.ReceiptSignature...))
			current.ReadbackProofSHA256 = ownerModeDigestV3(bro)
			receiptPin, receiptAd := approve(current)
			rad, e := VerifyStockActorPublicationAdmissionV1(receiptPin, receiptAd, 109)
			if e != nil {
				t.Fatal("distinct current approval of exact already signed receipt", e)
			}

			importRequest := StockActorPublicationReceiptImportRequestV1{h.Symbol, receiptAd, ri}
			if q, e := DecodeStockActorPublicationReceiptImportRequestV1(recoveryJSONV3(t, importRequest)); e != nil || !bytes.Equal(q.Receipt.ReceiptOriginal, ri.ReceiptOriginal) {
				t.Fatal("canonical protected receipt import", e)
			}
			if _, e := DecodeStockActorPublicationClaimRequestV1(recoveryJSONV3(t, importRequest)); e == nil {
				t.Fatal("receipt request accepted by claim")
			}
			if _, e := DecodeStockActorPublicationReceiptImportRequestV1(recoveryJSONV3(t, claimRequest)); e == nil {
				t.Fatal("claim request accepted by receipt")
			}
			vr, e := VerifyStockActorPublicationReceiptV1(receiptPin, rad, ri, 109)
			if e != nil {
				t.Fatal("exact independent durable observation receipt", e)
			}
			_, _, _, digest, _, ok := vr.Originals()
			if !ok {
				t.Fatal("missing receipt evidence")
			}
			ack := StockActorPublicationAckV1{1, "ACK_RECORDED", a.AttemptRef, a.ApprovalRef, current.ApprovalRef, k.DispatchNo, a.KeySHA256, k.EventSHA256, digest, "92"}
			if _, e = DecodeStockActorPublicationAckV1(recoveryJSONV3(t, ack), rad, vr, 109); e != nil {
				t.Fatal("native ACK receipt reply shape", e)
			}
			ack.Status = "ACK_REPLAYED"
			if _, e = DecodeStockActorPublicationAckV1(recoveryJSONV3(t, ack), rad, vr, 109); e != nil {
				t.Fatal("immutable ACK replay", e)
			}
			ack.DispatchNo++
			if _, e = DecodeStockActorPublicationAckV1(recoveryJSONV3(t, ack), rad, vr, 109); e == nil {
				t.Fatal("skipped cursor")
			}
			badObs := observation
			badObs.HeadersOriginal = []byte("different")
			mal := recoveryJSONV3(t, badObs)
			badRC := rc
			badRC.IndependentReadbackProofSHA256 = ownerModeDigestV3(mal)
			if _, e = VerifyStockActorPublicationReceiptV1(receiptPin, rad, receiptInputs(badRC, mal), 109); e == nil {
				t.Fatal("signed wrong actual observed headers")
			}
			badObs = observation
			badObs.StoreObservationRef = ""
			mal = recoveryJSONV3(t, badObs)
			badRC = rc
			badRC.IndependentReadbackProofSHA256 = ownerModeDigestV3(mal)
			if _, e = VerifyStockActorPublicationReceiptV1(receiptPin, rad, receiptInputs(badRC, mal), 109); e == nil {
				t.Fatal("missing durable observation ref")
			}
			badRC = rc
			badRC.Offset++
			if _, e = VerifyStockActorPublicationReceiptV1(receiptPin, rad, receiptInputs(badRC, bro), 109); e == nil {
				t.Fatal("offset substituted")
			}
			if _, e = VerifyStockActorPublicationReceiptV1(receiptPin, rad, ri, 112); e == nil {
				t.Fatal("expired receipt")
			}
			if _, e = VerifyStockActorPublicationReceiptV1(pin, ad, ri, 109); e == nil {
				t.Fatal("publisher cannot import")
			}
		})
	}
}
