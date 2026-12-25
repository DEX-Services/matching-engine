package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestStockPublicationPreflightHeldV1(t *testing.T) {
	for _, actor := range []string{"OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL"} {
		t.Run(actor, func(t *testing.T) {
			r, a, raw := unionOldFixtureV1(t, actor, true)
			proof := []byte(`{"retainedProof":"synthetic fixture, not a signature"}`)
			h := r.Head
			p := StockPublicationPreflightPinV1{Mode: StockPublicationActiveReviewModeV1, Active: &a, Reference: StockPublicationPreflightReferenceV1{h.ReleaseRef, h.ReleaseEpoch, h.Symbol, "", r.GrantEpoch, r.GrantSHA256, r.Destination, r.PreviousDispatch, r.PreviousEventSHA256, r.PreviousActor, r.PreviousNativeTxID, r.DispatchNo, r.Actor, r.ItemRef, r.NativeTxID, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256}, NativeReviewSHA256: ownerModeDigestV3(raw), RetainedProofSHA256: ownerModeDigestV3(proof), IndependentProofApprovalRef: "independent-retained-proof", IndependentProofApprovalSHA256: rnTestHash("external proof approval"), ExpiresUnix: 114}
			out, e := EncodeStockPublicationPreflightV1(raw, raw, proof, p, 106)
			if e != nil {
				t.Fatal(e)
			}
			v, e := DecodeStockPublicationPreflightV1(out, p, 106)
			if e != nil || v.PublicationAuthorized || v.AckAuthorized || v.HoldReason != StockPublicationPreflightHoldV1 || !bytes.Equal(v.NativeReviewOriginal, raw) || !bytes.Equal(v.RetainedProofOriginal, proof) {
				t.Fatal("expected exact held preflight", e)
			}
			for _, bad := range []StockPublicationPreflightPinV1{func() StockPublicationPreflightPinV1 { x := p; x.Reference.Actor = "UNKNOWN"; return x }(), func() StockPublicationPreflightPinV1 { x := p; x.Reference.PreviousDispatch = 0; return x }(), func() StockPublicationPreflightPinV1 {
				x := p
				x.Reference.EventSHA256 = rnTestHash("changed event")
				return x
			}(), func() StockPublicationPreflightPinV1 {
				x := p
				x.IndependentProofApprovalSHA256 = a.ReadApprovalSHA256
				return x
			}(), func() StockPublicationPreflightPinV1 {
				x := p
				x.Mode = StockPublicationHistoricalReviewModeV1
				return x
			}()} {
				if _, e = EncodeStockPublicationPreflightV1(raw, raw, proof, bad, 106); e == nil {
					t.Fatal("changed actor/grant/cursor/approval permitted")
				}
			}
			changed := bytes.Clone(raw)
			changed[0] ^= 1
			if _, e = EncodeStockPublicationPreflightV1(raw, changed, proof, p, 106); e == nil {
				t.Fatal("changed second native read accepted")
			}
			if _, e = EncodeStockPublicationPreflightV1(raw, raw, []byte("{}"), p, 106); e == nil {
				t.Fatal("changed retained proof accepted")
			}
			if _, e = DecodeStockPublicationPreflightV1(out, p, 114); e == nil {
				t.Fatal("expired preflight")
			}
			v.PublicationAuthorized = true
			f, _ := json.Marshal(v)
			if _, e = DecodeStockPublicationPreflightV1(f, p, 106); e == nil {
				t.Fatal("publication claimed from review")
			}
			v.PublicationAuthorized = false
			v.AckAuthorized = true
			f, _ = json.Marshal(v)
			if _, e = DecodeStockPublicationPreflightV1(f, p, 106); e == nil {
				t.Fatal("ACK claimed from review")
			}
		})
	}
}
