package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

// Convert existing genuinely verified synthetic reference fixture pins to
// the serializable handoff. Opaque deferred values are deliberately NOT
// serialized; the retained independent raw/prefix proof is supplied.
func retainedReviewFixtureV7(t *testing.T, p RiskIncidentOriginalReviewPinV7, deferred RiskIncidentRetainedDeferredProofV7) RiskIncidentRetainedReviewProofV7 {
	t.Helper()
	v := RiskIncidentRetainedReviewProofV7{Version: 7, Scope: p.Scope, OriginalReadSHA256: p.OriginalReadSHA256, IndependentReadApprovalProofSHA256: p.IndependentReadApprovalProofSHA256, IndependentReadProofSHA256: p.IndependentReadProofSHA256, IndependentCurrentHeadsProofSHA256: p.IndependentCurrentHeadsProofSHA256, NamespaceSHA256: p.NamespaceSHA256, Start: p.Start, CurrentHeads: p.CurrentHeads, Ledger: p.Ledger, Entries: []RiskIncidentRetainedEntryProofV7{}, Payables: p.Payables, PayableRoster: p.PayableRoster}
	for j, x := range p.Entries {
		q := RiskIncidentRetainedEntryProofV7{EffectID: x.EffectID, Receipt: x.Receipt, Approval: x.Approval, Composition: x.Composition, CheckpointRosterSHA256: x.CheckpointRosterSHA256, CheckpointRosterProofSHA256: x.CheckpointRosterProofSHA256, Operation: x.Operation, Coverage: x.Coverage, PairedPrice: x.PairedPrice, Funded: x.Funded, Marker: x.Marker, Disbursements: x.Disbursements}
		if x.Deferred != nil {
			if j != 0 {
				t.Fatal("fixture deferred index")
			}
			q.Deferred = &deferred
		}
		v.Entries = append(v.Entries, q)
	}
	return v
}

func verifyRetainedIncidentFixtureV7(t *testing.T, incRaw []byte, fullPin RiskIncidentOriginalReviewPinV7, deferredRaw []byte, deferredPin RiskDeferredOriginalReviewPinV7, prefix RiskNativeLedgerPinV1) {
	t.Helper()
	dto := retainedReviewFixtureV7(t, fullPin, RiskIncidentRetainedDeferredProofV7{Original: deferredRaw, Pin: deferredPin, Ledger: prefix, ThroughSequence: 1})
	seal := func(d RiskIncidentRetainedReviewProofV7) (RiskIncidentRetainedObservationPinV7, []byte) {
		proof, e := EncodeRiskIncidentRetainedReviewProofV7(d)
		if e != nil {
			t.Fatal("retained DTO", e)
		}
		p := RiskIncidentRetainedObservationPinV7{Scope: fullPin.Scope, OriginalReadSHA256: fullPin.OriginalReadSHA256, RetainedProofSHA256: ownerModeDigestV3(proof), IndependentRetainedProofApprovalRef: "independently-approved-retained", IndependentRetainedProofApprovalSHA256: rnTestHash("independent exact retained proof admission"), ExpiresUnix: fullPin.Scope.ExpiresUnix}
		raw, e := EncodeRiskIncidentRetainedObservationV7(incRaw, incRaw, proof, p, time.Now().UTC().Unix())
		if e != nil {
			t.Fatal("actual retained transport", e)
		}
		return p, raw
	}
	p, raw := seal(dto)
	v, e := VerifyRiskIncidentRetainedObservationV7(t.Context(), raw, p)
	if e != nil {
		t.Fatal("actual retained independent full original proof recomposition", e)
	}
	pay, ok := v.Payables()
	if !ok {
		t.Fatal("full verified payable evidence missing")
	}
	got, ok := pay.ObservedPayableStatus()
	if !ok || got.OutstandingRaw != "6" {
		t.Fatal("verified retained actual payable remainder", got)
	}
	// One exact endpoint handoff (its server already checked two original
	// native reads). Mock transport has no writer token or arbitrary request.
	calls := 0
	c := &RiskIncidentRetainedClientV7{scope: p, target: "https://127.0.0.1:443" + RiskIncidentRetainedObservationPathV7, http: &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		body, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(RiskIncidentOriginalReadRequestV7{p.Scope.Symbol, p.Scope.IncidentID})
		if req.URL.Path != RiskIncidentRetainedObservationPathV7 || req.Method != "POST" || !bytes.Equal(body, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("fixed native retained read")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
	})}}
	if _, e = c.ReadAndVerifyRetained(t.Context(), p); e != nil || calls != 1 {
		t.Fatal("concrete retained client", e, calls)
	}
	// Independently repin a transport-valid document missing actual deferred
	// evidence: a matching whole file digest alone cannot be authority.
	malformed := dto
	malformed.Entries = append([]RiskIncidentRetainedEntryProofV7{}, dto.Entries...)
	malformed.Entries[0].Deferred = nil
	q, bad := seal(malformed)
	if _, e = VerifyRiskIncidentRetainedObservationV7(t.Context(), bad, q); e == nil {
		t.Fatal("missing actual opaque deferred proof")
	}
	malformed = dto
	malformed.Entries = append([]RiskIncidentRetainedEntryProofV7{}, dto.Entries...)
	d := *malformed.Entries[0].Deferred
	d.ThroughSequence = int64(len(dto.Entries))
	malformed.Entries[0].Deferred = &d
	q, bad = seal(malformed)
	if _, e = VerifyRiskIncidentRetainedObservationV7(t.Context(), bad, q); e == nil {
		t.Fatal("old prefix proof substituted for full incident ledger")
	}
	malformed = dto
	malformed.Entries = append([]RiskIncidentRetainedEntryProofV7{}, dto.Entries...)
	d = *malformed.Entries[0].Deferred
	d.Pin.Scope.WriterGeneration++
	malformed.Entries[0].Deferred = &d
	q, bad = seal(malformed)
	if _, e = VerifyRiskIncidentRetainedObservationV7(t.Context(), bad, q); e == nil {
		t.Fatal("deferred read current writer substitution")
	}
	malformed = dto
	malformed.Entries = append([]RiskIncidentRetainedEntryProofV7{}, dto.Entries...)
	d = *malformed.Entries[0].Deferred
	d.Pin.Scope.ExpiresUnix--
	malformed.Entries[0].Deferred = &d
	q, bad = seal(malformed)
	if _, e = VerifyRiskIncidentRetainedObservationV7(t.Context(), bad, q); e == nil {
		t.Fatal("shorter independently approved read horizon extended")
	}
	// Exact DTO is canonical and strict: no serialized opaque verdict.
	can, e := EncodeRiskIncidentRetainedReviewProofV7(dto)
	if e != nil {
		t.Fatal(e)
	}
	errRaw := bytes.Replace(can, []byte(`"throughSequence":1`), []byte(`"throughSequence":1,"verified":true`), 1)
	if bytes.Equal(errRaw, can) {
		t.Fatal("fixture malformed edit")
	}
	if _, e = DecodeRiskIncidentRetainedReviewProofV7(errRaw); e == nil {
		t.Fatal("caller serialized fake opaque verdict")
	}
}
