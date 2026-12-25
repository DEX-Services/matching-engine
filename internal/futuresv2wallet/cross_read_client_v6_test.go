package futuresv2wallet

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCrossV6ProtectedCurrentAndOriginalClient(t *testing.T) {
	w := cxWitness(t, "STOCK_NINE", true)
	target := "BTC-BI2XUSD"
	var h CrossSymbolHeadV1
	token := strings.Repeat("a", 43)
	for j := range w.Sources {
		if w.Sources[j].Symbol == target {
			w.Sources[j].LeaseSHA256 = ownerModeDigestV3([]byte(token))
			h = w.Sources[j]
		}
	}
	l, e := NewCrossNativeReadLeaseV6(w.Scope, target, h.WriterID, h.WriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	current := cxNativeRawV6(t, w)
	path := CrossV6CurrentReadPath
	body := rnTestJSON(t, CrossV6CurrentReadRequest{Symbol: target, OwnerID: w.Scope.OwnerID})
	reply := rnTestJSON(t, CrossV6CurrentReadReply{current.RosterBytes, current.HeadBytes})
	calls := 0
	status := 200
	tr := &crossV6ReadTransport{base: "https://synthetic-no-socket.invalid", path: path, writer: h.WriterID, symbol: target, scope: w.Scope, http: &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, e := io.ReadAll(r.Body)
		if e != nil || r.URL.Path != path || r.Method != "POST" || r.GetBody != nil || r.Header.Get(WriterOwnerHeader) != l.writer || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || !bytes.Equal(raw, body) {
			t.Fatal("wrong fixed read")
		}
		return atomicV3TestResponse(status, reply), nil
	})}}
	c := &CrossV6CurrentReadClient{tr}
	a, e := c.ReadCrossNativeCurrent(t.Context(), l)
	if e != nil || calls != 1 || !bytes.Equal(a.RosterBytes, current.RosterBytes) || !bytes.Equal(a.HeadBytes, current.HeadBytes) {
		t.Fatal("current original bytes", e)
	}
	wrong := l
	wrong.scope.OwnerID = "different-owner"
	if _, e = c.ReadCrossNativeCurrent(t.Context(), wrong); e == nil || calls != 1 {
		t.Fatal("wrong owner reached read")
	}
	// Input lease token is checked against actual native head by the
	// independent validator after the scoped role transport responds.
	// Use a contradictory returned head, not a caller-selected replacement.
	for j := range w.Sources {
		if w.Sources[j].Symbol == target {
			w.Sources[j].LeaseSHA256 = modeFixtureHashV3("f")
		}
	}
	changed := cxNativeRawV6(t, w)
	reply = rnTestJSON(t, CrossV6CurrentReadReply{changed.RosterBytes, changed.HeadBytes})
	if _, e = c.ReadCrossNativeCurrent(t.Context(), l); e == nil || calls != 2 {
		t.Fatal("wrong current head accepted")
	}
	f := cxTrial(t, "STOCK_NINE", "CANCEL", true)
	_, _, _, o, p, _, _ := cxNativeTransitionV6(t, f)
	var th CrossSymbolHeadV1
	for _, x := range f.a.Sources {
		if x.Symbol == f.p.Symbol {
			th = x
		}
	}
	// The current read authorization is separately configured, not the
	// historical original's writer or lease identity.
	l, e = NewCrossNativeReadLeaseV6(f.p.Scope, f.p.Symbol, th.WriterID, th.WriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	path = CrossV6OriginalReadPath
	tr.path = path
	tr.scope = f.p.Scope
	tr.symbol = f.p.Symbol
	tr.writer = th.WriterID
	orig := &CrossV6OriginalReadClient{tr, f.p.ActionRef, p.PlanSHA256}
	body = rnTestJSON(t, CrossV6OriginalReadRequest{Symbol: f.p.Symbol, OwnerID: f.p.Scope.OwnerID, ActionRef: f.p.ActionRef, PlanSHA256: p.PlanSHA256})
	reply = rnTestJSON(t, CrossV6OriginalReadReply{o.OriginalBytes, o.BeforeRoster, o.AfterRoster, o.BeforeHeads, o.AfterHeads})
	got, e := orig.ReadCrossNativeOriginal(t.Context(), l)
	if e != nil || !orig.MatchesOriginal(f.p.Scope, f.p.Symbol, f.p.ActionRef, p.PlanSHA256) || calls != 3 || !bytes.Equal(got.OriginalBytes, o.OriginalBytes) || !bytes.Equal(got.BeforeHeads, o.BeforeHeads) {
		t.Fatal("exact original", e)
	}
	if _, e = c.ReadCrossNativeCurrent(t.Context(), l); e == nil || calls != 3 {
		t.Fatal("original role exposed current path")
	}
	reply = rnTestJSON(t, CrossV6OriginalReadReply{o.OriginalBytes, o.BeforeRoster, o.BeforeRoster, o.BeforeHeads, o.AfterHeads})
	if _, e = orig.ReadCrossNativeOriginal(t.Context(), l); e == nil || calls != 4 {
		t.Fatal("wrong original after roster exposed")
	}
}
