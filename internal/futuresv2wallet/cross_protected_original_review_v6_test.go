package futuresv2wallet

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

type crossProtectedOriginalTrialV6 struct {
	current       *CrossV6CurrentReadClient
	original      *CrossV6OriginalReadClient
	left          CrossV6ReadClientConfig
	right         CrossV6OriginalReadClientConfig
	currentReply  CrossV6CurrentReadReply
	originalReply CrossV6OriginalReadReply
	lease         CrossNativeReadLeaseV6
	proof         CrossV6ProtectedOriginalProof
}

func newCrossProtectedOriginalTrialV6(t *testing.T, f cxTrialV1) crossProtectedOriginalTrialV6 {
	t.Helper()
	plan, a, b, r, p, ap, bp := cxNativeTransitionV6(t, f)
	witness := f.b
	witness.Sources = append([]CrossSymbolHeadV1(nil), witness.Sources...)
	var h CrossSymbolHeadV1
	token := strings.Repeat("b", 43)
	for j, row := range witness.Sources {
		if row.Symbol == f.p.Symbol {
			row.WriterID, row.CheckpointRef, row.LeaseSHA256 = "current-role-writer", "actual-current-checkpoint", ownerModeDigestV3([]byte(token))
			row.WriterGeneration++
			witness.Sources[j] = row
			h = row
		}
	}
	nowSource := cxJSON(t, witness)
	raw := cxNativeRawV6(t, witness)
	create := func(side, port string, seed byte, serial int64) CrossV6ReadClientConfig {
		tls := v8ClientFixtureTLSIdentity(t, "spiffe://fixture.local/cross-v6/"+side+"-client", seed, serial)
		tls.Origin, tls.WalletURI, tls.Writer, tls.Symbol = "https://127.0.0.1:"+port, "spiffe://fixture.local/cross-v6/"+side+"-server", h.WriterID, f.p.Symbol
		return CrossV6ReadClientConfig{TLS: tls, Scope: f.p.Scope, ServerSPKISHA256: rnTestHash("exact distinct server " + side)}
	}
	l, rr := create("current", "8111", 110, 12), create("original", "8112", 111, 13)
	o := CrossV6OriginalReadClientConfig{CrossV6ReadClientConfig: rr, ActionRef: f.p.ActionRef, PlanSHA256: p.PlanSHA256}
	c, e := NewCrossV6CurrentReadClient(l)
	if e != nil {
		t.Fatal(e)
	}
	d, e := NewCrossV6OriginalReadClient(o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	t.Cleanup(d.Close)
	lease, e := NewCrossNativeReadLeaseV6(f.p.Scope, f.p.Symbol, h.WriterID, h.WriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	purpose := f.p.Kind
	if f.p.Version == 2 {
		purpose = CrossNativeHistoricalCancelPurposeV6
	}
	pin := func(ref, role string, tr *crossV6ReadTransport, action, plan string) CrossV6ProtectedReaderPin {
		return CrossV6ProtectedReaderPin{Scope: f.p.Scope, Role: role, Purpose: purpose, Symbol: f.p.Symbol, WriterID: h.WriterID, LeaseSHA256: h.LeaseSHA256,
			WriterGeneration: h.WriterGeneration, ExpiresMS: witness.ExpiresMS, Origin: tr.base, ClientURI: tr.clientURI, ServerURI: tr.serverURI, ClientSPKISHA256: tr.clientSPKI,
			ServerSPKISHA256: tr.serverSPKI, GrantRef: ref, IndependentlyVerifiedGrantSHA256: rnTestHash(ref + " synthetic previously independently verified original grant"),
			OriginalActionRef: action, OriginalPlanSHA256: plan}
	}
	proof := CrossV6ProtectedOriginalProof{Current: nowSource, Before: a, After: b, Plan: plan, FeeTerms: f.terms, CurrentPin: cxPin(witness, nowSource), BeforePin: ap, AfterPin: bp, Transition: p,
		CurrentRole: pin("exact-current-proof-scope", "CURRENT", c.transport, "", ""), OriginalRole: pin("exact-original-proof-scope", "ORIGINAL", d.transport, o.ActionRef, o.PlanSHA256)}

	return crossProtectedOriginalTrialV6{c, d, l, o, CrossV6CurrentReadReply{raw.RosterBytes, raw.HeadBytes}, CrossV6OriginalReadReply{r.OriginalBytes, r.BeforeRoster, r.AfterRoster, r.BeforeHeads, r.AfterHeads}, lease, proof}
}
func (f crossProtectedOriginalTrialV6) withReaders(t *testing.T, current func(int) CrossV6CurrentReadReply, original func(int) CrossV6OriginalReadReply) *[]string {
	t.Helper()
	order := []string{}
	install := func(client *http.Client, path, base string, body []byte, happy func(int) []byte) {
		old := client.Transport
		t.Cleanup(func() { client.Transport = old })
		calls := 0
		client.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			order = append(order, path)
			in, e := io.ReadAll(r.Body)
			if e != nil || r.Method != http.MethodPost || r.URL.String() != base+path || r.GetBody != nil || !bytes.Equal(in, body) ||
				r.Header.Get(WriterOwnerHeader) != f.lease.writer || r.Header.Get(WriterTokenHeader) != f.lease.token || len(r.Header.Values(WriterEpochHeader)) != 1 ||
				len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
				t.Fatal("review did not use its exact protected native read route")
			}
			return atomicV3TestResponse(http.StatusOK, happy(calls)), nil
		})
	}
	target, owner := f.left.TLS.Symbol, f.left.Scope.OwnerID
	c, o := f.current.transport, f.original.transport
	install(c.http, CrossV6CurrentReadPath, c.base, cxJSON(t, CrossV6CurrentReadRequest{target, owner}), func(n int) []byte {
		if current != nil {
			return cxJSON(t, current(n))
		}
		return cxJSON(t, f.currentReply)
	})
	install(o.http, CrossV6OriginalReadPath, o.base, cxJSON(t, CrossV6OriginalReadRequest{target, owner, f.right.ActionRef, f.right.PlanSHA256}), func(n int) []byte {
		if original != nil {
			return cxJSON(t, original(n))
		}
		return cxJSON(t, f.originalReply)
	})
	return &order
}
func TestCrossV6ProtectedOriginalReviewUsesExactGroundedPeers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fixture func(*testing.T) cxTrialV1
	}{
		{"zero-fee pre-reserved native order", func(t *testing.T) cxTrialV1 { return cxTrial(t, "STOCK_NINE", "RESERVE", false) }},
		{"guarded native cancellation", func(t *testing.T) cxTrialV1 { return cxTrial(t, "STOCK_NINE", "CANCEL", false) }},
		{"historical release-only cancellation retains original terms", func(t *testing.T) cxTrialV1 { return cxHistoricalTrialV2(t, true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCrossProtectedOriginalTrialV6(t, tc.fixture(t))
			paths := f.withReaders(t, nil, nil)
			got, e := reviewCrossV6ProtectedOriginalAt(t.Context(), f.current, f.original, f.lease, f.proof, func() int64 { return crossNowTestV1 })
			if e != nil || !bytes.Equal(got, f.originalReply.OriginalBytes) || strings.Join(*paths, ",") != strings.Join([]string{CrossV6CurrentReadPath, CrossV6OriginalReadPath, CrossV6OriginalReadPath, CrossV6CurrentReadPath}, ",") {
				t.Fatal("two independent native reads each did not produce exact original; no substitute authority", e, *paths)
			}
			got[0] ^= 1
			if bytes.Equal(got, f.originalReply.OriginalBytes) {
				t.Fatal("returned original aliases retained native bytes")
			}
		})
	}
}
func TestCrossV6ProtectedOriginalRejectsLateDriftOrOldHorizon(t *testing.T) {
	for _, caseName := range []string{"late current head", "changed retained original", "expired original after two reads", "wrong pinned owner before I/O", "same grant digest before I/O", "wrong approved role leaf before I/O", "wrong approved role lease before I/O", "wrong original action before I/O"} {
		t.Run(caseName, func(t *testing.T) {
			f := newCrossProtectedOriginalTrialV6(t, cxTrial(t, "STOCK_NINE", "CANCEL", false))
			clock := crossNowTestV1
			paths := f.withReaders(t, func(n int) CrossV6CurrentReadReply {
				x := f.currentReply
				if caseName == "late current head" && n == 2 {
					var h []crossNativeHeadV6
					if !rnDecodeV1(x.HeadBytes, &h, 65536) {
						t.Fatal("fixture current head")
					}
					h[0].SourceSequence++
					x.HeadBytes = cxJSON(t, h)
				}
				return x
			}, func(n int) CrossV6OriginalReadReply {
				x := f.originalReply
				if caseName == "changed retained original" && n == 2 {
					x.OriginalBytes = bytes.Clone(x.OriginalBytes)
					x.OriginalBytes[1] ^= 1
				}
				if caseName == "expired original after two reads" && n == 2 {
					clock = f.proof.BeforePin.ExpiresMS
				}
				return x
			})
			expected := map[string]int{"late current head": 4, "changed retained original": 3, "expired original after two reads": 3}[caseName]
			if caseName == "wrong pinned owner before I/O" {
				f.proof.CurrentPin.Scope.OwnerID = "different-account"
			}
			if caseName == "same grant digest before I/O" {
				f.proof.OriginalRole.IndependentlyVerifiedGrantSHA256 = f.proof.CurrentRole.IndependentlyVerifiedGrantSHA256
			}
			if caseName == "wrong approved role leaf before I/O" {
				f.proof.OriginalRole.ClientSPKISHA256 = rnTestHash("pinned unrelated leaf")
			}
			if caseName == "wrong approved role lease before I/O" {
				f.proof.OriginalRole.LeaseSHA256 = rnTestHash("pinned superseded lease")
			}
			if caseName == "wrong original action before I/O" {
				f.original.action = "another-scoped-transition"
			}
			got, e := reviewCrossV6ProtectedOriginalAt(t.Context(), f.current, f.original, f.lease, f.proof, func() int64 { return clock })
			if got != nil || e == nil || len(*paths) != expected {
				t.Fatalf("invalid recovery produced evidence or contacted wrong resources: paths %v, error %v", *paths, e)
			}
		})
	}
}
func TestCrossV6ProtectedOriginalBindsCurrentToAfter(t *testing.T) {
	decode := func(t *testing.T, raw []byte) CrossCustodyWitnessV1 {
		t.Helper()
		var w CrossCustodyWitnessV1
		if !ownerModeDecodeV3(raw, &w, crossBytesV1) {
			t.Fatal("invalid exact synthetic witness")
		}
		return w
	}
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *CrossCustodyWitnessV1, crossProtectedOriginalTrialV6)
		passes bool
	}{
		{"pre-action custody with coherent active rotated role", func(t *testing.T, w *CrossCustodyWitnessV1, f crossProtectedOriginalTrialV6) {
			fresh := *w
			*w = decode(t, f.proof.Before)
			// Carry the real assumed active CURRENT role and lease, but keep the
			// older custody and per-symbol sequenced source payload. This is not
			// merely a pin or lease mismatch.
			for j, h := range w.Sources {
				if h.Symbol == f.left.TLS.Symbol {
					w.Sources[j].WriterID = fresh.Sources[j].WriterID
					w.Sources[j].WriterGeneration = fresh.Sources[j].WriterGeneration
					w.Sources[j].LeaseSHA256 = fresh.Sources[j].LeaseSHA256
				}
			}
		}, false},
		{"equal revision different custody digest", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.CustodySHA256 = rnTestHash("different approved-looking custody at same revision")
		}, false},
		{"equal source sequence different digest", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.Sources[0].SourceSHA256 = rnTestHash("incoherent current source at same sequence")
		}, false},
		{"equal book sequence different digest", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.Sources[0].BookSHA256 = rnTestHash("incoherent current Book at same sequence")
		}, false},
		{"single non-target source rewind", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.Sources[0].SourceSequence--
		}, false},
		{"same non-target generation different lease", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.Sources[0].LeaseSHA256 = rnTestHash("different lease at same generation")
		}, false},
		{"higher non-target generation reuses old lease", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.Sources[0].WriterGeneration++
		}, false},
		{"newer exact native source is not old original", func(_ *testing.T, w *CrossCustodyWitnessV1, _ crossProtectedOriginalTrialV6) {
			w.Sources[0].SourceSequence++
			w.Sources[0].SourceSHA256 = rnTestHash("actual advanced same release source")
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCrossProtectedOriginalTrialV6(t, cxTrial(t, "STOCK_NINE", "CANCEL", false))
			w := decode(t, f.proof.Current)
			tc.change(t, &w, f)
			// Repin the whole current witness independently of the persisted
			// original fixture. Both read peers can still produce valid exact data
			// for their own scope unless the new temporal relation is enforced.
			f.proof.Current = cxJSON(t, w)
			f.proof.CurrentPin = cxPin(w, f.proof.Current)
			c := cxNativeRawV6(t, w)
			f.currentReply = CrossV6CurrentReadReply{c.RosterBytes, c.HeadBytes}
			paths := f.withReaders(t, nil, nil)
			got, e := reviewCrossV6ProtectedOriginalAt(t.Context(), f.current, f.original, f.lease, f.proof, func() int64 { return crossNowTestV1 })
			if tc.passes {
				if e != nil || !bytes.Equal(got, f.originalReply.OriginalBytes) || len(*paths) != 4 {
					t.Fatal("later original ancestry", *paths, e)
				}
			} else if e == nil || got != nil || len(*paths) != 1 {
				t.Fatal("incoherent current source was allowed beyond first actual read", *paths, e)
			}
		})
	}
}

func TestCrossV6ProtectedOriginalRejectsLogicalRolesWithReusedTLSPrincipal(t *testing.T) {
	f := newCrossProtectedOriginalTrialV6(t, cxTrial(t, "STOCK_NINE", "CANCEL", false))
	if !crossV6ProtectedOriginalSeparate(f.current, f.original) {
		t.Fatal("separate protected roles did not compose")
	}
	maker := func(p CrossV6OriginalReadClientConfig) *CrossV6OriginalReadClient {
		t.Helper()
		out, e := NewCrossV6OriginalReadClient(p)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(out.Close)
		return out
	}
	for _, tc := range []struct {
		name   string
		change func(*CrossV6OriginalReadClientConfig)
	}{
		{"distinct certificate using same client key", func(p *CrossV6OriginalReadClientConfig) {
			other := v8ClientFixtureTLSIdentity(t, "spiffe://fixture.local/cross-v6/reissued-role", 110, 23)
			p.TLS.WriterURI, p.TLS.WriterCertPEM, p.TLS.WriterKeyPEM = other.WriterURI, other.WriterCertPEM, other.WriterKeyPEM
		}},
		{"same server SPKI", func(p *CrossV6OriginalReadClientConfig) { p.ServerSPKISHA256 = f.left.ServerSPKISHA256 }},
		{"same listener", func(p *CrossV6OriginalReadClientConfig) { p.TLS.Origin = f.left.TLS.Origin }},
		{"same authorized server URI", func(p *CrossV6OriginalReadClientConfig) { p.TLS.WalletURI = f.left.TLS.WalletURI }},
		{"server borrows other role client identity", func(p *CrossV6OriginalReadClientConfig) { p.ServerSPKISHA256 = f.current.transport.clientSPKI }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.right
			tc.change(&p)
			if crossV6ProtectedOriginalSeparate(f.current, maker(p)) {
				t.Fatal("endpoint labels cannot prove independent authorities")
			}
		})
	}
}
