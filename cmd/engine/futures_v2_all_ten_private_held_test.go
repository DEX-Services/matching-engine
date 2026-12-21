package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func testAllTenAuthorityPeer(i byte, name string) (standardV2PrivateGatewayIdentity, *x509.Certificate) {
	uri, _ := url.Parse("spiffe://fixture.local/" + name)
	pk := bytes.Repeat([]byte{i}, 64)
	return standardV2PrivateGatewayIdentity{URI: uri.String(), PublicKeyDigest: standardV2PreflightDigest(pk)},
		&x509.Certificate{URIs: []*url.URL{uri}, RawSubjectPublicKeyInfo: pk}
}

func TestAllTenHeldStableSignedPrivateBoundary(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	pinRaw, bundle := retirementFixture(t, now, nil, nil)
	var retired retirementPins
	if e := standardV2PreflightDecode(pinRaw, &retired); e != nil {
		t.Fatal(e)
	}
	operator := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	fence := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	a, _ := testAllTenAuthorityPeer(10, "stock-exit")
	b, _ := testAllTenAuthorityPeer(11, "stock-paired")
	c, _ := testAllTenAuthorityPeer(12, "bi2x-exit")
	make := func() allTenHeldRuntimePlan {
		p := allTenHeldRuntimePlan{Version: 1, Purpose: allTenHeldRuntimePurpose, Host: "fixture-app",
			Release: retired.Release, ReleaseEpoch: retired.ReleaseEpoch, LegacyGeneration: retired.LegacyGeneration,
			Fence: retired.FenceDigest, Expires: now.Unix() + 21, RetirementBundleHash: standardV2PreflightDigest(bundle),
			BI2XExit: "cancel", BI2XSnapshotDigest: strings.Repeat("e", 64), BI2XSequence: 37, BI2XCursor: 7,
			StockExitGateway: a, StockPairedGateway: b, BI2XGateway: c}
		for _, s := range retirementContractCatalog() {
			p.Lanes = append(p.Lanes, allTenHeldRuntimePin{Symbol: s, Writer: "fixture-writer", Checkpoint: "fixture-signed-checkpoint", WriterGeneration: 17})
		}
		return p
	}
	seal := func(p allTenHeldRuntimePlan, o, f ed25519.PrivateKey) (allTenHeldRuntimeSeal, allTenHeldRuntimeTrust) {
		return allTenHeldRuntimeSeal{Plan: p, OperatorSignature: ed25519.Sign(o, allTenHeldRuntimeSignBytes("operator", p)),
				CustodyFenceSignature: ed25519.Sign(f, allTenHeldRuntimeSignBytes("fence", p))},
			allTenHeldRuntimeTrust{PlanSHA: standardV2PreflightDigest(allTenHeldRuntimeSignBytes("plan", p)),
				RetirementPinsSHA: standardV2PreflightDigest(pinRaw), Operator: o.Public().(ed25519.PublicKey), CustodyFence: f.Public().(ed25519.PublicKey)}
	}
	p := make()
	s, v := seal(p, operator, fence)
	if e := verifyAllTenHeldRuntimePlan(s, v, pinRaw, bundle, now); e != nil {
		t.Fatal("exact signed held-only release refused", e)
	}
	if r, e := prepareAllTenPrivateHeldRuntime(t.Context(), nil, nil, nil, nil, allTenBI2XHeldExit{}, s, v, pinRaw, bundle, now); r != nil || e == nil {
		t.Fatal("signed artifact instantiated missing concrete authorities")
	}
	for _, tc := range []struct {
		n string
		f func(*allTenHeldRuntimePlan)
	}{
		{"public-purpose", func(p *allTenHeldRuntimePlan) { p.Purpose = "PUBLIC_TRADING" }},
		{"create-orders", func(p *allTenHeldRuntimePlan) { p.BI2XExit = "open" }},
		{"both-exits", func(p *allTenHeldRuntimePlan) { p.BI2XExit = "cancel,paired-close" }},
		{"one-market-early", func(p *allTenHeldRuntimePlan) { p.Lanes = p.Lanes[:1] }},
		{"substitute-bi2x", func(p *allTenHeldRuntimePlan) { p.Lanes[2] = p.Lanes[3] }},
		{"foreign-release", func(p *allTenHeldRuntimePlan) { p.Release = "fixture-foreign" }},
		{"foreign-fence", func(p *allTenHeldRuntimePlan) { p.Fence = strings.Repeat("f", 64) }},
		{"wallet-head-replaced", func(p *allTenHeldRuntimePlan) { p.RetirementBundleHash = strings.Repeat("c", 64) }},
		{"expired", func(p *allTenHeldRuntimePlan) { p.Expires = now.Unix() }},
		{"two-roles-one-uri", func(p *allTenHeldRuntimePlan) { p.BI2XGateway.URI = p.StockExitGateway.URI }},
		{"two-roles-one-key", func(p *allTenHeldRuntimePlan) { p.BI2XGateway.PublicKeyDigest = p.StockPairedGateway.PublicKeyDigest }},
	} {
		t.Run(tc.n, func(t *testing.T) {
			p := make()
			tc.f(&p)
			s, v := seal(p, operator, fence)
			if verifyAllTenHeldRuntimePlan(s, v, pinRaw, bundle, now) == nil {
				t.Fatal("incorrect plan accepted even with valid test signatures")
			}
		})
	}
	for _, identity := range []ed25519.PrivateKey{
		fence, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)),
	} {
		s, v := seal(make(), identity, fence)
		if verifyAllTenHeldRuntimePlan(s, v, pinRaw, bundle, now) == nil {
			t.Fatal("combined signer roles accepted")
		}
	}
	opts, e := matching.NewHeldFuturesContracts([]string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD",
		"ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"})
	if e != nil {
		t.Fatal(e)
	}
	nine := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, opts)
	ten := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, opts.WithBI2XReadOnlyHold())
	t.Cleanup(nine.StopAll)
	t.Cleanup(ten.StopAll)
	if allTenHolds(nine) || !allTenHolds(ten) {
		t.Fatal("exact all-ten input fence not enforced")
	}
	if _, e = ten.GetOrCreate(standardV2BI2XContract, models.Spot); e != nil {
		t.Fatal("Futures barrier touched identical-symbol Spot", e)
	}
}

func TestAllTenHeldRouterPrivateExitsDisjointNoOpening(t *testing.T) {
	stockExit, a := testAllTenAuthorityPeer(1, "stock-exit")
	stockPaired, b := testAllTenAuthorityPeer(2, "stock-pair")
	bi2x, c := testAllTenAuthorityPeer(3, "bi2x")
	visits := 0
	sink := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		visits++
		w.WriteHeader(http.StatusNoContent)
	})
	for _, allowed := range []string{"cancel", "paired-close"} {
		t.Run(allowed, func(t *testing.T) {
			p := allTenHeldRuntimePlan{BI2XExit: allowed, StockExitGateway: stockExit, StockPairedGateway: stockPaired, BI2XGateway: bi2x}
			biAllowed, biDenied := bi2xPrivateHeldCancelPath, bi2xPrivateHeldClosePath
			if allowed == "paired-close" {
				biAllowed, biDenied = biDenied, biAllowed
			}
			for _, tc := range []struct {
				name, method, path string
				cert               *x509.Certificate
				ready              bool
				status             int
			}{
				{"stock-exit", "POST", standardV2PrivateHeldCancelPath, a, true, 204},
				{"stock-pair", "POST", standardV2PrivateHeldClosePath, b, true, 204},
				{"bi2x-scoped", "POST", biAllowed, c, true, 204},
				{"unselected-bi2x", "POST", biDenied, c, true, 404},
				{"cross-role-bi2x", "POST", biAllowed, a, true, 403},
				{"cross-role-stock", "POST", standardV2PrivateHeldCancelPath, c, true, 403},
				{"cross-role-stock-close", "POST", standardV2PrivateHeldClosePath, a, true, 403},
				{"public-opening", "POST", "/order", a, true, 404},
				{"public-cancel", "POST", "/cancel", a, true, 404},
				{"private-opening", "POST", standardV2PrivateHeldOrderPath, a, true, 404},
				{"no-tls", "POST", biAllowed, nil, true, 403},
				{"wrong-method", "GET", biAllowed, c, true, 405},
				{"uncurrent-fence", "POST", biAllowed, c, false, 503},
				{"query-path", "POST", biAllowed + "?order=alias", c, true, 404},
			} {
				t.Run(tc.name, func(t *testing.T) {
					before := visits
					h := allTenHeldExitRouter(p, func(*http.Request) bool { return tc.ready }, sink, sink)
					r, w := httptest.NewRequest(tc.method, "https://fixture.local"+tc.path, nil), httptest.NewRecorder()
					if tc.cert != nil {
						r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.cert},
							VerifiedChains: [][]*x509.Certificate{{tc.cert}}}
					} else {
						r.TLS = nil
					}
					h.ServeHTTP(w, r)
					hit := tc.status == 204
					if w.Code != tc.status || (visits != before) != hit {
						t.Fatal("private exit route crossed a guard or used fallback", w.Code, visits-before)
					}
				})
			}
		})
	}
}
