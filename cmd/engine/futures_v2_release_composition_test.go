//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func TestStandardV2CandidateDrainBlocksNewOrdersBeforeWaiting(t *testing.T) {
	admission := &standardV2CandidateAdmission{}
	started, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	h := admission.place(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	first := httptest.NewRecorder()
	go func() {
		defer close(returned)
		h(first, httptest.NewRequest("POST", standardV2PrivateHeldOrderPath, nil))
	}()
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(admission.drain(ctx), context.Canceled) {
		t.Fatal("in-flight admitted request was not counted")
	}
	second := httptest.NewRecorder()
	h(second, httptest.NewRequest("POST", standardV2PrivateHeldOrderPath, nil))
	if second.Code != http.StatusServiceUnavailable {
		t.Fatal("drain let a new order into the held book", second.Code)
	}
	close(release)
	<-returned
	if first.Code != http.StatusNoContent || admission.drain(t.Context()) != nil {
		t.Fatal("previous admitted outcome could not finish")
	}
	third := httptest.NewRecorder()
	h(third, httptest.NewRequest("POST", standardV2PrivateHeldOrderPath, nil))
	if third.Code != http.StatusServiceUnavailable {
		t.Fatal("completed drain reopened admission")
	}
}

func TestStandardV2CandidateRejectsSharedGatewayAndNonPrivateAddress(t *testing.T) {
	for _, a := range []string{"", ":1234", "0.0.0.0:1234", "[::]:1234", "127.0.0.1:0", "8.8.8.8:1234", "service.local:1234"} {
		if candidateListenerAddress(a) {
			t.Fatalf("unsafe implicit listener %q", a)
		}
	}
	for _, a := range []string{"127.0.0.1:1234", "10.100.1.2:1234", "[::1]:1234"} {
		if !candidateListenerAddress(a) {
			t.Fatalf("private explicit listener refused %q", a)
		}
	}
	c := standardV2PrivateListenerConfig{Address: "127.0.0.1:4567", ServerURI: "spiffe://release.example/matcher",
		Gateway:      standardV2PrivateGatewayIdentity{"spiffe://release.example/gateway", strings.Repeat("9", 64)},
		CloseGateway: standardV2PrivateGatewayIdentity{"spiffe://release.example/gateway", strings.Repeat("9", 64)}}
	if _, e := candidateListenerTLS(c); !errors.Is(e, errV2ReleaseComposition) {
		t.Fatal("unproved listener allowed")
	}
}

func TestStandardV2CandidateRestartHoldsLegacyAfterExistingDurableState(t *testing.T) {
	const symbol = "BTC-BI2XUSD"
	reg, cfg, provider, now := startupFixture(t, []string{symbol})
	boot, e := prepareStandardFuturesV2Startup(t.Context(), reg, cfg, provider, now)
	if e != nil {
		t.Fatal(e)
	}
	book := boot.dispatch.lanes[symbol].authority.(*standardV2OwnedBook)
	if len(book.ref.AllOrders()) != 1 {
		t.Fatal("missing previously persisted order")
	}
	s := &standardV2CandidateService{startup: boot, admission: new(standardV2CandidateAdmission), legacy: reg}
	if e = s.close(t.Context()); e != nil {
		t.Fatal(e)
	}
	if _, e = reg.GetOrCreate(symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("shutdown or incomplete handback reopened legacy", e)
	}
	// A replacement preconfigured with the identical independent hold keeps
	// V1 held even if V2 cannot start. No general startup reads/fabricates a
	// transition approval from configuration removal.
	held, e := matching.NewHeldFuturesContracts(reg.HeldFuturesSymbols())
	if e != nil {
		t.Fatal(e)
	}
	next := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, held)
	defer next.StopAll()
	denied, e := prepareStandardFuturesV2Startup(t.Context(), next, cfg, nil, now)
	if e == nil || denied == nil || len(denied.dispatch.lanes) != 0 {
		t.Fatal("restart failed to deny missing exact provider")
	}
	if _, e = next.GetOrCreate(symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("failed restart opened legacy", e)
	}
	recovered, e := prepareStandardFuturesV2Startup(t.Context(), next, cfg, provider, now)
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.Close()
	nb := recovered.dispatch.lanes[symbol].authority.(*standardV2OwnedBook)
	if orders := nb.ref.AllOrders(); len(orders) != 1 || orders[0].ClientOrderID != "resting-owned" {
		t.Fatal("restart did not recover forward")
	}
	if _, e = next.GetOrCreate(symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("recovered forward opened legacy", e)
	}

	// Cleanup should not require all held lane calls to have succeeded.
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if e = s.close(ctx); e != nil {
		t.Fatal(e)
	}
}
