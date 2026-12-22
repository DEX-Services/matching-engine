package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
)

func TestPrivateOwnedCancelStateBeforeAndAfterExactReplay(t *testing.T) {
	ctx := t.Context()
	s, lease, in, book, native := exactCancelFixture(t)
	fence := func() error { return nil }
	hold := func() error { return wallet.ErrUnknown }
	project := func() standardV2OwnedCancelState {
		t.Helper()
		check, err := readPrivateOwnedCancelState(ctx, s, in, native, lease, fence)
		if err != nil || !check.validFor(in, s.Epoch) {
			t.Fatal("exact owner read failed", err)
		}
		encoded, _ := json.Marshal(check)
		if strings.Contains(string(encoded), "walletTotal") {
			t.Fatal("inquiry disclosed unrelated wallet totals")
		}
		return check
	}
	before := project()
	if before.Status != models.StatusPartiallyFilled || before.OpenHoldRaw != 22_000_000 || before.PositionHoldRaw != 22_000_000 ||
		before.EffectID != "" || native.executed != 0 || book.cancels != 0 {
		t.Fatal("inquiry mutated state or misreported the partial remainder")
	}
	receipt, err := applyPrivateOwnedCancel(ctx, s, in, book, native, lease, fence, hold)
	if err != nil || receipt.Receipt.Replayed {
		t.Fatal("first cancel did not settle exactly", err)
	}
	after := project()
	if after.Status != models.StatusCancelled || after.OpenHoldRaw != 0 || after.PositionHoldRaw != before.PositionHoldRaw ||
		after.FilledRaw != before.FilledRaw || after.EffectID != receipt.Receipt.EffectID || after.Version != before.Version+1 {
		t.Fatal("terminal owner read did not preserve the remaining position")
	}
	// A fresh empty matcher mirror must recover the wallet's original
	// receipt; this in-memory test is not a native PostgreSQL restart claim.
	recoveredBook := &exactCancelTestBook{}
	replay, err := applyPrivateOwnedCancel(ctx, s, in, recoveredBook, native, lease, fence, hold)
	if err != nil || !replay.Receipt.Replayed || !sameV2CancelReceipt(receipt, replay) || project() != after ||
		native.executed != 1 || book.cancels != 1 || recoveredBook.cancels != 0 {
		t.Fatal("recovered mirror did not preserve the single durable transition", err)
	}
}

type cancelStateReadFunc func(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, bool, error)

func (f cancelStateReadFunc) ResolveOwnedCancel(ctx context.Context, l wallet.Lease, in wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, bool, error) {
	return f(ctx, l, in)
}

func TestPrivateOwnedCancelStateRejectsUnprovedOwnerAndFence(t *testing.T) {
	s, l, in, _, native := exactCancelFixture(t)
	for _, name := range []string{"wrong owner", "false terminal", "stale after read", "unapproved grant"} {
		t.Run(name, func(t *testing.T) {
			proof := native.fresh
			terminal, reads, checks := false, 0, 0
			var reject error
			switch name {
			case "wrong owner":
				proof.Account = "different-fixture-owner"
			case "false terminal":
				terminal, proof = true, native.settled
			case "unapproved grant":
				reject = &wallet.Rejected{Status: 403}
			}
			reader := cancelStateReadFunc(func(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, bool, error) {
				reads++
				return proof, terminal, reject
			})
			fence := func() error {
				checks++
				if name == "stale after read" && checks > 1 {
					return errV2LaneAuthority
				}
				return nil
			}
			out, err := readPrivateOwnedCancelState(t.Context(), s, in, reader, l, fence)
			want := errV2LaneAuthority
			if reject != nil {
				want = errV2Conflict
			}
			if !errors.Is(err, want) || out != (standardV2OwnedCancelState{}) || reads != 1 {
				t.Fatalf("unproved read escaped scope: %v", err)
			}
		})
	}
}

func TestPrivateOwnedCancelStateTLSRequiresPinnedIdentity(t *testing.T) {
	s, lease, in, _, native := exactCancelFixture(t)
	d, err := recoverFuturesV2OrderDispatch(t.Context(), dispatchRegistry(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	d.lanes = map[string]recoveredFuturesV2Lane{s.Symbol: {scope: s}}
	ca, clientCert, pin, serverCert, _ := privateHeldTestCertificate(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	lanes := map[string]standardV2PrivateCancelStateLane{s.Symbol: {
		Epoch: in.ReleaseEpoch, Read: func(c context.Context, sc futuresV2Scope, i wallet.OwnedCancelRequest) (standardV2OwnedCancelState, error) {
			return readPrivateOwnedCancelState(c, sc, i, native, lease, func() error { return nil })
		},
	}}
	makeServer := func(identity standardV2PrivateGatewayIdentity) *httptest.Server {
		server := httptest.NewUnstartedServer(standardV2PrivateHeldCancelStateHTTP(d, identity, lanes))
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	authorized := makeServer(pin)
	alien := makeServer(standardV2PrivateGatewayIdentity{pin.URI, strings.Repeat("a", 64)})
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{clientCert}}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	reqBody, _ := json.Marshal(in)
	for _, row := range []struct {
		url  string
		want int
	}{
		{authorized.URL + standardV2PrivateHeldCancelStatePath, http.StatusOK},
		{alien.URL + standardV2PrivateHeldCancelStatePath, http.StatusForbidden},
	} {
		resp, err := client.Post(row.url, "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatal(err)
		}
		status := resp.StatusCode
		if status == 200 {
			var got standardV2OwnedCancelState
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || !got.validFor(in, s.Epoch) {
				resp.Body.Close()
				t.Fatal("verified private reply did not bind exact native owner and order", err)
			}
		}
		resp.Body.Close()
		if status != row.want {
			t.Fatalf("private inquiry returned %d, want %d", status, row.want)
		}
	}
	if native.read != 1 || native.executed != 0 {
		t.Fatal("unapproved identity reached native state or the inquiry executed a cancellation")
	}
}
