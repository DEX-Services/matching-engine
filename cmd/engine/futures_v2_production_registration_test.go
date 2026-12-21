package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

func TestStandardProductionFuturesV2RejectsUnprovedOrReplayedRuntime(t *testing.T) {
	now := time.Now().UTC()
	req := standardV2ProviderRequest{Scope: standardExecutionScope(), HostRef: "test-host", ApprovalRef: "test-scope",
		BookDigest: strings.Repeat("a", 64), CustodyDigest: strings.Repeat("b", 64), ReceiptDigest: strings.Repeat("c", 64),
		WalletAuthorityRef: "test-wallet", ExpiresUnix: now.Add(time.Minute).Unix(), Receipts: 4, PublishedCursor: 3, OutboxCursor: 3}
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return pub, k
	}
	w, ws := key()
	d, ds := key()
	v, _ := key()
	target := wallet.SecureKafkaTarget{Bootstrap: "broker.example.net:9093", Brokers: []string{"broker.example.net:9093"}, MinInSync: 1,
		ClusterID: strings.Repeat("a", 22), Topic: "bitdx-v2-execution-btc", Destination: "test-recipient",
		Stream: wallet.PublicationStream{Symbol: req.Scope.Symbol, ReleaseRef: req.Scope.Release, ReleaseEpoch: 17}}
	p := standardV2RuntimePins{ReleaseEpoch: 17, Symbol: req.Scope.Symbol, Release: req.Scope.Release, AuthorityRef: "test-wallet", DeliveryRef: "test-delivery",
		ClusterID: target.ClusterID, Topic: target.Topic, Recipient: target.Destination, ProducerRef: "test-producer", VerifierRef: "test-verifier",
		VerifierKey: v, AuthorityKey: w, DeliveryKey: d, KafkaRoutingDigest: standardV2KafkaRoutingDigest(target)}
	nonce, e := standardV2RuntimeChallenge()
	if e != nil || !validStandardV2Digest(nonce) {
		t.Fatal("invalid startup challenge")
	}
	in := standardV2RuntimeAttestation{Version: 1, ExpiresUnix: now.Add(25 * time.Second).Unix(), ReleaseEpoch: 17, Nonce: nonce, Request: req,
		AuthorityRef: p.AuthorityRef, DeliveryRef: p.DeliveryRef, ClusterID: p.ClusterID, Topic: p.Topic, Recipient: p.Recipient,
		ProducerRef: p.ProducerRef, VerifierRef: p.VerifierRef, VerifierKeyDigest: standardV2PreflightDigest(v), KafkaRoutingDigest: p.KafkaRoutingDigest,
		Admission: true, Cancel: true, FundedExit: true, Recovery: true, HoldReconciled: true, DurableReceipt: true}
	sign := func(a standardV2RuntimeAttestation) standardV2SignedRuntime {
		return standardV2SignedRuntime{
			a, ed25519.Sign(ws, standardV2RuntimeAttestationBytes("wallet", a)), ed25519.Sign(ds, standardV2RuntimeAttestationBytes("delivery", a))}
	}
	ok := sign(in)
	if e := p.verify(req, nonce, ok, now); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*standardV2RuntimeAttestation){
		"replayed nonce":        func(a *standardV2RuntimeAttestation) { a.Nonce = strings.Repeat("b", 64) },
		"expired":               func(a *standardV2RuntimeAttestation) { a.ExpiresUnix = now.Unix() },
		"beyond release":        func(a *standardV2RuntimeAttestation) { a.ExpiresUnix = req.ExpiresUnix + 1 },
		"wrong writer":          func(a *standardV2RuntimeAttestation) { a.Request.Scope.Epoch++ },
		"outbox unverified":     func(a *standardV2RuntimeAttestation) { a.Request.OutboxCursor++ },
		"wrong custody":         func(a *standardV2RuntimeAttestation) { a.Request.CustodyDigest = strings.Repeat("e", 64) },
		"wrong recipient":       func(a *standardV2RuntimeAttestation) { a.Recipient = "other-recipient" },
		"wrong broker target":   func(a *standardV2RuntimeAttestation) { a.KafkaRoutingDigest = strings.Repeat("f", 64) },
		"unsigned receipt role": func(a *standardV2RuntimeAttestation) { a.DurableReceipt = false },
		"undefined cancel":      func(a *standardV2RuntimeAttestation) { a.Cancel = false },
		"undefined exit":        func(a *standardV2RuntimeAttestation) { a.FundedExit = false },
		"unreconciled V1":       func(a *standardV2RuntimeAttestation) { a.HoldReconciled = false },
	} {
		t.Run(name, func(t *testing.T) {
			x := in
			mutate(&x)
			if e := p.verify(req, nonce, sign(x), now); !errors.Is(e, errStandardV2RuntimeIncomplete) {
				t.Fatal("changed evidence accepted")
			}
		})
	}
	ok.DeliverySignature = ok.AuthoritySignature
	if e := p.verify(req, nonce, ok, now); !errors.Is(e, errStandardV2RuntimeIncomplete) {
		t.Fatal("wallet signature accepted as delivery")
	}
	p.DeliveryKey = p.AuthorityKey
	if e := p.verify(req, nonce, sign(in), now); !errors.Is(e, errStandardV2RuntimeIncomplete) {
		t.Fatal("shared authority key accepted")
	}
}

func TestStandardProductionFuturesV2MainRegistrationStaysDefaultOff(t *testing.T) {
	reg, cfg, _, now := startupFixture(t, []string{"BTC-BI2XUSD"})
	out, e := registerStandardFuturesV2Runtime(t.Context(), reg, standardV2CandidateConfig{}, nil, now)
	if e != nil || out == nil || len(out.dispatch.lanes) != 0 {
		t.Fatal("standard default did not preserve empty V2 lanes", e)
	}
	out.Close()
	if out, e := registerStandardFuturesV2Runtime(t.Context(), reg, cfg, nil, now); out != nil || !errors.Is(e, errStandardV2RuntimeIncomplete) {
		t.Fatal("offline approved evidence mounted without explicit live provider")
	}
	calls := 0
	provider := &standardV2SignedRuntimeProvider{Lanes: map[string]standardV2RuntimeLane{"BTC-BI2XUSD": {Close: func() { calls++ }}}}
	out, e = registerStandardFuturesV2Runtime(t.Context(), reg, cfg, provider, now)
	if e == nil || out == nil || len(out.dispatch.lanes) != 0 || calls != 1 {
		t.Fatal("missing capability was not denied with all lane resources closed", e, calls)
	}
	if requireSupportedFuturesV2LiveMode("active") == nil {
		t.Fatal("activation unexpectedly exposed")
	}
}
