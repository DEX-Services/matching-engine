package futuresv2wallet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func recoveryTestRecord(t *testing.T) (RecoveryExpectation, recoveryManifest, recoveryView, ed25519.PrivateKey, time.Time) {
	t.Helper()
	now := time.Now().UTC()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p := RecoveryExpectation{ReleaseRef: "approved-release", CheckpointRef: "checkpoint-23", ApprovalRef: "independent-cutover", ReleaseEpoch: 4, Sequence: 23, Signer: pub}
	m := recoveryManifest{Version: 1, Symbol: ordinarySymbol, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Writer: fixtureWriter, Generation: 6,
		CheckpointRef: p.CheckpointRef, Sequence: p.Sequence, ApprovalRef: p.ApprovalRef, Product: "LIMIT_GTC", Currency: "BI2XUSD",
		IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), V1Drained: true}
	sum := sha256.Sum256([]byte("fixture-digest"))
	id, _ := json.Marshal([4]string{ordinarySymbol, p.ReleaseRef, "trader", "approved-order"})
	h := sha256.Sum256(id)
	s := recoveryView{Symbol: m.Symbol, ReleaseRef: m.ReleaseRef, ReleaseEpoch: m.ReleaseEpoch, CustodyReconciled: true,
		Orders: []RecoveryOrder{{ID: "v2-" + hex.EncodeToString(h[:]), Account: "trader", ClientID: "approved-order", Side: "LONG",
			PriceRaw: 10_000_000_000, QtyRaw: 200_000_000, FilledRaw: 100_000_000, HeldRaw: 22_000_000, CreatedNS: now.UnixNano(), Version: 2, Leverage: 5}},
		Positions: []RecoveryPosition{{ID: "lot-1", Account: "trader", Side: "LONG", QtyRaw: 100_000_000, EntryPriceRaw: 10_000_000_000, RiskRaw: 20_000_000, Version: 1}},
		Effects:   []RecoveryEffect{{ID: "applied-fill", Kind: "opening", Digest: hex.EncodeToString(sum[:])}},
		Outbox:    []RecoveryEvent{{EffectID: "applied-fill", TradeID: "trade-1", CandidateDigest: hex.EncodeToString(sum[:])}},
	}
	return p, m, s, key, now
}
func makeRecoveryEnvelope(t *testing.T, p *RecoveryExpectation, m recoveryManifest, key ed25519.PrivateKey, raw []byte) recoveryEnvelope {
	t.Helper()
	h := sha256.Sum256(raw)
	m.SnapshotSHA256 = hex.EncodeToString(h[:])
	p.SnapshotSHA256 = m.SnapshotSHA256
	msg, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return recoveryEnvelope{Sequence: m.Sequence, Snapshot: raw, Manifest: msg, Signature: ed25519.Sign(key, msg)}
}

func TestRecoverySnapshotChecksBothSignedScopeAndCanonicalOwnedState(t *testing.T) {
	for _, name := range []string{"valid", "other release", "wrong approval", "newer unpinned head", "bad signer", "bad signature", "expired",
		"undrained V1", "unresolved cash", "overfilled order", "wrong owner ID", "missing outbox", "duplicate JSON member", "null signed amount"} {
		t.Run(name, func(t *testing.T) {
			p, m, s, k, now := recoveryTestRecord(t)
			switch name {
			case "other release":
				m.ReleaseRef = "other"
			case "wrong approval":
				m.ApprovalRef = "other"
			case "newer unpinned head":
				m.Sequence++
			case "bad signer":
				p.Signer = ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
			case "expired":
				m.IssuedAt = now.Add(-time.Minute)
				m.ExpiresAt = now
			case "undrained V1":
				m.V1OrderLocks = 1
			case "unresolved cash":
				s.UnresolvedEffects = 1
			case "overfilled order":
				s.Orders[0].FilledRaw = s.Orders[0].QtyRaw
			case "wrong owner ID":
				s.Orders[0].Account = "someone-else"
			case "missing outbox":
				s.Outbox = []RecoveryEvent{}
			}
			raw, e := json.Marshal(s)
			if e != nil {
				t.Fatal(e)
			}
			if name == "duplicate JSON member" {
				raw = append([]byte(`{"orders":[],`), raw[1:]...)
			}
			if name == "null signed amount" {
				raw = []byte(strings.Replace(string(raw), `"FilledRaw":100000000`, `"FilledRaw":null`, 1))
			}
			wire := makeRecoveryEnvelope(t, &p, m, k, raw)
			if name == "bad signature" {
				wire.Signature[8] ^= 1
			}
			v, e := verifyRecoverySnapshot(wire, fixtureLease(t, 6), p, now)
			if name == "valid" {
				if e != nil || len(v.Orders) != 1 || v.Orders[0].FilledRaw != 100_000_000 || len(v.Outbox) != 1 || v.Sequence != 23 {
					t.Fatalf("exact authorized recovery did not preserve owned order: %+v %v", v, e)
				}
			} else if !errors.Is(e, ErrAuthority) || v.Sequence != 0 || len(v.Orders) != 0 {
				t.Fatalf("invalid signed recovery leaked a usable snapshot: %+v %v", v, e)
			}
		})
	}
}

func TestRecoverySnapshotUsesExactMutualTLSAndCannotFallBackToSettlement(t *testing.T) {
	p, m, s, k, _ := recoveryTestRecord(t)
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	wire := makeRecoveryEnvelope(t, &p, m, k, raw)
	var calls atomic.Int32
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != RecoveryPath || r.URL.RawQuery != "" ||
			string(b) != `{"symbol":"BTC-BI2XUSD","checkpointRef":"checkpoint-23","minimumSequence":23}` ||
			r.Header.Get(WriterOwnerHeader) != fixtureWriter || r.Header.Get(WriterEpochHeader) != "6" ||
			r.Header.Get(WriterTokenHeader) == "" || r.Header.Get("Idempotency-Key") != "" ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !exactIdentity(r.TLS.PeerCertificates[0], writerFixtureURI) {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire)
	})
	c, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	got, e := c.ReadRecovery(context.Background(), fixtureLease(t, 6), p)
	if e != nil || len(got.Orders) != 1 || got.Orders[0].HeldRaw != 22_000_000 || len(got.Positions) != 1 {
		t.Fatalf("actual private recovery request failed: %+v %v", got, e)
	}
	p.SnapshotSHA256 = hex.EncodeToString(make([]byte, 32))
	if got, e = c.ReadRecovery(context.Background(), fixtureLease(t, 6), p); !errors.Is(e, ErrAuthority) || got.Sequence != 0 || calls.Load() != 1 {
		t.Fatal("invalid pin reached the network")
	}
}
