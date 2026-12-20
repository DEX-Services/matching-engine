package futuresv2wallet

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func testPublicationHeadEqual(a, b PublicationHead) bool {
	return a.Sequence == b.Sequence && a.SnapshotSHA256 == b.SnapshotSHA256 && slices.Equal(a.Delivered, b.Delivered)
}

type fixturePublicationStore struct {
	grant                      PublicationGrant
	head                       PublicationHead
	inbox                      map[string]PublicationReference
	received, wrote            int
	wrongAck, loseAck, loseCAS bool
	revokeAck, pending         bool
}

func (s *fixturePublicationStore) auth(g PublicationGrant) bool {
	return g == s.grant && time.Now().UTC().Before(s.grant.ExpiresAt)
}

func (s *fixturePublicationStore) Load(_ context.Context, g PublicationGrant) (PublicationHead, error) {
	if !s.auth(g) {
		return PublicationHead{}, ErrAuthority
	}
	return s.head, nil
}

func (s *fixturePublicationStore) CompareAndSet(_ context.Context, g PublicationGrant, prev, next PublicationHead) error {
	if !s.auth(g) {
		return ErrAuthority
	}
	if !testPublicationHeadEqual(prev, s.head) {
		return ErrPublicationUnknown
	}
	s.head = next
	s.wrote++
	if s.loseCAS {
		return ErrPublicationUnknown
	}
	return nil
}

func (s *fixturePublicationStore) ReceiveOnce(_ context.Context, g PublicationGrant, r PublicationReference) (PublicationAck, error) {
	if !s.auth(g) {
		return PublicationAck{}, ErrAuthority
	}
	s.received++
	if s.pending {
		return PublicationAck{ReferenceSHA256: r.Digest()}, nil
	}
	prior, exists := s.inbox[r.EffectID]
	if exists && prior != r {
		return PublicationAck{}, ErrAuthority
	}
	if !exists {
		for _, old := range s.inbox {
			if old.TradeID == r.TradeID {
				return PublicationAck{}, ErrAuthority
			}
		}
		s.inbox[r.EffectID] = r
	}
	if s.loseAck {
		return PublicationAck{}, ErrPublicationUnknown
	}
	if s.revokeAck {
		s.grant.Generation++
	}
	if s.wrongAck {
		return PublicationAck{ReferenceSHA256: strings.Repeat("b", 64), DurablyCommitted: true}, nil
	}
	return PublicationAck{ReferenceSHA256: r.Digest(), DurablyCommitted: true}, nil
}

func signedPublicationFixture(t *testing.T, seq int64, change func(*recoveryView)) (RecoverySnapshot, PublicationGrant) {
	t.Helper()
	p, m, s, key, now := recoveryTestRecord(t)
	p.Sequence, m.Sequence = seq, seq
	if change != nil {
		change(&s)
	}
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	wire := makeRecoveryEnvelope(t, &p, m, key, raw)
	snapshot, e := verifyRecoverySnapshot(wire, fixtureLease(t, 6), p, now)
	if e != nil {
		t.Fatal(e)
	}
	return snapshot, PublicationGrant{Stream: PublicationStream{Symbol: snapshot.Symbol, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch},
		Publisher: "approved-delivery-workload", ApprovalID: "separate-delivery-grant", Generation: 18,
		Sequence: p.Sequence, SnapshotSHA256: p.SnapshotSHA256, ExpiresAt: now.Add(time.Minute),
		Credential: "synthetic-delivery-only-grant-never-reuse-123456"}
}

func TestReconcilePublicationNoCursorBeforeExactDurableAcceptance(t *testing.T) {
	for _, name := range []string{"pending confirmation", "committed reply lost", "wrong acknowledgment", "expired fence after receiver ACK", "committed cursor reply lost"} {
		t.Run(name, func(t *testing.T) {
			snapshot, g := signedPublicationFixture(t, 23, nil)
			store := &fixturePublicationStore{grant: g, inbox: map[string]PublicationReference{}}
			store.pending = name == "pending confirmation"
			store.loseAck = name == "committed reply lost"
			store.wrongAck = name == "wrong acknowledgment"
			store.revokeAck = name == "expired fence after receiver ACK"
			store.loseCAS = name == "committed cursor reply lost"
			ctx := context.Background()

			// No adapter may trust the exported read projection as signed data.
			snapshot.Outbox[0].TradeID = "forged-trade-on-detached-mirror"
			if got, e := ReconcilePublication(ctx, snapshot, g, store, store); e == nil || got.Sequence != 0 ||
				(name != "committed cursor reply lost" && store.head.Sequence != 0) || store.received != 1 {
				t.Fatalf("advanced or acknowledged ambiguous batch: %+v %v cursor %d, calls %d", got, e, store.head.Sequence, store.received)
			}
			if store.pending && len(store.inbox) != 0 {
				t.Fatal("pending acceptance was persisted")
			}
			g = store.grant
			store.pending, store.loseAck, store.wrongAck, store.revokeAck, store.loseCAS = false, false, false, false, false
			got, e := ReconcilePublication(ctx, snapshot, g, store, store)
			if e != nil || got.Sequence != 23 || len(got.Delivered) != 1 || got.Delivered[0].TradeID != "trade-1" ||
				len(store.inbox) != 1 || store.wrote != 1 {
				t.Fatalf("exact recovery did not reconcile once: %+v %v", got, e)
			}
			wantCalls := store.received
			if replay, e := ReconcilePublication(ctx, snapshot, g, store, store); e != nil || !testPublicationHeadEqual(got, replay) ||
				store.received != wantCalls || store.wrote != 1 {
				t.Fatal("completed checkpoint replay touched receiver/cursor")
			}
		})
	}
}

func TestReconcilePublicationRequiresIndependentExactSignedAndMonotonicScope(t *testing.T) {
	for _, name := range []string{"forged snapshot", "wallet writer used as publisher", "wrong contract", "wrong release", "wrong pin", "expired grant",
		"wrong raw credential", "older checkpoint", "same sequence different snapshot", "previous event missing", "previous candidate changed",
		"same trade different effect", "unrecognized prior kind", "empty first checkpoint"} {
		t.Run(name, func(t *testing.T) {
			s, g := signedPublicationFixture(t, 23, nil)
			store := &fixturePublicationStore{grant: g, inbox: map[string]PublicationReference{}}
			ctx := context.Background()
			switch name {
			case "forged snapshot":
				s.publication = nil
			case "wallet writer used as publisher":
				g.Publisher = s.Writer
				store.grant = g
			case "wrong contract":
				g.Stream.Symbol = "ETH-BI2XUSD"
			case "wrong release":
				g.Stream.ReleaseEpoch++
			case "wrong pin":
				g.SnapshotSHA256 = strings.Repeat("c", 64)
			case "expired grant":
				g.ExpiresAt = time.Now().Add(-time.Second)
				store.grant = g
			case "wrong raw credential":
				g.Credential = strings.Repeat("f", 48)
			case "empty first checkpoint":
				s, g = signedPublicationFixture(t, 22, func(r *recoveryView) {
					r.Effects = []RecoveryEffect{{ID: "reserved-trade", Kind: "reserve", Digest: strings.Repeat("b", 64)}}
					r.Outbox = []RecoveryEvent{}
				})
				store.grant = g
				got, e := ReconcilePublication(ctx, s, g, store, store)
				if e != nil || got.Sequence != 22 || len(got.Delivered) != 0 || store.received != 0 {
					t.Fatal("non-fill reservation reached receiver")
				}
				return
			default:
				if _, e := ReconcilePublication(ctx, s, g, store, store); e != nil {
					t.Fatal(e)
				}
				seq := int64(24)
				if name == "older checkpoint" {
					seq = 22
				}
				if name == "same sequence different snapshot" {
					seq = 23
				}
				s, g = signedPublicationFixture(t, seq, func(r *recoveryView) {
					switch name {
					case "same sequence different snapshot":
						r.Positions[0].Version++
					case "previous event missing":
						r.Effects, r.Outbox = []RecoveryEffect{}, []RecoveryEvent{}
					case "previous candidate changed":
						r.Outbox[0].CandidateDigest = strings.Repeat("b", 64)
					case "same trade different effect":
						r.Outbox[0].EffectID, r.Effects[0].ID = "new-effect-same-trade", "new-effect-same-trade"
					}
				})
				store.grant, store.received, store.wrote = g, 0, 0
				if name == "unrecognized prior kind" {
					store.head.Delivered[0].Kind = "phony"
				}
			}
			if got, e := ReconcilePublication(ctx, s, g, store, store); !errors.Is(e, ErrAuthority) || got.Sequence != 0 ||
				store.received != 0 || store.wrote != 0 {
				t.Fatal("unapproved/rewound/replaced publication touched receiver or cursor", e)
			}
		})
	}
}

func TestReconcilePublicationAdvancesCompleteSetNotLexicalTradeOffset(t *testing.T) {
	s, g := signedPublicationFixture(t, 23, nil)
	store := &fixturePublicationStore{grant: g, inbox: map[string]PublicationReference{}}
	ctx := context.Background()
	if _, e := ReconcilePublication(ctx, s, g, store, store); e != nil {
		t.Fatal(e)
	}
	s, g = signedPublicationFixture(t, 24, func(r *recoveryView) {
		r.Effects = append(r.Effects, RecoveryEffect{ID: "a-new-close", Kind: "closing", Digest: strings.Repeat("b", 64)})
		r.Outbox = append(r.Outbox, RecoveryEvent{EffectID: "a-new-close", TradeID: "trade-2", CandidateDigest: strings.Repeat("c", 64)})
	})
	store.grant = g
	got, e := ReconcilePublication(ctx, s, g, store, store)
	if e != nil || got.Sequence != 24 || got.Delivered[0].EffectID != "a-new-close" || got.Delivered[0].Kind != "closing" ||
		store.received != 2 || len(store.inbox) != 2 || store.wrote != 2 {
		t.Fatalf("lost the later event sorting before a delivered effect: %+v %v", got, e)
	}
}
