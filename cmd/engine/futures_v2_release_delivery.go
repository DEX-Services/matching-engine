package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

var errV2ReleaseDeliveryIncomplete = errors.New("Futures V2 release delivery cannot prove exact canonical journal and independent receipt coverage")

// Release delivery has its own publisher lease and external verifier. Never
// put the verifier private key, receiver database or a V1 producer here.
type standardV2ReleaseDeliveryConfig struct {
	Journal  wallet.PublicationJournalConfig
	Lease    wallet.PublicationJournalLease
	Observer wallet.KafkaDestinationClientConfig
}

type standardV2ReleaseDelivery struct {
	journal          *wallet.PublicationJournalClient
	lease            wallet.PublicationJournalLease
	producer         *wallet.SecureKafkaPublicationProducer
	observer         *wallet.KafkaDestinationClient
	pins             standardV2RuntimePins
	target           wallet.SecureKafkaTarget
	mu               sync.Mutex
	floor            int64
	sequence         int64
	checkpointDigest string
}

func (d *standardV2ReleaseDelivery) Close() {
	if d != nil {
		d.observer.Close()
		d.journal.Close()
		d.producer.Close()
	}
}

func newStandardV2ReleaseDelivery(l standardV2RuntimeLane) (out *standardV2ReleaseDelivery, err error) {
	p := l.Pins
	t := l.KafkaTarget
	c := l.Delivery
	if c == nil || c.Journal.Stream != t.Stream || c.Journal.Destination != t.Destination ||
		c.Observer.Verifier != p.VerifierRef || !c.Observer.VerifierKey.Equal(p.VerifierKey) ||
		standardV2KafkaRoutingDigest(c.Observer.Target) != p.KafkaRoutingDigest ||
		c.Journal.PublisherURI == "" || c.Observer.PublisherURI != c.Journal.PublisherURI ||
		c.Observer.ObserverURI == c.Journal.AuthorityURI || c.Observer.Origin == c.Journal.Origin {
		return nil, errV2ReleaseDeliveryIncomplete
	}
	out = &standardV2ReleaseDelivery{pins: p, target: t, lease: c.Lease}
	d := out
	defer func() {
		if err != nil {
			d.Close()
		}
	}()
	out.target.Brokers = append([]string(nil), t.Brokers...)
	out.pins.VerifierKey = append(ed25519.PublicKey(nil), p.VerifierKey...)
	out.journal, err = wallet.NewPublicationJournalClient(c.Journal)
	if err != nil {
		return nil, errV2ReleaseDeliveryIncomplete
	}
	out.producer, err = wallet.NewSecureKafkaPublicationProducer(t, p.ProducerRef, l.KafkaCredential)
	if err != nil {
		return nil, errV2ReleaseDeliveryIncomplete
	}
	out.observer, err = wallet.NewKafkaDestinationClient(c.Observer)
	if err != nil {
		return nil, errV2ReleaseDeliveryIncomplete
	}
	return out, nil
}

func (d *standardV2ReleaseDelivery) checkStartup(ctx context.Context, s wallet.RecoverySnapshot, req standardV2ProviderRequest) error {
	if d == nil || d.producer.CheckBroker(ctx) != nil || int64(len(s.Outbox)) != req.OutboxCursor || int64(len(s.Effects)) != req.Receipts ||
		req.PublishedCursor != req.OutboxCursor {
		return errV2ReleaseDeliveryIncomplete
	}
	head, e := d.journal.ReadHead(ctx, d.lease, s, req.PublishedCursor)
	if e != nil || head.Cursor != req.PublishedCursor || head.Event != nil {
		return errV2ReleaseDeliveryIncomplete
	}
	d.floor, d.sequence, d.checkpointDigest = head.Cursor, s.Sequence, s.SnapshotSHA256
	return nil
}

// One ordered step. SQLite/in-memory substitutes, Kafka producer acknowledgments
// and an unpinned or unsigned receiver result cannot advance the authority's
// cursor. An ambiguous step leaves reconciliation to the exact canonical head.
func (d *standardV2ReleaseDelivery) step(ctx context.Context, s wallet.RecoverySnapshot) (int64, bool, error) {
	if d == nil || ctx == nil || s.Symbol != d.pins.Symbol || s.ReleaseRef != d.pins.Release || s.ReleaseEpoch != d.pins.ReleaseEpoch {
		return 0, false, errV2ReleaseDeliveryIncomplete
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s.Sequence < d.sequence || (s.Sequence == d.sequence && s.SnapshotSHA256 != d.checkpointDigest) {
		return d.floor, false, errV2ReleaseDeliveryIncomplete
	}
	head, e := d.journal.ReadHead(ctx, d.lease, s, d.floor)
	if e != nil || head.Cursor < d.floor || head.Cursor > int64(len(s.Outbox)) {
		return d.floor, false, errV2ReleaseDeliveryIncomplete
	}
	// A lost previous ack may be proven by the authority's durable head.
	d.floor, d.sequence, d.checkpointDigest = head.Cursor, s.Sequence, s.SnapshotSHA256
	if head.Event == nil {
		if head.Cursor != int64(len(s.Outbox)) {
			return d.floor, false, errV2ReleaseDeliveryIncomplete
		}
		return d.floor, true, nil
	}
	if head.Cursor >= int64(len(s.Outbox)) {
		return d.floor, false, errV2ReleaseDeliveryIncomplete
	}
	event := *head.Event
	loc, e := d.producer.Produce(ctx, event)
	if e != nil {
		return d.floor, false, wallet.ErrPublicationUnknown
	}
	v, e := d.observer.Observe(ctx, event, loc)
	if e != nil {
		return d.floor, false, wallet.ErrPublicationUnknown
	}
	a, e := wallet.VerifySecureKafkaDestinationAttestation(d.target, event, v, d.pins.VerifierRef, d.pins.VerifierKey)
	if e != nil {
		return d.floor, false, errV2ReleaseDeliveryIncomplete
	}
	ack, e := d.journal.Acknowledge(ctx, d.lease, event, a)
	if e != nil || ack.DispatchNo != d.floor+1 {
		return d.floor, false, wallet.ErrPublicationUnknown
	}
	d.floor = ack.DispatchNo
	return d.floor, d.floor == int64(len(s.Outbox)), nil
}

func (s *standardV2PreparedStartup) reconcileReleasePublication(ctx context.Context, symbol string, pin wallet.RecoveryExpectation) (int64, bool, error) {
	if s == nil || s.dispatch == nil || s.dispatch.closed.Load() || ctx == nil {
		return 0, false, errV2ReleaseDeliveryIncomplete
	}
	l, ok := s.dispatch.lanes[symbol]
	d := s.delivery[symbol]
	book, valid := l.authority.(*standardV2OwnedBook)
	if !ok || !valid || d == nil || book == nil || book.recoveryPin == nil ||
		pin.ReleaseRef != l.scope.Release || pin.ReleaseEpoch != d.pins.ReleaseEpoch ||
		pin.ApprovalRef != book.recoveryPin.approvalRef || !pin.Signer.Equal(s.recoverySigners[symbol]) ||
		l.authority.AssertCurrent(ctx, l.scope) != nil {
		return 0, false, errV2ReleaseDeliveryIncomplete
	}
	client, ok := book.exec.(*wallet.Client)
	if !ok {
		return 0, false, errV2ReleaseDeliveryIncomplete
	}
	snap, e := client.ReadRecovery(ctx, book.lease, pin)
	if e != nil || snap.WriterGeneration != l.scope.Epoch {
		return 0, false, errV2ReleaseDeliveryIncomplete
	}
	// Pin is supplied by independent approved checkpoint provisioning.
	// The old admission expiry cannot erase a committed outbox obligation.
	work, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	closeStop := context.AfterFunc(book.ctx, stop)
	defer closeStop()
	return d.step(work, snap)
}
