//go:build darwin || linux

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"time"

	"github.com/segmentio/kafka-go"
)

// Independently configured observer. Actual key custody, approved raw
// observation authority and exact original native claim must be supplied
// externally. No key generation, raw caller claim or producer receipt may
// authorize it. The current receipt importer independently re-verifies the
// resulting exact evidence under its later current signed admission.
type SecureStockActorPublicationObserverV1 struct {
	s        secureKafkaSession
	original StockActorNativeClaimOriginalV1
	scope    StockActorObservationScopeV1
	key      ed25519.PrivateKey
	store    *StockActorObservationStoreV1
}

func (SecureStockActorPublicationObserverV1) String() string {
	return "independent secure stock actor broker observer"
}
func (o SecureStockActorPublicationObserverV1) GoString() string           { return o.String() }
func (SecureStockActorPublicationObserverV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func NewSecureStockActorPublicationObserverV1(target StockActorKafkaTargetV1, original StockActorNativeClaimOriginalV1, scope StockActorObservationScopeV1, observationApprovalOriginal []byte, producer, observer StockActorKafkaPrincipalPinV1, credential SecureKafkaCredentials, key ed25519.PrivateKey, store *StockActorObservationStoreV1) (*SecureStockActorPublicationObserverV1, error) {
	if len(key) != ed25519.PrivateKeySize || len(observationApprovalOriginal) == 0 || len(observationApprovalOriginal) > 8192 || store == nil {
		return nil, ErrAuthority
	}
	key = bytes.Clone(key)
	approval := bytes.Clone(observationApprovalOriginal)
	a, ok := original.prepared.admission.Manifest()
	p := original.prepared.pin
	credential, credentialOK := ownStockActorKafkaCredentialsV1(credential)
	t, good := target.secureTarget(a)
	now := time.Now().UTC().Unix()
	if !ok || !good || !credentialOK || a.Purpose != "CLAIM" || !scope.matchesOriginal(original) || now < scope.ClaimedUnix || now >= scope.ObserveExpiresUnix || ownerModeDigestV3(approval) != scope.IndependentObservationApprovalSHA256 || !bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) || !bytes.Equal(key.Public().(ed25519.PublicKey), p.ReceiptVerifier.Key) || !stockActorKafkaPrincipalsV1(a, producer, observer, credential, true, p.ReceiptVerifier, p.AdmissionSigner) {
		return nil, ErrAuthority
	}
	if _, e := store.prior(scope); e != nil {
		return nil, e
	}
	session, e := newSecureKafkaSessionFromApprovedScope(t, a.ReceiptVerifierRef, credential)
	if e != nil {
		return nil, e
	}
	return &SecureStockActorPublicationObserverV1{session, original, scope, key, store}, nil
}
func (o *SecureStockActorPublicationObserverV1) Close() {
	if o != nil {
		o.s.close()
	}
}
func stockActorFetchExactV1(ctx context.Context, client *kafka.Client, c StockActorPublicationClaimV1, s StockActorObservationScopeV1, at KafkaPublicationLocator) (key, value, headers []byte, err error) {
	if client == nil || ctx == nil || ctx.Err() != nil || !kafkaLocatorMatches(at, s.ClusterID, s.Topic) || at.Offset > 999999999999999999 {
		return nil, nil, nil, ErrAuthority
	}
	f, e := client.Fetch(ctx, &kafka.FetchRequest{Topic: at.Topic, Partition: 0, Offset: at.Offset, IsolationLevel: kafka.ReadCommitted, MinBytes: 1, MaxBytes: 64 << 10, MaxWait: 500 * time.Millisecond})
	if e != nil || f == nil {
		return nil, nil, nil, ErrPublicationUnknown
	}
	if f.Records != nil {
		if closer, ok := f.Records.(io.Closer); ok {
			defer closer.Close()
		}
	}
	if f.Error != nil || f.Records == nil || f.Topic != at.Topic || f.Partition != 0 || f.LogStartOffset > at.Offset || f.HighWatermark <= at.Offset || f.LastStableOffset <= at.Offset {
		return nil, nil, nil, ErrPublicationUnknown
	}
	for i := 0; i < 64; i++ {
		r, re := f.Records.ReadRecord()
		if re != nil || r == nil || r.Offset > at.Offset {
			break
		}
		if r.Offset == at.Offset {
			key, value, headers, ok := stockActorObservedRecordV1(c, s.Destination, r)
			if !ok || ctx.Err() != nil {
				return nil, nil, nil, ErrAuthority
			}
			return key, value, headers, nil
		}
	}
	return nil, nil, nil, ErrPublicationUnknown
}

// Returns the exact immutable signed receipt for the externally reserved
// receipt approval ref only after durable authenticated observation. No
// native ACK/import or inferred later current admission occurs here.
func stockActorSignDurableObservationV1(scope StockActorObservationScopeV1, store *StockActorObservationStoreV1, at KafkaPublicationLocator, key ed25519.PrivateKey, now int64) (StockActorPublicationReceiptInputsV1, error) {
	var z StockActorPublicationReceiptInputsV1
	if len(key) != 64 {
		return z, ErrAuthority
	}
	key = bytes.Clone(key)
	if !bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) || ownerModeDigestV3(key.Public().(ed25519.PublicKey)) != scope.VerifierKeySHA256 || now < scope.ClaimedUnix || now >= scope.ObserveExpiresUnix || now >= scope.ReceiptExpiresUnix || !kafkaLocatorMatches(at, scope.ClusterID, scope.Topic) {
		return z, ErrAuthority
	}
	raw, e := store.prior(scope)
	var p StockActorPublicationReadbackProofV1
	if e != nil || !ownerModeDecodeV3(raw, &p, StockActorPublicationReadbackProofMaxV1) || !scope.matchesProof(p) || p.ObservedUnix > now || p.Offset != at.Offset {
		return z, ErrUnknown
	}
	r := StockActorPublicationReceiptV1{Version: 1, Role: StockActorPublicationReceiptRoleV1, SignerRef: scope.VerifierRef, PublicationApprovalRef: scope.PublicationApprovalRef, AttemptRef: scope.AttemptRef, ReceiptApprovalRef: scope.ReceiptApprovalRef, GrantEpoch: scope.GrantEpoch, GrantSHA256: scope.GrantSHA256, Destination: scope.Destination, KeySHA256: scope.KeySHA256, EventSHA256: scope.EventSHA256, ProducerRef: scope.ProducerRef, ClusterID: scope.ClusterID, Topic: scope.Topic, Partition: scope.Partition, Offset: p.Offset, BrokerRecordKeySHA256: ownerModeDigestV3(p.KeyOriginal), BrokerRecordValueSHA256: ownerModeDigestV3(p.EventOriginal), BrokerRecordHeadersSHA256: ownerModeDigestV3(p.HeadersOriginal), IndependentReadbackProofSHA256: ownerModeDigestV3(raw), ObservedUnix: p.ObservedUnix, ExpiresUnix: scope.ReceiptExpiresUnix}
	receipt, e := json.Marshal(r)
	if e != nil || len(receipt) > 8192 {
		return z, ErrAuthority
	}
	sig := ed25519.Sign(key, append([]byte(StockActorPublicationReceiptDomainV1), receipt...))
	check, e := store.prior(scope)
	if e != nil || !bytes.Equal(check, raw) {
		return z, ErrUnknown
	}
	return StockActorPublicationReceiptInputsV1{receipt, sig, raw}, nil
}
func (o *SecureStockActorPublicationObserverV1) signObserved(ctx context.Context, at KafkaPublicationLocator) (StockActorPublicationReceiptInputsV1, error) {
	var z StockActorPublicationReceiptInputsV1
	if ctx == nil || ctx.Err() != nil {
		return z, ErrUnknown
	}
	v, e := stockActorSignDurableObservationV1(o.scope, o.store, at, o.key, time.Now().UTC().Unix())
	now := time.Now().UTC().Unix()
	if e != nil || ctx.Err() != nil || now >= o.scope.ObserveExpiresUnix || now >= o.scope.ReceiptExpiresUnix {
		return z, ErrUnknown
	}
	return v, nil
}
func (o *SecureStockActorPublicationObserverV1) Observe(ctx context.Context, at KafkaPublicationLocator) (StockActorPublicationReceiptInputsV1, error) {
	var z StockActorPublicationReceiptInputsV1
	if o == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	s := o.scope
	now := time.Now().UTC().Unix()
	if !s.matchesOriginal(o.original) || now >= s.ObserveExpiresUnix || !kafkaLocatorMatches(at, s.ClusterID, s.Topic) || at.Offset > 999999999999999999 {
		return z, ErrAuthority
	}
	prior, e := o.store.prior(s)
	if e != nil {
		return z, e
	}
	if len(prior) > 0 {
		return o.signObserved(ctx, at)
	}
	c, ok := o.original.verifiedOriginal()
	if !ok {
		return z, ErrAuthority
	}
	bound, stop := context.WithDeadline(ctx, time.Unix(s.ObserveExpiresUnix, 0))
	defer stop()
	if e = o.s.verifyBroker(bound); e != nil {
		return z, e
	}
	k, v, h, e := stockActorFetchExactV1(bound, o.s.client, c, s, at)
	now = time.Now().UTC().Unix()
	if e != nil || bound.Err() != nil || now >= s.ObserveExpiresUnix {
		return z, ErrPublicationUnknown
	}
	proof := StockActorPublicationReadbackProofV1{Version: 1, Role: StockActorPublicationReadbackRoleV1, VerifierRef: s.VerifierRef, ReceiptApprovalRef: s.ReceiptApprovalRef, PublicationApprovalRef: s.PublicationApprovalRef, AttemptRef: s.AttemptRef, GrantEpoch: s.GrantEpoch, GrantSHA256: s.GrantSHA256, Destination: s.Destination, ProducerRef: s.ProducerRef, ClusterID: s.ClusterID, Topic: s.Topic, Partition: s.Partition, Offset: at.Offset, KeyOriginal: k, EventOriginal: v, HeadersOriginal: h, ObservedUnix: now, StoreObservationRef: s.StoreObservationRef}
	if _, e = o.store.persist(s, proof); e != nil || bound.Err() != nil {
		return z, ErrUnknown
	}
	return o.signObserved(bound, at)
}
