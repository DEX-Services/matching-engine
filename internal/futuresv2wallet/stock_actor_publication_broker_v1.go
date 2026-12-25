package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"reflect"
	"sync"
	"time"

	"github.com/segmentio/kafka-go"
)

// The independently signed publication admission and actual semantic
// original/current review must agree. It is not a native claim, nor a permit.
type StockActorPreparedClaimV1 struct {
	pin             StockActorPublicationAdmissionPinV1
	admission       StockActorPublicationVerifiedAdmissionV1
	inputs          StockActorPublicationAdmissionInputsV1
	proofSignerSPKI []string
}

func PrepareStockActorClaimV1(pin StockActorPublicationAdmissionPinV1, in StockActorPublicationAdmissionInputsV1, preflightPin StockPublicationPreflightPinV1, preflightRaw []byte, now int64) (StockActorPreparedClaimV1, error) {
	return prepareStockActorAdmissionV1(pin, in, preflightPin, preflightRaw, "CLAIM", now)
}

// Shared exact semantic preflight verification; callers separately bind a
// receipt approval to its authenticated original native claim.
func prepareStockActorAdmissionV1(pin StockActorPublicationAdmissionPinV1, in StockActorPublicationAdmissionInputsV1, preflightPin StockPublicationPreflightPinV1, preflightRaw []byte, purpose string, now int64) (StockActorPreparedClaimV1, error) {
	var z StockActorPreparedClaimV1
	if len(preflightRaw) == 0 || len(preflightRaw) > StockPublicationPreflightMaxV1 {
		return z, ErrAuthority
	}
	preflightRaw = bytes.Clone(preflightRaw)
	if len(in.ApprovalOriginal) == 0 || len(in.ApprovalOriginal) > 8192 || len(in.ApprovalSignature) != 64 || len(in.NativeReviewOriginal) == 0 || len(in.NativeReviewOriginal) > StockUnionPublicationReviewMaxV1 || len(in.IndependentOriginalProof) == 0 || len(in.IndependentOriginalProof) > StockPublicationPreflightProofMaxV1 || len(in.KeyOriginal) == 0 || len(in.KeyOriginal) > StockActorPublicationKeyMaxV1 {
		return z, ErrAuthority
	}
	in.ApprovalOriginal, in.ApprovalSignature, in.NativeReviewOriginal, in.IndependentOriginalProof, in.KeyOriginal = bytes.Clone(in.ApprovalOriginal), bytes.Clone(in.ApprovalSignature), bytes.Clone(in.NativeReviewOriginal), bytes.Clone(in.IndependentOriginalProof), bytes.Clone(in.KeyOriginal)

	p, ok := OwnStockActorPublicationAdmissionPinV1(pin)
	q, good := OwnStockPublicationPreflightPinV1(preflightPin, now)
	if !ok || !good || p.Expected.Purpose != purpose || q.Mode != StockPublicationActiveReviewModeV1 || !reflect.DeepEqual(p.Review, *q.Active) || p.Expected.ReviewSHA256 != q.NativeReviewSHA256 || p.Expected.IndependentOriginalProofSHA256 != q.RetainedProofSHA256 {
		return z, ErrAuthority
	}
	env, e := DecodeStockPublicationPreflightV1(preflightRaw, q, now)
	if e != nil {
		return z, e
	}
	held, e := VerifyStockPublicationHeldPreflightV1(preflightRaw, q, now)
	if e != nil {
		return z, e
	}
	ref, event, _, good := held.HeldReview(now)
	if !good || p.Expected.ExpiresUnix > held.expires || !bytes.Equal(env.NativeReviewOriginal, in.NativeReviewOriginal) || !bytes.Equal(env.RetainedProofOriginal, in.IndependentOriginalProof) {
		return z, ErrAuthority
	}
	ad, e := VerifyStockActorPublicationAdmissionV1(p, in, now)
	if e != nil {
		return z, e
	}
	key, _, original, _, _, _, ok := ad.Originals()
	k, e := DecodeStockActorPublicationKeyV1(key)
	if !ok || e != nil || k != (StockActorPublicationKeyV1{1, StockActorPublicationLaneV1, ref.ReleaseRef, ref.ReleaseEpoch, ref.Symbol, ref.DispatchNo, ref.Actor, ref.ItemRef, ref.NativeTxID, ref.PlanSHA256, ref.OutcomeSHA256, ref.EventSHA256}) || !bytes.Equal(event, original) {
		return z, ErrAuthority
	}
	for _, role := range []OwnerFeeSignerPinV1{p.AdmissionSigner, p.ReceiptVerifier} {
		spki, e := x509.MarshalPKIXPublicKey(role.Key)
		if e != nil {
			return z, ErrAuthority
		}
		for _, h := range held.proofSignerSPKI {
			if ownerModeDigestV3(spki) == h {
				return z, ErrAuthority
			}
		}
	}
	return StockActorPreparedClaimV1{p, ad, in, append([]string(nil), held.proofSignerSPKI...)}, nil
}

// These two opaque types are intentionally not created by a public raw
// decoder. Only the concrete independently configured native role client
// can create them on authenticated exact native original readback. CLAIMED
// on its one fresh request creates the one-use permit; RECONCILE_ONLY never
// creates it. Only the fixed private protected native role issues that
// opaque result, not another adapter or a caller-supplied decoded reply.
// Merely holding a signed admission or receipt, even a valid one, cannot
// construct or restore a send permit after process restart.
type StockActorNativeClaimOriginalV1 struct {
	prepared      StockActorPreparedClaimV1
	original      []byte
	observedUnix  int64
	authenticated bool
}

func (v StockActorNativeClaimOriginalV1) verifiedOriginal() (StockActorPublicationClaimV1, bool) {
	if !v.authenticated || v.observedUnix < 1 {
		return StockActorPublicationClaimV1{}, false
	}
	c, e := DecodeStockActorPublicationClaimV1(v.original, v.prepared.admission, v.observedUnix)
	return c, e == nil
}

type StockActorNativeFreshClaimV1 struct {
	state *stockActorNativeFreshClaimStateV1
}
type stockActorNativeFreshClaimStateV1 struct {
	mu       sync.Mutex
	original StockActorNativeClaimOriginalV1
	consumed bool
}

func (v *StockActorNativeFreshClaimV1) consume(pin StockActorPublicationAdmissionPinV1, now int64) (StockActorPublicationClaimV1, bool) {
	if v == nil || v.state == nil {
		return StockActorPublicationClaimV1{}, false
	}
	state := v.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.consumed {
		return StockActorPublicationClaimV1{}, false
	}
	state.consumed = true
	c, ok := state.original.verifiedOriginal()
	if !ok || c.Status != "CLAIMED" || !reflect.DeepEqual(state.original.prepared.pin, pin) || now < state.original.observedUnix || now >= c.ExpiresUnix {
		return StockActorPublicationClaimV1{}, false
	}
	return c, true
}

// Dedicated actor target, never a legacy PublicationStream. Native role
// and admission pin independently configure the exact broker scope, and
// only existing authenticated private metadata/transport is reused.
type StockActorKafkaTargetV1 struct {
	Bootstrap, ClusterID, Topic, Destination string
	Brokers                                  []string
	MinInSync                                int
}

func (t StockActorKafkaTargetV1) secureTarget(a StockActorPublicationAdmissionV1) (SecureKafkaTarget, bool) {
	if len(t.Brokers) == 0 || len(t.Brokers) > 32 {
		return SecureKafkaTarget{}, false
	}
	t.Brokers = append([]string(nil), t.Brokers...)
	s := SecureKafkaTarget{Bootstrap: t.Bootstrap, ClusterID: t.ClusterID, Topic: t.Topic, Destination: t.Destination, Brokers: t.Brokers, MinInSync: t.MinInSync}
	return s, stockActorTopicV1(t.Topic) && s.validBrokerTarget() && t.ClusterID == a.ClusterID && t.Topic == a.Topic && t.Destination == a.Destination && a.Partition == 0
}

// Non-secret identity pins for physically distinct read/produce principals.
// SCRAM principal identity is an authenticated account-name digest, mTLS
// identity a public SPKI digest. Never serialize credential secret values.
type StockActorKafkaPrincipalPinV1 struct{ Ref, IdentitySHA256 string }

func ownStockActorKafkaCredentialsV1(c SecureKafkaCredentials) (SecureKafkaCredentials, bool) {
	if len(c.ServerCAPEM) == 0 || len(c.ServerCAPEM) > 1<<20 || len(c.ClientCertPEM) > 128<<10 || len(c.ClientKeyPEM) > 128<<10 || len(c.SCRAMUser) > 256 || len(c.SCRAMPassword) > 4096 {
		return SecureKafkaCredentials{}, false
	}
	c.ServerCAPEM, c.ClientCertPEM, c.ClientKeyPEM = bytes.Clone(c.ServerCAPEM), bytes.Clone(c.ClientCertPEM), bytes.Clone(c.ClientKeyPEM)
	return c, true
}
func stockActorKafkaPrincipalV1(c SecureKafkaCredentials) (string, error) {
	if c.SCRAMUser != "" {
		if c.SCRAMPassword == "" || len(c.SCRAMUser) > 256 || len(c.ClientCertPEM) != 0 || len(c.ClientKeyPEM) != 0 {
			return "", ErrAuthority
		}
		return ownerModeDigestV3(append([]byte("STOCK_ACTOR_SCRAM_PRINCIPAL_V1\n"), []byte(c.SCRAMUser)...)), nil
	}
	if len(c.ClientCertPEM) == 0 || len(c.ClientCertPEM) > 128<<10 || len(c.ClientKeyPEM) == 0 || len(c.ClientKeyPEM) > 128<<10 {
		return "", ErrAuthority
	}
	cert, e := tls.X509KeyPair(c.ClientCertPEM, c.ClientKeyPEM)
	if e != nil || cert.Leaf == nil {
		return "", ErrAuthority
	}
	return ownerModeDigestV3(cert.Leaf.RawSubjectPublicKeyInfo), nil
}
func stockActorKafkaPrincipalsV1(a StockActorPublicationAdmissionV1, producer, observer StockActorKafkaPrincipalPinV1, credential SecureKafkaCredentials, observe bool, verifier OwnerFeeSignerPinV1, admission OwnerFeeSignerPinV1) bool {
	if producer.Ref != a.ProducerRef || observer.Ref != a.ReceiptVerifierRef || producer.Ref == observer.Ref || !ownerModeDigestsV3(producer.IdentitySHA256, observer.IdentitySHA256) || producer.IdentitySHA256 == observer.IdentitySHA256 {
		return false
	}
	for _, k := range []ed25519.PublicKey{verifier.Key, admission.Key} {
		spki, e := x509.MarshalPKIXPublicKey(k)
		if e != nil || ownerModeDigestV3(spki) == producer.IdentitySHA256 || ownerModeDigestV3(spki) == observer.IdentitySHA256 {
			return false
		}
	}
	id, e := stockActorKafkaPrincipalV1(credential)
	if e != nil {
		return false
	}
	if observe {
		return id == observer.IdentitySHA256
	}
	return id == producer.IdentitySHA256
}

type SecureStockActorPublicationProducerV1 struct {
	s   secureKafkaSession
	pin StockActorPublicationAdmissionPinV1
}

func (SecureStockActorPublicationProducerV1) String() string {
	return "dedicated secure stock actor publication producer"
}
func (p SecureStockActorPublicationProducerV1) GoString() string { return p.String() }
func NewSecureStockActorPublicationProducerV1(target StockActorKafkaTargetV1, pin StockActorPublicationAdmissionPinV1, producer, observer StockActorKafkaPrincipalPinV1, credential SecureKafkaCredentials) (*SecureStockActorPublicationProducerV1, error) {
	p, ok := OwnStockActorPublicationAdmissionPinV1(pin)
	a := p.Expected
	credential, credentialOK := ownStockActorKafkaCredentialsV1(credential)
	s, good := target.secureTarget(a)
	if !ok || !good || !credentialOK || a.Purpose != "CLAIM" || time.Now().UTC().Unix() >= a.ExpiresUnix || !stockActorKafkaPrincipalsV1(a, producer, observer, credential, false, p.ReceiptVerifier, p.AdmissionSigner) {
		return nil, ErrAuthority
	}
	session, e := newSecureKafkaSessionFromApprovedScope(s, a.ProducerRef, credential)
	if e != nil {
		return nil, e
	}
	return &SecureStockActorPublicationProducerV1{session, p}, nil
}
func (p *SecureStockActorPublicationProducerV1) Close() {
	if p != nil {
		p.s.close()
	}
}

func stockActorKafkaHeadersExactV1(key []byte, destination string) ([]kafka.Header, []byte, error) {
	h, raw, e := StockActorPublicationHeadersV1(key, destination)
	if e != nil {
		return nil, nil, e
	}
	out := make([]kafka.Header, len(h))
	for i, x := range h {
		out[i] = kafka.Header{Key: x.Key, Value: []byte(x.Value)}
	}
	return out, raw, nil
}
func stockActorKafkaRecordV1(c StockActorPublicationClaimV1, destination string) (kafka.Record, error) {
	h, raw, e := stockActorKafkaHeadersExactV1(c.KeyOriginal, destination)
	k, e2 := DecodeStockActorPublicationKeyV1(c.KeyOriginal)
	if e != nil || e2 != nil || !bytes.Equal(raw, c.HeadersOriginal) || len(c.EventOriginal) == 0 || len(c.EventOriginal) > 16384 || ownerModeDigestV3(c.EventOriginal) != k.EventSHA256 {
		return kafka.Record{}, ErrAuthority
	}
	return kafka.Record{Key: kafka.NewBytes(bytes.Clone(c.KeyOriginal)), Value: kafka.NewBytes(bytes.Clone(c.EventOriginal)), Headers: h}, nil
}

// Consumes the exact opaque fresh native permit BEFORE any broker metadata
// or send. Unknown, error or expiry never recreates it. The broker locator
// is not an independent observation, receipt, ACK or cursor advancement.
func (p *SecureStockActorPublicationProducerV1) Produce(ctx context.Context, permit *StockActorNativeFreshClaimV1) (KafkaPublicationLocator, error) {
	var z KafkaPublicationLocator
	if p == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	c, ok := permit.consume(p.pin, time.Now().UTC().Unix())
	if !ok {
		return z, ErrAuthority
	}
	a := p.pin.Expected
	rec, e := stockActorKafkaRecordV1(c, a.Destination)
	if e != nil {
		return z, e
	}
	bound, stop := context.WithDeadline(ctx, time.Unix(c.ExpiresUnix, 0))
	defer stop()
	if e = p.s.verifyBroker(bound); e != nil || bound.Err() != nil || time.Now().UTC().Unix() >= c.ExpiresUnix {
		return z, ErrPublicationUnknown
	}
	r, e := p.s.client.Produce(bound, &kafka.ProduceRequest{Topic: a.Topic, Partition: 0, Records: kafka.NewRecordReader(rec), RequiredAcks: kafka.RequireAll, MessageVersion: 2})
	if e != nil || r == nil || r.Error != nil || r.BaseOffset < 0 || r.BaseOffset > 999999999999999999 || len(r.RecordErrors) != 0 || bound.Err() != nil {
		return z, ErrPublicationUnknown
	}
	return KafkaPublicationLocator{a.ClusterID, a.Topic, 0, r.BaseOffset}, nil
}

// Returns the actual fetched raw key, value and canonical ordered header
// bytes, never the producer's claims or a reconstructed legacy record.
func stockActorObservedRecordV1(c StockActorPublicationClaimV1, destination string, r *kafka.Record) (key, value, headers []byte, ok bool) {
	if r == nil || r.Key == nil || r.Value == nil {
		return nil, nil, nil, false
	}
	key, ke := io.ReadAll(io.LimitReader(r.Key, StockActorPublicationKeyMaxV1+1))
	value, ve := io.ReadAll(io.LimitReader(r.Value, 16385))
	want, h, e := stockActorKafkaHeadersExactV1(key, destination)
	if ke != nil || ve != nil || e != nil || !bytes.Equal(key, c.KeyOriginal) || !bytes.Equal(value, c.EventOriginal) || !bytes.Equal(h, c.HeadersOriginal) || len(r.Headers) != len(want) {
		return nil, nil, nil, false
	}
	for i, x := range want {
		if r.Headers[i].Key != x.Key || !bytes.Equal(r.Headers[i].Value, x.Value) {
			return nil, nil, nil, false
		}
	}
	actual := make([]StockActorPublicationHeaderV1, len(r.Headers))
	for i, x := range r.Headers {
		actual[i] = StockActorPublicationHeaderV1{Key: x.Key, Value: string(x.Value)}
	}
	headers, e = json.Marshal(actual)
	if e != nil || !bytes.Equal(headers, h) {
		return nil, nil, nil, false
	}
	return key, value, headers, true
}
