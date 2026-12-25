//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Synthetic actual wire + independent original/current proof; the native
// response below is a test fixture, never a production capability source.
func stockActorPreparedFixtureV1(t *testing.T, now int64) (StockActorPreparedClaimV1, StockActorPublicationClaimV1, StockActorPublicationAdmissionInputsV1, StockPublicationPreflightPinV1, []byte) {
	t.Helper()
	r, _, _ := unionOldFixtureV1(t, "OPEN_OWNER", false)
	r.GrantSHA256 = ownerModeDigestV3([]byte(strings.Repeat("g", 43)))
	current, cp, sig := unionCurrentFixtureV1(t, r, now)
	q, raw := sealUnionIndependentFixtureV1(t, &r, current, cp, sig, now)
	f := newRecoveryFixtureV3(t, "post-only")
	unionReadOriginalFixtureV1(r, &f.r, &f.pin, current, now)
	rp, reader, mRaw, _ := f.sealed(t, nil)
	var m OwnerModeRecoveryManifestV3
	if json.Unmarshal(mRaw, &m) != nil {
		t.Fatal("manifest")
	}
	m.ObservedUnix, m.ExpiresUnix = now, now+20
	mRaw = recoveryJSONV3(t, m)
	q.OriginalReadSHA256, q.OriginalRecoverySignerRef, q.OriginalRecoveryKeySHA256, q.OriginalRecoveryKey = m.ReaderSHA256, rp.RecoverySignerRef, ownerModeDigestV3(rp.RecoverySigner), rp.RecoverySigner
	held := StockPublicationRetainedReviewV1{Version: 1, Mode: StockPublicationActiveReviewModeV1, Active: &StockPublicationRetainedActiveV1{Pin: q, Current: retainedPrestateFixtureV1(t, current, r.CurrentSourceOriginal, r.CurrentBookOriginal, cp, sig), Ordinary: &StockPublicationRetainedOrdinaryOriginalV1{rp, f.plan, reader, mRaw, ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), mRaw...))}}}
	hpin, env := retainedPreflightFixtureV1(t, r, q, raw, held, now)
	proof := recoveryJSONV3(t, held)
	key, e := EncodeStockActorPublicationKeyV1(StockActorPublicationKeyV1{1, StockActorPublicationLaneV1, r.Head.ReleaseRef, r.Head.ReleaseEpoch, r.Head.Symbol, r.DispatchNo, r.Actor, r.ItemRef, r.NativeTxID, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256})
	if e != nil {
		t.Fatal(e)
	}
	_, headers, e := StockActorPublicationHeadersV1(key, r.Destination)
	if e != nil {
		t.Fatal(e)
	}
	ap, vp := protectPinV1(31, "independent-actor-admission"), protectPinV1(32, "independent-actor-receipt")
	a := StockActorPublicationAdmissionV1{Version: 1, Role: StockActorPublicationAdmissionRoleV1, SignerRef: ap.Ref, ApprovalRef: "one-publication-approval", Purpose: "CLAIM", AttemptRef: "one-durable-attempt", ReviewApprovalRef: q.Scope.ReadApprovalRef, ReviewApprovalSHA256: q.Scope.ReadApprovalSHA256, ReviewSHA256: ownerModeDigestV3(raw), IndependentOriginalProofSHA256: ownerModeDigestV3(proof), KeySHA256: ownerModeDigestV3(key), HeadersSHA256: ownerModeDigestV3(headers), Head: r.Head, GrantEpoch: r.GrantEpoch, GrantSHA256: r.GrantSHA256, Destination: r.Destination, PreviousDispatch: r.PreviousDispatch, PreviousEventSHA256: r.PreviousEventSHA256, ProducerRef: "independent-actor-producer", ReceiptVerifierRef: vp.Ref, ReceiptVerifierKeySHA256: ownerModeDigestV3(vp.Key), ClusterID: strings.Repeat("a", 22), Topic: StockActorPublicationTopicPrefixV1 + "btc", Partition: 0, IssuedUnix: now - 1, ExpiresUnix: now + 12}
	if r.PreviousDispatch > 0 {
		a.PreviousReceiptSHA256 = rnTestHash("previous receipt")
	}
	ar := recoveryJSONV3(t, a)
	in := StockActorPublicationAdmissionInputsV1{ar, protectSignV1(31, StockActorPublicationAdmissionDomainV1, ar), raw, proof, key}
	p := StockActorPublicationAdmissionPinV1{q.Scope, a, ap, vp}
	prep, e := PrepareStockActorClaimV1(p, in, hpin, env, now)
	if e != nil {
		t.Fatal("actual independent semantic original and admission", e)
	}
	c := StockActorPublicationClaimV1{Version: 1, Status: "CLAIMED", AttemptRef: a.AttemptRef, PublicationApprovalRef: a.ApprovalRef, ClaimNativeTxID: "99", ClaimedUnix: now, KeyOriginal: key, HeadersOriginal: headers, EventOriginal: r.EventOriginal, ReviewSHA256: a.ReviewSHA256, GrantEpoch: a.GrantEpoch, GrantSHA256: a.GrantSHA256, PreviousDispatch: a.PreviousDispatch, PreviousEventSHA256: a.PreviousEventSHA256, PreviousReceiptSHA256: a.PreviousReceiptSHA256, ExpiresUnix: a.ExpiresUnix}
	return prep, c, in, hpin, env
}
func TestStockActorBrokerOnePermitAndExactRecordV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	prep, c, in, hpin, env := stockActorPreparedFixtureV1(t, now)
	bad := in
	bad.IndependentOriginalProof = []byte("{}")
	if _, e := PrepareStockActorClaimV1(prep.pin, bad, hpin, env, now); e == nil {
		t.Fatal("raw digest cannot replace independently verified original proof")
	}
	if _, ok := (&StockActorNativeFreshClaimV1{}).consume(prep.pin, now); ok {
		t.Fatal("raw decoder or zero permit admitted")
	}
	// Only this synthetic test constructs the wallet-private state; actual
	// production fixed native claim role is not mounted by this source.
	native := StockActorNativeClaimOriginalV1{prep, recoveryJSONV3(t, c), now, true}
	permit := StockActorNativeFreshClaimV1{state: &stockActorNativeFreshClaimStateV1{original: native}}
	copied := permit
	got, ok := permit.consume(prep.pin, now)
	if !ok {
		t.Fatal("valid scoped fixture fresh permit")
	}
	if _, ok = copied.consume(prep.pin, now); ok {
		t.Fatal("copied capability resent")
	}
	c.Status = "RECONCILE_ONLY"
	replay := StockActorNativeFreshClaimV1{state: &stockActorNativeFreshClaimStateV1{original: StockActorNativeClaimOriginalV1{prep, recoveryJSONV3(t, c), now, true}}}
	if _, ok = replay.consume(prep.pin, now); ok {
		t.Fatal("reconcile-only sent")
	}
	r, e := stockActorKafkaRecordV1(got, prep.pin.Expected.Destination)
	if e != nil {
		t.Fatal(e)
	}
	k, v, h, ok := stockActorObservedRecordV1(got, prep.pin.Expected.Destination, &r)
	if !ok || !bytes.Equal(k, got.KeyOriginal) || !bytes.Equal(v, got.EventOriginal) || !bytes.Equal(h, got.HeadersOriginal) {
		t.Fatal("exact actor broker record retained")
	}
	r, e = stockActorKafkaRecordV1(got, prep.pin.Expected.Destination)
	if e != nil {
		t.Fatal(e)
	}
	r.Headers[0].Value = []byte("altered")
	if _, _, _, ok = stockActorObservedRecordV1(got, prep.pin.Expected.Destination, &r); ok {
		t.Fatal("wrong broker header observed")
	}
}
func TestStockActorObserverDurableOriginalV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	prep, c, in, _, _ := stockActorPreparedFixtureV1(t, now)
	a := prep.pin.Expected
	original := StockActorNativeClaimOriginalV1{prep, recoveryJSONV3(t, c), now, true}
	approval := []byte(`{"independent":"synthetic pre-admitted observation only"}`)
	s := StockActorObservationScopeV1{Version: 1, StoreObservationRef: "durable-observation", IndependentObservationApprovalRef: "independent-observation-approval", IndependentObservationApprovalSHA256: ownerModeDigestV3(approval), ClaimOriginalSHA256: ownerModeDigestV3(original.original), PublicationApprovalRef: a.ApprovalRef, AttemptRef: a.AttemptRef, ClaimNativeTxID: c.ClaimNativeTxID, ReceiptApprovalRef: "reserved-receipt-approval", ClaimedUnix: c.ClaimedUnix, ObserveExpiresUnix: now + 8, ReceiptExpiresUnix: now + 10, GrantEpoch: a.GrantEpoch, GrantSHA256: a.GrantSHA256, Destination: a.Destination, ProducerRef: a.ProducerRef, VerifierRef: a.ReceiptVerifierRef, VerifierKeySHA256: a.ReceiptVerifierKeySHA256, ClusterID: a.ClusterID, Topic: a.Topic, Partition: 0, KeySHA256: a.KeySHA256, EventSHA256: ownerModeDigestV3(c.EventOriginal), HeadersSHA256: a.HeadersSHA256}
	if !s.matchesOriginal(original) {
		t.Fatal("actual independently retained original fixture")
	}
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	header := recoveryJSONV3(t, s)
	path := filepath.Join(dir, stockActorObservationFileV1)
	if e = os.WriteFile(path, append(bytes.Clone(header), '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	pin := StockActorObservationStorePinV1{dir, ownerModeDigestV3(header), uint64(st.Dev), uint64(st.Ino), s}
	store, e := OpenStockActorObservationStoreV1(pin)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	if other, e := OpenStockActorObservationStoreV1(pin); e == nil {
		other.Close()
		t.Fatal("parallel observer owner")
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, 32))
	at := KafkaPublicationLocator{s.ClusterID, s.Topic, 0, 40}
	if _, e = stockActorSignDurableObservationV1(s, store, at, key, now); e == nil {
		t.Fatal("receipt signed before actual durable observation")
	}
	rec, e := stockActorKafkaRecordV1(c, s.Destination)
	if e != nil {
		t.Fatal(e)
	}
	k, v, h, ok := stockActorObservedRecordV1(c, s.Destination, &rec)
	if !ok {
		t.Fatal("exact synthetic broker record")
	}
	proof := StockActorPublicationReadbackProofV1{1, StockActorPublicationReadbackRoleV1, s.VerifierRef, s.ReceiptApprovalRef, s.PublicationApprovalRef, s.AttemptRef, s.GrantEpoch, s.GrantSHA256, s.Destination, s.ProducerRef, s.ClusterID, s.Topic, 0, at.Offset, k, v, h, now, s.StoreObservationRef}
	wrong := proof
	wrong.HeadersOriginal = []byte("different")
	if _, e = store.persist(s, wrong); e == nil {
		t.Fatal("wrong headers durably admitted")
	}
	if _, e = store.persist(s, proof); e != nil {
		t.Fatal("actual temp-file fsync", e)
	}
	receipt, e := stockActorSignDurableObservationV1(s, store, at, key, now)
	if e != nil {
		t.Fatal("exact signed persisted observation", e)
	}
	copied := *store
	copied.Close()
	if _, e = store.prior(s); e == nil {
		t.Fatal("copied store failed to close shared owner")
	}
	store, e = OpenStockActorObservationStoreV1(pin)
	if e != nil {
		t.Fatal("actual reopen", e)
	}
	defer store.Close()
	replay, e := stockActorSignDurableObservationV1(s, store, at, key, now+1)
	if e != nil || !bytes.Equal(receipt.ReceiptOriginal, replay.ReceiptOriginal) || !bytes.Equal(receipt.ReceiptSignature, replay.ReceiptSignature) || !bytes.Equal(receipt.ReadbackProofOriginal, replay.ReadbackProofOriginal) {
		t.Fatal("exact original after reopen", e)
	}
	other := at
	other.Offset++
	if _, e = stockActorSignDurableObservationV1(s, store, other, key, now+1); e == nil {
		t.Fatal("different offset reissued receipt")
	}
	wrong = proof
	wrong.Offset++
	if _, e = store.persist(s, wrong); e == nil {
		t.Fatal("different original overwritten")
	}
	// Separate actual signed receipt approval binds the existing signed exact
	// receipt and readback. This is pure verification, not a native ACK.
	a.Purpose = "RECEIPT"
	a.ClaimApprovalRef = prep.pin.Expected.ApprovalRef
	a.ApprovalRef = s.ReceiptApprovalRef
	a.IssuedUnix = now + 1
	a.ReceiptEvidenceSHA256 = ownerModeDigestV3(append(append([]byte(StockActorPublicationReceiptDomainV1), receipt.ReceiptOriginal...), receipt.ReceiptSignature...))
	a.ReadbackProofSHA256 = ownerModeDigestV3(receipt.ReadbackProofOriginal)
	p := prep.pin
	p.Expected = a
	in.ApprovalOriginal = recoveryJSONV3(t, a)
	in.ApprovalSignature = protectSignV1(31, StockActorPublicationAdmissionDomainV1, in.ApprovalOriginal)
	ad, e := VerifyStockActorPublicationAdmissionV1(p, in, now+1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyStockActorPublicationReceiptV1(p, ad, receipt, now+1); e != nil {
		t.Fatal("separate current receipt approval", e)
	}
	obs := SecureStockActorPublicationObserverV1{scope: s, store: store, key: key}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = obs.signObserved(cancelled, at); e == nil {
		t.Fatal("cancelled receipt response")
	}
	if _, e = stockActorSignDurableObservationV1(s, store, at, key, s.ObserveExpiresUnix); e == nil {
		t.Fatal("expired original re-signed")
	}
}
