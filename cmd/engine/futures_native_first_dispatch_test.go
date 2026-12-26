//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type freshSyntheticBI2XPrestate struct {
	raw             []byte
	scope           futuresV2Scope
	calls           int
	blocked         bool
	waitDeadline    time.Time
	deadlineMatched bool
}

func (r *freshSyntheticBI2XPrestate) ReadBI2XNativePrestate(ctx context.Context, l wallet.BI2XAtomicRecoveryLeaseV1) ([]byte, error) {
	if ctx.Err() != nil || !l.Matches(r.scope.Symbol, r.scope.Writer, r.scope.Epoch) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	if r.blocked {
		return nil, wallet.ErrUnknown
	}
	if !r.waitDeadline.IsZero() {
		d, ok := ctx.Deadline()
		r.deadlineMatched = ok && d.Equal(r.waitDeadline)
		if !r.deadlineMatched {
			return nil, wallet.ErrAuthority
		}
		<-ctx.Done()
		return nil, wallet.ErrUnknown
	}
	return bytes.Clone(r.raw), nil
}

// Explicit synthetic preprovisioning only; the production-shaped journal
// opener never creates, truncates, repairs or chooses a file.
func fixtureZeroV4Journal(t *testing.T, p wallet.BI2XZeroAttemptPinsV4) (*wallet.BI2XZeroAttemptJournalV4, wallet.BI2XZeroAttemptJournalPinV4) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	pinSHA, ok := wallet.BI2XZeroAttemptPinsDigestV4(p)
	if !ok {
		t.Fatal("bad independent original pins")
	}
	h := p.Prestate
	header := wallet.BI2XZeroAttemptJournalHeaderV4{Version: 1, Partition: wallet.BI2XZeroAttemptPartitionV4, Lane: wallet.BI2XAtomicCustodyLaneV1, StoreRef: "fixture-v4-store", ApprovalRef: "fixture-v4-storage-approval", ApprovalSHA256: strings.Repeat("f", 64), OriginalPinsSHA256: pinSHA, InitialHead: wallet.ConditionalProtectionHeadV1{ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, LeaseSHA256: h.LeaseSHA256, CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256}}
	raw, e := json.Marshal(header)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, wallet.BI2XZeroAttemptJournalNameV4)
	contents := append(bytes.Clone(raw), '\n')
	if e = os.WriteFile(file, contents, 0600); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(file)
	if e != nil {
		t.Fatal(e)
	}
	identity := info.Sys().(*syscall.Stat_t)
	external := wallet.BI2XZeroAttemptJournalPinV4{Directory: dir, HeaderSHA256: v3RecoveryTestDigest(raw), ExpectedContentsSHA256: v3RecoveryTestDigest(contents), Header: header, Device: uint64(identity.Dev), Inode: uint64(identity.Ino)}
	j, e := wallet.OpenBI2XZeroAttemptJournalV4(external, p)
	if e != nil {
		t.Fatal(e)
	}
	return j, external
}

type fixtureV4JournalChildConfig struct {
	Pin     wallet.BI2XZeroAttemptJournalPinV4
	Pins    wallet.BI2XZeroAttemptPinsV4
	PlanSHA string
}

func TestNativeFirstDispatchBI2XJournalReopenChild(t *testing.T) {
	path := os.Getenv("BITDX_SYNTHETIC_V4_JOURNAL_CHILD")
	if path == "" {
		t.Skip("child entry only for synthetic cold local-file test")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var cfg fixtureV4JournalChildConfig
	if e = json.Unmarshal(raw, &cfg); e != nil {
		t.Fatal(e)
	}
	j, e := wallet.OpenBI2XZeroAttemptJournalV4(cfg.Pin, cfg.Pins)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	pending, e := newStandardFreshBI2XPendingRecovery(j)
	if e != nil || pending.digest != cfg.PlanSHA || pending.bi2xContentsSHA != cfg.Pin.ExpectedContentsSHA256 {
		t.Fatal("cold child failed exact pending original", e)
	}
	if _, e = j.RecordPending(wallet.BI2XZeroAttemptProofV4{}); e != wallet.ErrUnknown {
		t.Fatal("cold child permitted another local pending write", e)
	}
}

func TestNativeFirstDispatchBI2XSameOriginalMark(t *testing.T) {
	t.Run("unknown_send_ack", func(t *testing.T) { runNativeFirstDispatchBI2XSameOriginalMark(t, false, false, false, false) })
	t.Run("canceled_after_fsync_before_send", func(t *testing.T) { runNativeFirstDispatchBI2XSameOriginalMark(t, true, false, false, false) })
	t.Run("verified_recovered_mirror_requires_fresh_durable_gate", func(t *testing.T) { runNativeFirstDispatchBI2XSameOriginalMark(t, false, true, false, false) })
	t.Run("verified_mirror_canceled_after_durable_pending", func(t *testing.T) { runNativeFirstDispatchBI2XSameOriginalMark(t, true, true, false, false) })
	t.Run("verified_mirror_expiry_during_protected_read", func(t *testing.T) { runNativeFirstDispatchBI2XSameOriginalMark(t, false, true, true, false) })
	t.Run("verified_mirror_tamper_after_fsync_before_return", func(t *testing.T) { runNativeFirstDispatchBI2XSameOriginalMark(t, false, true, false, true) })

}
func runNativeFirstDispatchBI2XSameOriginalMark(t *testing.T, cancelAfterPending, useMirror, mirrorExpiryDuringRead, tamperAfterPending bool) {
	now := time.Now().UTC()
	s := standardExecutionScope()
	s.Symbol = "BI2X-BI2XUSD"
	var mirror *standardBI2XRecoveredMirror
	var priorPlan, priorBook, priorSource []byte
	sourceSeq, bookSeq := int64(1), int64(1)
	if useMirror {
		// Actual prior synthetic signed recovery, two independently checked
		// original-reader observations, then private mirror restoration.
		prior, read, _ := bi2xRecoveryTestAttempt(t, false, false)
		var err error
		if mirrorExpiryDuringRead {
			// Same existing synthetic independent recovery signer; shorter signed
			// post-head horizon, not a fabricated mirror field or plan expiry.
			var m wallet.BI2XAtomicRecoveryManifestV1
			if err = json.Unmarshal(prior.manifest, &m); err != nil {
				t.Fatal(err)
			}
			m.ExpiresUnix = time.Now().Unix() + 2
			raw := v3RecoveryTestJSON(t, m)
			seed := sha256.Sum256([]byte("isolated synthetic engine recovery fixture only"))
			key := ed25519.NewKeyFromSeed(seed[:])
			prior, err = newStandardBI2XRecoveryAttempt(prior.binding, prior.pin, prior.plan, raw, ed25519.Sign(key, append([]byte(wallet.BI2XAtomicRecoveryDomainV1), raw...)))
			if err != nil {
				t.Fatal(err)
			}
		}
		mirror, err = prior.restoreCurrent(t.Context())
		if err != nil || mirror == nil || read.calls != 2 {
			t.Fatal("failed actual prior verified mirror fixture", err)
		}
		defer mirror.Close()
		s = prior.binding.scope
		priorPlan = bytes.Clone(prior.plan)
		var img struct {
			Book   string `json:"postBookBytes"`
			Source string `json:"postSourceBytes"`
		}
		if e := json.Unmarshal(read.raw, &img); e != nil {
			t.Fatal(e)
		}
		priorBook, err = base64.StdEncoding.DecodeString(img.Book)
		if err != nil {
			t.Fatal(err)
		}
		priorSource, err = base64.StdEncoding.DecodeString(img.Source)
		if err != nil {
			t.Fatal(err)
		}
		sourceSeq, bookSeq = mirror.signed.CurrentSourceSequence, mirror.signed.CurrentBookSequence
	}
	token := strings.Repeat("a", 43)
	lease, e := wallet.NewBI2XAtomicRecoveryLeaseV1(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("b", 64)
	i := wallet.OwnerModeIntentV3{Version: 4, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9, OwnerID: "fixture-owner", ClientID: "fixture-client", IntentRef: "fixture-intent", PolicyRef: "policy", PolicySHA256: d, CustodyRef: "custody", CustodyVersion: 1, CustodySHA256: d, Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 10, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true, NotBeforeUnix: now.Unix() - 1, ExpiresUnix: now.Unix() + 10}
	if useMirror {
		i.OwnerID, i.ClientID, i.IntentRef = "synthetic-owner", "distinct-fresh-client", "distinct-fresh-intent"
		i.PolicyRef, i.PolicySHA256 = "fixture-policy", strings.Repeat("a", 64)
		i.CustodyRef, i.CustodyVersion, i.CustodySHA256 = "fixture-custody", 2, strings.Repeat("b", 64)
	}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	ih, e := wallet.BI2XAtomicIntentDigestV1(i)
	if e != nil {
		t.Fatal(e)
	}
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	prepKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	markKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	policyKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	readerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	recKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	b := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": bookSeq, "orders": []any{}})
	if useMirror {
		b = bytes.Clone(priorBook)
	}
	bh := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": sourceSeq, "bookSequence": bookSeq, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "version": 1, "custodySha256": d}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	if useMirror {
		src = bytes.Clone(priorSource)
	}
	sh := v3RecoveryTestDigest(src)
	if useMirror && (sh != mirror.signed.CurrentSourceSHA256 || bh != mirror.signed.CurrentBookSHA256) {
		t.Fatal("fresh source is not the actual verified prior post-head")
	}

	pin := wallet.NativePlanPrestatePinV1{Version: 4, Lane: wallet.BI2XAtomicCustodyLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: sourceSeq, BookSequence: bookSeq, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: v3RecoveryTestDigest([]byte(token)), CheckpointSignerRef: "fixture-checkpoint", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: now.Unix() + 10}
	cp := v3RecoveryTestJSON(t, wallet.NativePlanCheckpointV1{Version: 4, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, CheckpointRef: s.Checkpoint, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: sourceSeq, BookSequence: bookSeq, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now.Unix() - 1, ExpiresUnix: now.Unix() + 8})
	rawReader := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": sourceSeq, "bookSequence": bookSeq, "sourceSha256": sh, "bookSha256": bh, "sourceBytes": base64.StdEncoding.EncodeToString(src), "bookBytes": base64.StdEncoding.EncodeToString(b)})
	mark := wallet.BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Symbol: s.Symbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X", HostRef: "fixture-host", ReleaseRef: s.Release, ReleaseEpoch: 9, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: sourceSeq, BookSequence: bookSeq, SourceHeadSHA256: sh, BookHeadSHA256: bh, PriceRaw: 100, OriginalTimestampMillis: now.Add(-100 * time.Millisecond).UnixMilli(), ReadAtMillis: now.Add(-50 * time.Millisecond).UnixMilli(), ExpiresMillis: now.Add(3 * time.Second).UnixMilli(), RawFrameSHA256: d, ReaderPolicySHA256: d, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: now.Add(-time.Second).UnixMilli(), ReaderLeaseEndMillis: now.Add(10 * time.Second).UnixMilli(), MarkSignerRef: "fixture-mark"}
	markRaw, e := wallet.BI2XAtomicMarkSignBytesV1(mark)
	if e != nil {
		t.Fatal(e)
	}
	markProof := wallet.NativePlanPreparationMarkV1{Mark: mark, Signature: ed25519.Sign(markKey, markRaw)}
	// Exact independently signed synthetic original standing reader lease
	// accepted by the actual transport's configured issuer verification.
	// No external Redis read or actual native authority is created.
	readerLeaseFixture := func(signer ed25519.PrivateKey, generation uint64) []byte {
		claims := v3RecoveryTestJSON(t, struct {
			Version         int    `json:"version"`
			Role            string `json:"role"`
			HostRef         string `json:"hostRef"`
			ReleaseRef      string `json:"releaseRef"`
			PolicySHA256    string `json:"policySha256"`
			Generation      uint64 `json:"generation"`
			NotBeforeUnixMS int64  `json:"notBeforeUnixMs"`
			ExpiresUnixMS   int64  `json:"expiresUnixMs"`
			Status          string `json:"status"`
		}{1, "BI2X_MARK_READER", mark.HostRef, mark.ReleaseRef, mark.ReaderPolicySHA256, generation, mark.ReaderLeaseStartMillis, mark.ReaderLeaseEndMillis, "active"})
		return append(v3RecoveryTestJSON(t, struct {
			Claims    []byte `json:"claims"`
			Signature []byte `json:"signature"`
		}{claims, ed25519.Sign(signer, append([]byte("BITDX_BI2X_STANDING_MARK_LEASE_V1\n"), claims...))}), '\n')
	}
	exactLease := readerLeaseFixture(readerKey, mark.ReaderLeaseGeneration)
	ob := &standardBI2XAtomicObservation{pin: standardBI2XAtomicObservationPin{HostRef: mark.HostRef, ReleaseRef: mark.ReleaseRef, ReaderPolicySHA256: mark.ReaderPolicySHA256, MarkSignerRef: mark.MarkSignerRef, MarkSigner: markKey.Public().(ed25519.PublicKey)}, observation: wallet.BI2XStandingObservationV1{HostRef: mark.HostRef, ReleaseRef: mark.ReleaseRef, ReaderPolicySHA256: mark.ReaderPolicySHA256, ReaderLeaseGeneration: mark.ReaderLeaseGeneration, ReaderLeaseStartMillis: mark.ReaderLeaseStartMillis, ReaderLeaseEndMillis: mark.ReaderLeaseEndMillis, PriceRaw: mark.PriceRaw, SourceTimestampMillis: mark.OriginalTimestampMillis, ReadAtMillis: mark.ReadAtMillis, RawFrameSHA256: mark.RawFrameSHA256}, readerLease: exactLease}
	grantExpiry := now.Unix() + 2
	if mirrorExpiryDuringRead {
		grantExpiry = now.Unix() + 3
	}
	grant := v3RecoveryTestJSON(t, wallet.NativePlanPreparationV1{Version: 1, Lane: pin.Lane, GrantRef: "grant", SignerRef: "prep", Intent: i, IntentSHA256: ih, PlanRef: "plan", ApprovalRef: "approval", ApprovalSHA256: d, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: sourceSeq, BookSequence: bookSeq, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "reserve", Fills: []wallet.NativePlanFillAllocationV1{}, MarkSHA256: v3RecoveryTestDigest(markRaw), ObservedUnix: now.Unix(), ExpiresUnix: grantExpiry})
	in := standardNativePlanPreparationInput{checkpoint: cp, checkpointSignature: ed25519.Sign(cpKey, append([]byte(wallet.BI2XAtomicCheckpointDomainV1), cp...)), grant: grant, grantSignature: ed25519.Sign(prepKey, append([]byte(wallet.NativePlanPreparationDomainV1), grant...)), preparationPin: wallet.NativePlanPreparationPinV1{SignerRef: "prep", GrantRef: "grant", IntentSHA256: ih, Signer: prepKey.Public().(ed25519.PublicKey)}, mark: &markProof, observation: ob}
	reader := &freshSyntheticBI2XPrestate{raw: rawReader, scope: s}
	bnd, e := bindBI2XNativePrestate(s, 9, pin, lease, reader)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := bnd.prepare(t.Context(), in)
	if e != nil || reader.calls != 2 || ob.used {
		t.Fatal("read-only proposal consumed mark", e)
	}
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/bi2x-fresh/matcher", false)
	c, e := wallet.NewAtomicBI2XV4Client(wallet.AtomicBI2XV4ClientConfig{TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/bi2x-fresh/wallet", WriterURI: "spiffe://fixture.local/bi2x-fresh/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: d, ReleaseRef: s.Release, ReleaseEpoch: 9, CheckpointSignerRef: pin.CheckpointSignerRef, RecoverySignerRef: "fixture-recovery", MarkSignerRef: mark.MarkSignerRef, ReaderIssuerRef: "fixture-reader", MarkHostRef: mark.HostRef, ReaderPolicySHA256: d, CheckpointSigner: pin.CheckpointSigner, RecoverySigner: recKey.Public().(ed25519.PublicKey), MarkSigner: markKey.Public().(ed25519.PublicKey), ReaderIssuer: readerKey.Public().(ed25519.PublicKey)})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	role := func(ref string, k ed25519.PrivateKey) wallet.OwnerFeeSignerPinV1 {
		return wallet.OwnerFeeSignerPinV1{Ref: ref, Key: k.Public().(ed25519.PublicKey)}
	}
	originalPins := wallet.BI2XZeroAttemptPinsV4{Prestate: pin, Preparation: role(in.preparationPin.SignerRef, prepKey), Policy: role("policy-final", policyKey), Recovery: role("fixture-recovery", recKey), Mark: role(mark.MarkSignerRef, markKey), ReaderIssuer: role("fixture-reader", readerKey), Owners: map[string]wallet.OwnerFeeSignerPinV1{i.OwnerID: role("owner-final", ownerKey)}, PreparationGrantRef: in.preparationPin.GrantRef, PreparationIntentSHA256: ih, MarkHostRef: mark.HostRef, ReaderPolicySHA256: d}
	finalPins := freshNativeFinalPins{Owners: map[string]freshNativeSignerPin{i.OwnerID: {Ref: "owner-final", Key: ownerKey.Public().(ed25519.PublicKey)}}, Policy: freshNativeSignerPin{Ref: "policy-final", Key: policyKey.Public().(ed25519.PublicKey)}}
	prepPin := freshNativeSignerPin{Ref: in.preparationPin.SignerRef, Key: prepKey.Public().(ed25519.PublicKey)}
	journal, external := fixtureZeroV4Journal(t, originalPins)
	defer journal.Close()
	if _, err := newStandardFreshBI2XOpening(bnd, lease, c, finalPins, prepPin, nil); err == nil {
		t.Fatal("missing physical V4 journal accepted")
	}
	wrong := prepPin
	wrong.Ref = "other-preparation"
	if _, err := newStandardFreshBI2XOpening(bnd, lease, c, finalPins, wrong, journal); err == nil {
		t.Fatal("journal owner roster substituted")
	}
	wrongPartition := external
	wrongPartition.Header.Partition = wallet.NativeBI2XAttemptPartitionV1
	if bad, err := wallet.OpenBI2XZeroAttemptJournalV4(wrongPartition, originalPins); err == nil {
		bad.Close()
		t.Fatal("V8 partition aliases zero V4 storage")
	}
	if second, err := wallet.OpenBI2XZeroAttemptJournalV4(external, originalPins); err == nil {
		second.Close()
		t.Fatal("second physical writer obtained lock")
	}
	gate, e := newStandardFreshBI2XOpening(bnd, lease, c, finalPins, prepPin, journal)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	gate.bi2xSend = func(ctx context.Context, l wallet.BI2XAtomicRecoveryLeaseV1, q wallet.AtomicBI2XV4OpenRequest, sample wallet.BI2XStandingObservationV1) (wallet.AtomicBI2XV4SubmittedOriginal, error) {
		calls++
		written, dig, head, known := journal.ReadState()
		if !known || !bytes.Equal(written, q.Plan) || dig != v3RecoveryTestDigest(q.Plan) || head == external.ExpectedContentsSHA256 {
			t.Fatal("first transport called before durable pending fsync/readback")
		}
		if ctx.Err() != nil || !l.Matches(s.Symbol, s.Writer, s.Epoch) || !bytes.Equal(q.Plan, plan) || !bytes.Equal(q.ReaderLeaseBytes, ob.readerLease) || sample != ob.observation {
			t.Fatal("not same exact original protected sample/plan")
		}
		return wallet.AtomicBI2XV4SubmittedOriginal{}, wallet.ErrUnknown
	}
	req := wallet.AtomicBI2XV4OpenRequest{Symbol: s.Symbol, Plan: plan, OwnerSignature: ed25519.Sign(ownerKey, append([]byte(wallet.BI2XAtomicOwnerDomainV1), plan...)), PolicySignature: ed25519.Sign(policyKey, append([]byte(wallet.BI2XAtomicPolicyDomainV1), plan...)), CheckpointManifest: in.checkpoint, CheckpointSignature: in.checkpointSignature, Makers: []wallet.AtomicBI2XV4MakerSignature{}}
	transport, e := newStandardBI2XProtectedTransport(s, 9, lease, c)
	if e != nil {
		t.Fatal(e)
	}
	attempt := func(ctx context.Context) (*standardFreshNativePending, error) {
		if useMirror {
			return transport.submitOpen(ctx, mirror, ob, req, gate, in)
		}
		return gate.submitBI2X(ctx, in, req)
	}
	if useMirror {
		if x, err := transport.submitOpen(t.Context(), mirror, ob, req, nil, in); err == nil || x != nil || ob.used || mirror.ref == nil {
			t.Fatal("historical mirror alone authorized native send")
		}
		actualScope := gate.binding.scope
		gate.binding.scope.Checkpoint = "foreign-checkpoint"
		if x, err := transport.submitOpen(t.Context(), mirror, ob, req, gate, in); err == nil || x != nil || ob.used || gate.used || calls != 0 || mirror.ref == nil {
			t.Fatal("wrong fresh durable scope authorized mirror")
		}
		gate.binding.scope = actualScope
		old := req
		old.Plan = priorPlan
		old.OwnerSignature = ed25519.Sign(ownerKey, append([]byte(wallet.BI2XAtomicOwnerDomainV1), priorPlan...))
		old.PolicySignature = ed25519.Sign(policyKey, append([]byte(wallet.BI2XAtomicPolicyDomainV1), priorPlan...))
		if x, err := transport.submitOpen(t.Context(), mirror, ob, old, gate, in); err == nil || x != nil || ob.used || gate.used || calls != 0 || mirror.ref == nil {
			t.Fatal("original old plan promoted as fresh write")
		}
	}

	if mirrorExpiryDuringRead {
		reader.calls = 0
		reader.waitDeadline = time.Unix(mirror.signed.ExpiresUnix, 0)
		x, err := attempt(t.Context())
		if err == nil || x != nil || !reader.deadlineMatched || reader.calls != 1 || gate.used || ob.used || calls != 0 {
			t.Fatal("signed prior mirror horizon did not fence actual fresh read", err, reader.deadlineMatched, reader.calls)
		}
		if p, _, h, ok := journal.ReadState(); !ok || p != nil || h != external.ExpectedContentsSHA256 {
			t.Fatal("expired mirror wrote pending or sent")
		}
		return
	}
	for _, badLease := range [][]byte{
		readerLeaseFixture(recKey, mark.ReaderLeaseGeneration),      // valid but wrong independent issuer
		readerLeaseFixture(readerKey, mark.ReaderLeaseGeneration+1), // valid issuer, wrong captured generation
	} {
		ob.readerLease = badLease
		reader.calls = 0
		refused, e := attempt(t.Context())
		if e == nil || refused != nil || ob.used || gate.used || gate.pending != nil || calls != 0 || reader.calls != 2 {
			t.Fatal("unauthorized standing reader lease consumed observation or attempt", e, ob.used, gate.used, calls, reader.calls)
		}
	}
	ob.readerLease = exactLease
	// Actual V4 protected native prestate role refuses while V8 enrolled.
	// An unavailable native prestate simulation must not create a pending
	// marker, consume the sample or invoke the native sender.
	reader.blocked = true
	reader.calls = 0
	if x, err := attempt(t.Context()); err == nil || x != nil || ob.used || gate.used || calls != 0 || reader.calls != 1 {
		t.Fatal("withheld V4 source reached send", err)
	}
	if p, _, h, ok := journal.ReadState(); !ok || p != nil || h != external.ExpectedContentsSHA256 {
		t.Fatal("withheld current source mutated journal")
	}
	reader.blocked = false
	reader.calls = 0
	dispatchCtx := context.Context(t.Context())
	expectedSends := 1
	if cancelAfterPending {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dispatchCtx = ctx
		expectedSends = 0
		gate.afterZeroPending = func() {
			if plan, _, _, ok := journal.ReadState(); !ok || len(plan) == 0 {
				t.Fatal("interruption hook fired before actual fsynced marker")
			}
			cancel()
		}
	}
	if tamperAfterPending {
		gate.afterZeroPending = func() {
			// Corrupt only the explicitly synthetic fixture file after actual
			// concrete fsync/readback and before the native sender can be called.
			if plan, _, _, ok := journal.ReadState(); !ok || len(plan) == 0 {
				t.Fatal("tamper before actual fsynced marker")
			}
			file, err := os.OpenFile(filepath.Join(external.Directory, wallet.BI2XZeroAttemptJournalNameV4), os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = file.Write([]byte("X")); err != nil {
				file.Close()
				t.Fatal(err)
			}
			if err = file.Sync(); err != nil {
				file.Close()
				t.Fatal(err)
			}
			file.Close()
		}
		x, err := attempt(dispatchCtx)
		if err != wallet.ErrUnknown || x != nil || !gate.used || calls != 0 || mirror.ref != nil {
			t.Fatal("tampered durable file exposed a pending identity or write", err, calls)
		}
		if _, _, _, ok := journal.ReadState(); ok {
			t.Fatal("tamper normalized or repaired")
		}
		if x, err = gate.submitBI2X(t.Context(), in, req); err != wallet.ErrUnknown || x != nil || calls != 0 || reader.calls != 2 {
			t.Fatal("tampered pending re-exposed or retried", err)
		}
		return
	}
	pending, e := attempt(dispatchCtx)
	if e != wallet.ErrUnknown || pending == nil || pending.digest != v3RecoveryTestDigest(plan) || ob.used == cancelAfterPending || calls != expectedSends || reader.calls != 2 {
		t.Fatal("current durable first-dispatch or fsync-before-send cancellation", e, calls, reader.calls, ob.used)
	}
	if useMirror {
		if mirror.ref != nil {
			t.Fatal("old private mirror remained writable after durable pending")
		}
		if x, e := attempt(t.Context()); e == nil || x != nil || calls != expectedSends {
			t.Fatal("retired mirror allowed another write")
		}
	}
	if _, e = gate.submitBI2X(t.Context(), in, req); e != wallet.ErrUnknown || calls != expectedSends || reader.calls != 2 {
		t.Fatal("same mark or unknown plan retried")
	}
	// A different independently owner/policy-authenticated plan on the
	// same current head must not be returned the retained pending original.
	alternate, err := wallet.DecodeBI2XAtomicPlanV1(plan)
	if err != nil {
		t.Fatal(err)
	}
	alternate.Plan.PlanRef = "different-authentic-v4-plan"
	different, err := wallet.EncodeBI2XAtomicPlanV1(alternate)
	if err != nil || bytes.Equal(different, plan) {
		t.Fatal("invalid distinct plan fixture", err)
	}
	other := req
	other.Plan = different
	other.OwnerSignature = ed25519.Sign(ownerKey, append([]byte(wallet.BI2XAtomicOwnerDomainV1), different...))
	other.PolicySignature = ed25519.Sign(policyKey, append([]byte(wallet.BI2XAtomicPolicyDomainV1), different...))
	if x, err := gate.submitBI2X(t.Context(), in, other); err != wallet.ErrUnknown || x != nil || calls != expectedSends || reader.calls != 2 {
		t.Fatal("unrelated independently authenticated plan exposed pending", err)
	}
	// Close the actual file and recreate the gate from an independently
	// retained expected appended digest, not a caller-supplied receipt.
	_, _, pendingDigest, known := journal.ReadState()
	if !known || pendingDigest == external.ExpectedContentsSHA256 || pending.bi2xContentsSHA != pendingDigest {
		t.Fatal("durable pending digest missing")
	}
	journal.Close()
	if stale, err := wallet.OpenBI2XZeroAttemptJournalV4(external, originalPins); err == nil {
		stale.Close()
		t.Fatal("stale external head reopened or normalized")
	}
	wrongPhysical := external
	wrongPhysical.Inode++
	wrongPhysical.ExpectedContentsSHA256 = pendingDigest
	if bad, err := wallet.OpenBI2XZeroAttemptJournalV4(wrongPhysical, originalPins); err == nil {
		bad.Close()
		t.Fatal("different inode accepted")
	}
	// The fixture acts as the independent retention operator only for this
	// synthetic test. Real retention of the exact digest stays external.
	external.ExpectedContentsSHA256 = pendingDigest
	// Reopen in a distinct child process using only synthetic independent
	// public pins and exact externally retained digest. No old writer token,
	// native credentials, source network or sender is given to the child.
	configBytes, err := json.Marshal(fixtureV4JournalChildConfig{external, originalPins, pending.digest})
	if err != nil {
		t.Fatal(err)
	}
	childConfig := filepath.Join(t.TempDir(), "synthetic-v4-child.json")
	if e = os.WriteFile(childConfig, configBytes, 0600); e != nil {
		t.Fatal(e)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), exe, "-test.run=^TestNativeFirstDispatchBI2XJournalReopenChild$", "-test.v")
	child.Env = []string{"BITDX_SYNTHETIC_V4_JOURNAL_CHILD=" + childConfig}
	if out, err := child.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: TestNativeFirstDispatchBI2XJournalReopenChild")) {
		t.Fatalf("separate synthetic process read-only reopen: %v %s", err, out)
	}
	reopened, err := wallet.OpenBI2XZeroAttemptJournalV4(external, originalPins)
	if err != nil {
		t.Fatal("exact committed pending reopened", err)
	}
	defer reopened.Close()
	cold, err := newStandardFreshBI2XOpening(bnd, lease, c, finalPins, prepPin, reopened)
	if err != nil || !cold.used || cold.pending == nil || !bytes.Equal(cold.pending.plan, plan) {
		t.Fatal("cold restart lost exact pending", err)
	}
	cold.bi2xSend = func(context.Context, wallet.BI2XAtomicRecoveryLeaseV1, wallet.AtomicBI2XV4OpenRequest, wallet.BI2XStandingObservationV1) (wallet.AtomicBI2XV4SubmittedOriginal, error) {
		t.Fatal("cold restart tried to resend")
		return wallet.AtomicBI2XV4SubmittedOriginal{}, wallet.ErrUnknown
	}
	before := reader.calls
	again, err := cold.submitBI2X(t.Context(), in, req)
	if err != wallet.ErrUnknown || again == nil || again.digest != pending.digest || reader.calls != before {
		t.Fatal("cold pending created a new native preparation or send", err)
	}
	// The actual read-only original recovery endpoint requires an independently
	// signed current checkpoint. With it missing the real client rejects before
	// any network request. The pending file must stay unchanged.
	// Independently pinned current reader can recover the exact old pending
	// without reviving the expired original writer token in the recovery object.
	recoveryOnly, err := newStandardFreshBI2XPendingRecovery(reopened)
	if err != nil || recoveryOnly.digest != again.digest || !bytes.Equal(recoveryOnly.plan, plan) {
		t.Fatal("read-only recovery closure missing", err)
	}
	if _, err = recoveryOnly.recoverBI2X(t.Context(), transport, wallet.AtomicBI2XV4ObservationRequest{Symbol: s.Symbol, Plan: bytes.Clone(plan)}); err == nil {
		t.Fatal("missing independent current recovery checkpoint accepted")
	}
	if retained, dig, h, ok := reopened.ReadState(); !ok || !bytes.Equal(retained, plan) || dig != pending.digest || h != pendingDigest {
		t.Fatal("unavailable original mutated durable pending")
	}
	if _, err = cold.submitBI2X(t.Context(), in, req); err != wallet.ErrUnknown || reader.calls != before {
		t.Fatal("unavailable original released resend")
	}
	// Synthetic file tamper never allows a repair or a second pending/send.
	// This is an owner-local fixture only; production journal untouched.
	altered, err := os.OpenFile(filepath.Join(external.Directory, wallet.BI2XZeroAttemptJournalNameV4), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = altered.Write([]byte("X")); err != nil {
		altered.Close()
		t.Fatal(err)
	}
	if err = altered.Sync(); err != nil {
		altered.Close()
		t.Fatal(err)
	}
	altered.Close()
	if _, _, _, ok := reopened.ReadState(); ok {
		t.Fatal("tampered exact journal remained valid")
	}
	if _, err = recoveryOnly.recoverBI2X(t.Context(), transport, wallet.AtomicBI2XV4ObservationRequest{Symbol: s.Symbol, Plan: bytes.Clone(plan)}); err != wallet.ErrUnknown {
		t.Fatal("tampered pending allowed a native recovery request")
	}
	if x, err := cold.submitBI2X(t.Context(), in, req); err != wallet.ErrUnknown || x != nil {
		t.Fatal("tampered pending allowed a fresh send or exposed original identity")
	}

}

func TestNativeFirstDispatchExactMakerApproval(t *testing.T) {
	a, _, _ := v3RecoveryTestAttempt(t, false, false)
	p, e := wallet.DecodeOwnerModePlanV3(a.plan)
	if e != nil {
		t.Fatal(e)
	}
	i := p.Intent
	i.PostOnly = false
	i.TimeInForce = "IOC"
	i.QtyRaw = 1
	p.Intent = i
	p.IntentSHA256, e = wallet.OwnerModeIntentDigestV3(i)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	makerID := "fixture-maker"
	p.BestOpposingPriceRaw = 0
	p.MatchableQtyRaw = 1
	p.Fills = []wallet.OwnerModeFillV3{{MakerOrderID: wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, makerID, "maker-client"), MakerOwnerID: makerID, MakerOrderVersion: 1, MakerCustodyVersion: 1, MakerCustodySHA256: d, MakerPolicySHA256: d, MakerSide: "SHORT", MakerAvailableQtyRaw: 1, TradeID: "trade", EvidenceID: "evidence", EvidenceSHA256: d, Effect: wallet.OwnerModeEffectV3{EffectID: "effect", CommandSHA256: d}, PriceRaw: i.LimitPriceRaw, QtyRaw: 1}}
	raw, e := wallet.EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	policy := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, 32))
	maker := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
	pins := freshNativeFinalPins{Owners: map[string]freshNativeSignerPin{i.OwnerID: {Ref: "owner", Key: owner.Public().(ed25519.PublicKey)}, makerID: {Ref: "maker", Key: maker.Public().(ed25519.PublicKey)}}, Policy: freshNativeSignerPin{Ref: "policy", Key: policy.Public().(ed25519.PublicKey)}}
	os := ed25519.Sign(owner, append([]byte("BITDX_FUTURES_V3_OWNER_PLAN_V1\n"), raw...))
	ps := ed25519.Sign(policy, append([]byte("BITDX_FUTURES_V3_POLICY_PLAN_V1\n"), raw...))
	ms := ed25519.Sign(maker, append([]byte("BITDX_FUTURES_V3_MAKER_PLAN_V1\neffect\n"+makerID+"\n"), raw...))
	if !verifyFreshFinalOpening(p, raw, os, ps, []freshNativeMakerProof{{"effect", ms}}, pins, false) {
		t.Fatal("actual exact native maker role signature rejected")
	}
	if verifyFreshFinalOpening(p, raw, os, ps, []freshNativeMakerProof{{"wrong-effect", ms}}, pins, false) || verifyFreshFinalOpening(p, raw, os, ps, nil, pins, false) || verifyFreshFinalOpening(p, raw, os, ps, []freshNativeMakerProof{{"effect", ms}}, pins, true) {
		t.Fatal("wrong/missing maker or wrong lane accepted")
	}
}
