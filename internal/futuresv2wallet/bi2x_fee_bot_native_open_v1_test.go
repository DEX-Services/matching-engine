package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

type bi2xBotFixtureV1 struct {
	now                       int64
	outer, native             []byte
	lease                     string
	proof                     BI2XFeeBotOpenProofV1
	pins                      BI2XFeeBotOpenPinsV1
	r                         BI2XFeeBotRootV1
	g                         BI2XFeeBotOpenGrantV1
	w                         BI2XFeeBotRegistryWindowV1
	rootKey, grantKey, winKey ed25519.PrivateKey
}

func (f *bi2xBotFixtureV1) seal(t *testing.T) {
	t.Helper()
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	f.r.SignerRef = f.pins.RootSigner.Ref
	f.r.SignerKeySHA256 = ownerModeDigestV3(f.pins.RootSigner.Key)
	f.r.GrantIssuerRef = f.pins.GrantIssuer.Ref
	f.r.GrantIssuerKeySHA256 = ownerModeDigestV3(f.pins.GrantIssuer.Key)
	f.r.RegistryIssuerRef = f.pins.RegistryIssuer.Ref
	f.r.RegistryIssuerKeySHA256 = ownerModeDigestV3(f.pins.RegistryIssuer.Key)
	f.proof.Root = encode(f.r)
	f.proof.RootSignature = v8FixtureSign(f.rootKey, BI2XFeeBotRootDomainV1, f.proof.Root)
	f.pins.RootSHA256 = ownerModeDigestV3(f.proof.Root)
	f.w.RootSHA256 = f.pins.RootSHA256
	f.w.IssuerRef = f.pins.RegistryIssuer.Ref
	f.w.IssuerKeySHA256 = f.r.RegistryIssuerKeySHA256
	f.proof.RegistryWindow = encode(f.w)
	f.proof.RegistrySignature = v8FixtureSign(f.winKey, BI2XFeeBotWindowDomainV1, f.proof.RegistryWindow)
	f.pins.RegistryWindowSHA256 = ownerModeDigestV3(f.proof.RegistryWindow)
	f.g.RootSHA256 = f.pins.RootSHA256
	f.g.IssuerRef = f.pins.GrantIssuer.Ref
	f.g.IssuerKeySHA256 = f.r.GrantIssuerKeySHA256
	f.g.RegistryWindowSHA256 = f.pins.RegistryWindowSHA256
	f.g.RegistryWindowSignatureSHA256 = ownerModeDigestV3(f.proof.RegistrySignature)
	f.proof.Grant = encode(f.g)
	f.proof.GrantSignature = v8FixtureSign(f.grantKey, BI2XFeeBotGrantDomainV1, f.proof.Grant)
	f.pins.GrantSHA256 = ownerModeDigestV3(f.proof.Grant)
}

func newBI2XBotFixtureV1(t *testing.T, strategy string, market, fill bool, originalHeads ...[]byte) bi2xBotFixtureV1 {
	t.Helper()
	m, outer, proof, pins, lease := v8FixtureNativeOpening(t, market, fill, originalHeads...)
	p, i := m.Plan, m.Plan.Intent
	now := m.Mark.ReadAtMillis
	native, err := VerifyBI2XFeeNativeProofV8(outer, proof, pins, lease, "OPEN", now)
	if err != nil {
		t.Fatal("native fixture", err)
	}
	var n bi2xFeeNativeTranscriptV8
	if err := json.Unmarshal(native, &n); err != nil {
		t.Fatal(err)
	}
	rootPin, root := v8FixtureSigner(41, "bi2x-bot-root")
	childPin, child := v8FixtureSigner(42, "bi2x-bot-grant")
	winPin, win := v8FixtureSigner(43, "bi2x-bot-registry")
	f := bi2xBotFixtureV1{now: now, outer: outer, native: native, lease: lease, rootKey: root, grantKey: child, winKey: win,
		proof: BI2XFeeBotOpenProofV1{Native: proof}, pins: BI2XFeeBotOpenPinsV1{
			Native: pins, RootSigner: rootPin, GrantIssuer: childPin, RegistryIssuer: winPin,
			NativeActorRole: "bitdx_futures_bi2x_fee_bot_executor", FeeScopeApprovalRef: "v8-bot-fee-scope",
			FeeScopeApprovalSHA256: modeFixtureHashV3("1"), RootRef: "bi2x-root", GrantRef: "bi2x-open-grant",
			RegistryWindowRef: "bi2x-window", RegistryReaderApprovalRef: "bi2x-registry-reader", ApprovedUntilUnix: p.ExpiresUnix,
		}}
	d, err := BI2XFeeBotDurableRootDigestV1("bi2x-bot", i.OwnerID, i.Symbol, modeFixtureHashV3("2"), i.ReleaseRef, i.ReleaseEpoch)
	if err != nil {
		t.Fatal(err)
	}
	f.r = BI2XFeeBotRootV1{Version: 1, Kind: BI2XFeeBotRootKindV1, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, RootRef: f.pins.RootRef, DurableRootSHA256: d,
		BotID: "bi2x-bot", OwnerID: i.OwnerID, BotSpecSHA256: modeFixtureHashV3("2"), Strategy: strategy, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol,
		FeeScopeApprovalRef: f.pins.FeeScopeApprovalRef, FeeScopeApprovalSHA256: f.pins.FeeScopeApprovalSHA256, CustodyRef: i.CustodyRef,
		FundingEvidenceRef: "bi2x-funding-evidence", NativeActorRole: f.pins.NativeActorRole, InceptionEvidenceSHA256: modeFixtureHashV3("3"),
		MaxOpenQtyRaw: i.QtyRaw, IssuedUnix: p.ObservedUnix - 20, ExpiresUnix: p.ExpiresUnix + 60}
	f.g = BI2XFeeBotOpenGrantV1{Version: 1, Kind: BI2XFeeBotGrantKindV1, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, RootRef: f.r.RootRef, DurableRootSHA256: d,
		BotID: f.r.BotID, OwnerID: i.OwnerID, BotSpecSHA256: f.r.BotSpecSHA256, Strategy: strategy, GrantRef: f.pins.GrantRef, Nonce: "bi2x-unique-slot-nonce",
		ChildPlanSHA256: modeFixtureHashV3("4"), Slot: 0, DurableChildClaimSHA256: modeFixtureHashV3("5"), WorkerID: "bot-worker-1", WorkerGeneration: 2,
		WorkerLeaseSHA256: modeFixtureHashV3("6"), ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		LeaseSHA256: lease, PlanRef: p.PlanRef, OuterPlanSHA256: n.OuterPlanSHA256, InnerPlanSHA256: n.InnerPlanSHA256, NativeProofSHA256: ownerModeDigestV3(native),
		CheckpointRef: p.CheckpointRef, CheckpointManifestSHA256: n.Checkpoint.ManifestSHA256, SourceSequence: p.CheckpointSequence, BookSequence: p.BookSequence,
		SourceSHA256: p.SourceHeadSHA256, BookSHA256: p.BookHeadSHA256, MarkSHA256: n.Mark.MessageSHA256, ReaderLeaseSHA256: n.Mark.ReaderLeaseSHA256, CurrentRecipientSHA256: n.Recipient.ManifestSHA256,
		ClientID: i.ClientID, OrderID: i.OrderID, CustodyRef: i.CustodyRef, CustodyVersion: i.CustodyVersion, CustodySHA256: i.CustodySHA256,
		RegistryWindowRef: f.pins.RegistryWindowRef, CycleBindingSHA256: modeFixtureHashV3("7"), ChildEvidenceSHA256: modeFixtureHashV3("8"), ChildRegisteredUnix: p.ObservedUnix - 1,
		WorkerEvidenceSHA256: modeFixtureHashV3("9"), WorkerRegisteredUnix: p.ObservedUnix - 2, CheckpointSignatureSHA256: n.Checkpoint.SignatureSHA256,
		MarkSignatureSHA256: n.Mark.SignatureSHA256, CurrentRecipientSignatureSHA256: n.Recipient.SignatureSHA256, RequestedQtyRaw: i.QtyRaw,
		IssuedUnix: p.ObservedUnix, ExpiresUnix: p.ExpiresUnix}
	g := f.g
	f.w = BI2XFeeBotRegistryWindowV1{Version: 1, Kind: BI2XFeeBotWindowKindV1, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		WindowRef: f.pins.RegistryWindowRef, ReaderApprovalRef: f.pins.RegistryReaderApprovalRef, SnapshotSHA256: modeFixtureHashV3("a"), ReadProofSHA256: modeFixtureHashV3("b"),
		RootRef: g.RootRef, DurableRootSHA256: d, GrantRef: g.GrantRef, Nonce: g.Nonce, Slot: g.Slot, ChildPlanSHA256: g.ChildPlanSHA256, DurableChildClaimSHA256: g.DurableChildClaimSHA256,
		CycleBindingSHA256: g.CycleBindingSHA256, ChildEvidenceSHA256: g.ChildEvidenceSHA256, ChildRegisteredUnix: g.ChildRegisteredUnix, WorkerID: g.WorkerID, WorkerGeneration: g.WorkerGeneration,
		WorkerLeaseSHA256: g.WorkerLeaseSHA256, WorkerEvidenceSHA256: g.WorkerEvidenceSHA256, WorkerRegisteredUnix: g.WorkerRegisteredUnix, ReleaseRef: g.ReleaseRef, ReleaseEpoch: g.ReleaseEpoch,
		Symbol: g.Symbol, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration, LeaseSHA256: g.LeaseSHA256, CheckpointRef: g.CheckpointRef, CheckpointManifestSHA256: g.CheckpointManifestSHA256,
		SourceSequence: g.SourceSequence, BookSequence: g.BookSequence, SourceSHA256: g.SourceSHA256, BookSHA256: g.BookSHA256, PlanRef: g.PlanRef, OuterPlanSHA256: g.OuterPlanSHA256,
		OrderID: g.OrderID, ObservedUnix: p.ObservedUnix, ExpiresUnix: p.ExpiresUnix}
	f.seal(t)
	return f
}

func TestBI2XFeeBotNativeOpenV1DurableRootIdentity(t *testing.T) {
	const want = "6fa2759649351d4b055aa12e963aad704ae8795fc98b7092184e67b2653c5fb7"
	if got, err := BI2XFeeBotDurableRootDigestV1("bot-a", "owner-a", "BI2X-BI2XUSD", modeFixtureHashV3("a"), "rel-a", 2); err != nil || got != want {
		t.Fatalf("root identity = %q, %v", got, err)
	}
	if got, err := BI2XFeeBotDurableRootDigestV1("bot-a", "owner-a", "BTC-BI2XUSD", modeFixtureHashV3("a"), "rel-a", 2); err == nil || got != "" {
		t.Fatal("stock identity crossed into BI2X")
	}
}

func TestBI2XFeeBotNativeOpenV1ExactCandidate(t *testing.T) {
	for _, tc := range []struct {
		name, strategy string
		fill           bool
	}{{"DCA-partial", "futures_dca", true}, {"TWAP-zero-fill", "futures_twap", false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBI2XBotFixtureV1(t, tc.strategy, true, tc.fill)
			v, err := VerifyBI2XFeeBotNativeOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
			if err != nil {
				t.Fatal(err)
			}
			x := v.Originals()
			if !bytes.Equal(x.Outer, f.outer) || !bytes.Equal(x.NativeProof, f.native) || !bytes.Equal(x.Root, f.proof.Root) || !bytes.Equal(x.RootSignature, f.proof.RootSignature) ||
				!bytes.Equal(x.Grant, f.proof.Grant) || !bytes.Equal(x.GrantSignature, f.proof.GrantSignature) || !bytes.Equal(x.RegistryWindow, f.proof.RegistryWindow) || !bytes.Equal(x.RegistrySignature, f.proof.RegistrySignature) {
				t.Fatal("authentic original bytes changed")
			}
			x.Outer[0], f.proof.Grant[0], x.RegistrySignature[0] = 0, 0, 0
			got := v.Originals()
			if got.Outer[0] != '{' || got.Grant[0] != '{' || bytes.Equal(x.RegistrySignature, got.RegistrySignature) {
				t.Fatal("candidate did not own immutable inputs and output copies")
			}
		})
	}
}

func TestBI2XFeeBotNativeOpenV1RefusesScopeProofAndReassociation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*bi2xBotFixtureV1)
	}{
		{"stock-lane-root", func(f *bi2xBotFixtureV1) { f.r.CustodyLane = "STOCK_ONLY" }},
		{"cross-lane-grant", func(f *bi2xBotFixtureV1) { f.g.Lane = "CROSS_V6" }},
		{"grid-not-yet-admitted", func(f *bi2xBotFixtureV1) { f.r.Strategy, f.g.Strategy = "GRID", "GRID" }},
		{"uppercase-non-durable-strategy-alias", func(f *bi2xBotFixtureV1) { f.r.Strategy, f.g.Strategy = "DCA", "DCA" }},
		{"reserved-native-original-reader-role-not-an-actor", func(f *bi2xBotFixtureV1) {
			f.pins.NativeActorRole = BI2XFeeBotNativeOriginalReadRoleV1
			f.r.NativeActorRole = f.pins.NativeActorRole
		}},
		{"owner-native-role", func(f *bi2xBotFixtureV1) {
			f.pins.NativeActorRole = "bitdx_futures_bi2x_fee_atomic_executor"
			f.r.NativeActorRole = f.pins.NativeActorRole
		}},
		{"signed-altered-root-lineage", func(f *bi2xBotFixtureV1) { f.r.DurableRootSHA256 = modeFixtureHashV3("a") }},
		{"signed-ordinary-plan-approval-not-scope", func(f *bi2xBotFixtureV1) {
			f.r.FeeScopeApprovalRef = "per-plan-approval"
		}},
		{"missing-root-inception", func(f *bi2xBotFixtureV1) { f.r.InceptionEvidenceSHA256 = "" }},
		{"one-quantity-atom-over-cap", func(f *bi2xBotFixtureV1) { f.r.MaxOpenQtyRaw-- }},
		{"changed-actual-request-size", func(f *bi2xBotFixtureV1) { f.g.RequestedQtyRaw-- }},
		{"changed-safe-custody-version", func(f *bi2xBotFixtureV1) { f.g.CustodyVersion++ }},
		{"changed-registered-order", func(f *bi2xBotFixtureV1) { f.g.OrderID, f.w.OrderID = "other-order", "other-order" }},
		{"stale-worker-generation", func(f *bi2xBotFixtureV1) { f.w.WorkerGeneration-- }},
		{"wrong-worker-lease", func(f *bi2xBotFixtureV1) { f.w.WorkerLeaseSHA256 = modeFixtureHashV3("1") }},
		{"worker-lease-is-native-writer-lease", func(f *bi2xBotFixtureV1) {
			f.w.WorkerLeaseSHA256, f.g.WorkerLeaseSHA256 = f.lease, f.lease
		}},
		{"wrong-worker-evidence", func(f *bi2xBotFixtureV1) { f.w.WorkerEvidenceSHA256 = modeFixtureHashV3("1") }},
		{"wrong-child-evidence", func(f *bi2xBotFixtureV1) { f.w.ChildEvidenceSHA256 = modeFixtureHashV3("1") }},
		{"changed-cycle", func(f *bi2xBotFixtureV1) { f.w.CycleBindingSHA256 = modeFixtureHashV3("1") }},
		{"wrong-grant-nonce", func(f *bi2xBotFixtureV1) { f.w.Nonce = "old-grant" }},
		{"invalid-slot", func(f *bi2xBotFixtureV1) { f.g.Slot, f.w.Slot = -1, -1 }},
		{"wrong-reader-approval", func(f *bi2xBotFixtureV1) { f.w.ReaderApprovalRef = "other-reader-approval" }},
		{"missing-registry-read", func(f *bi2xBotFixtureV1) { f.w.ReadProofSHA256 = "" }},
		{"old-registry-before-native-head", func(f *bi2xBotFixtureV1) { f.w.ObservedUnix-- }},
		{"future-child", func(f *bi2xBotFixtureV1) {
			f.g.ChildRegisteredUnix++
			f.g.ChildRegisteredUnix++
			f.w.ChildRegisteredUnix = f.g.ChildRegisteredUnix
		}},
		{"signed-window-beyond-native-plan", func(f *bi2xBotFixtureV1) { f.w.ExpiresUnix++ }},
		{"signed-window-beyond-independent-native-approval-with-valid-child", func(f *bi2xBotFixtureV1) {
			f.pins.ApprovedUntilUnix = f.now/1000 + 1
			f.g.ExpiresUnix = f.pins.ApprovedUntilUnix
		}},
		{"signed-child-beyond-current-registry-window", func(f *bi2xBotFixtureV1) { f.w.ExpiresUnix-- }},
		{"signed-grant-expiry", func(f *bi2xBotFixtureV1) { f.g.ExpiresUnix = f.now / 1000 }},
		{"signed-checkpoint-carried-sig-alias", func(f *bi2xBotFixtureV1) { f.g.CheckpointSignatureSHA256 = modeFixtureHashV3("1") }},
		{"signed-recipient-carried-sig-alias", func(f *bi2xBotFixtureV1) { f.g.CurrentRecipientSignatureSHA256 = modeFixtureHashV3("1") }},
		{"signed-mark-carried-sig-alias", func(f *bi2xBotFixtureV1) { f.g.MarkSignatureSHA256 = modeFixtureHashV3("1") }},
		{"writer-current-source-drift", func(f *bi2xBotFixtureV1) { f.g.SourceSequence++; f.w.SourceSequence++ }},
		{"writer-lease-drift", func(f *bi2xBotFixtureV1) { f.g.LeaseSHA256 = modeFixtureHashV3("1"); f.w.LeaseSHA256 = f.g.LeaseSHA256 }},
		{"native-transcript-drift", func(f *bi2xBotFixtureV1) { f.g.NativeProofSHA256 = modeFixtureHashV3("1") }},
		{"owner-same-key-new-role-ref", func(f *bi2xBotFixtureV1) { f.pins.RootSigner, f.rootKey = v8FixtureSigner(22, "renamed-owner") }},
		{"maker-same-ref-different-key", func(f *bi2xBotFixtureV1) { f.pins.GrantIssuer, f.grantKey = v8FixtureSigner(44, "maker") }},
		{"registry-and-root-shared-key", func(f *bi2xBotFixtureV1) {
			f.pins.RegistryIssuer, f.winKey = v8FixtureSigner(41, "forged-independent-registry")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBI2XBotFixtureV1(t, "futures_dca", true, true)
			tc.edit(&f)
			f.seal(t)
			v, err := VerifyBI2XFeeBotNativeOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
			if err == nil || len(v.Originals().Outer) != 0 {
				t.Fatal("malformed or reassociated original reached verified candidate")
			}
		})
	}
}

func TestBI2XFeeBotNativeOpenV1AuthenticV8Required(t *testing.T) {
	for _, tc := range []struct {
		name   string
		market bool
		edit   func(*bi2xBotFixtureV1)
	}{
		{"native-limit-unchanged-but-not-bot-scope", false, func(*bi2xBotFixtureV1) {}},
		{"independent-current-window-pin", true, func(f *bi2xBotFixtureV1) { f.pins.RegistryWindowSHA256 = modeFixtureHashV3("1") }},
		{"window-signature-missing", true, func(f *bi2xBotFixtureV1) { f.proof.RegistrySignature = nil }},
		{"signature-purpose-not-interchangeable", true, func(f *bi2xBotFixtureV1) {
			f.proof.RootSignature = v8FixtureSign(f.rootKey, BI2XFeeBotGrantDomainV1, f.proof.Root)
		}},
		{"raw-noncanonical-window", true, func(f *bi2xBotFixtureV1) {
			f.proof.RegistryWindow = append(bytes.Clone(f.proof.RegistryWindow), ' ')
			f.proof.RegistrySignature = v8FixtureSign(f.winKey, BI2XFeeBotWindowDomainV1, f.proof.RegistryWindow)
			f.pins.RegistryWindowSHA256 = ownerModeDigestV3(f.proof.RegistryWindow)
			f.g.RegistryWindowSHA256 = f.pins.RegistryWindowSHA256
			f.g.RegistryWindowSignatureSHA256 = ownerModeDigestV3(f.proof.RegistrySignature)
			f.proof.Grant, _ = json.Marshal(f.g)
			f.proof.GrantSignature = v8FixtureSign(f.grantKey, BI2XFeeBotGrantDomainV1, f.proof.Grant)
			f.pins.GrantSHA256 = ownerModeDigestV3(f.proof.Grant)
		}},
		{"native-maker-consent", true, func(f *bi2xBotFixtureV1) { f.proof.Native.Opening.Makers[0].ConsentSignature[0] ^= 1 }},
		{"native-current-recipient", true, func(f *bi2xBotFixtureV1) { f.proof.Native.RecipientSignature[0] ^= 1 }},
		{"native-checkpoint", true, func(f *bi2xBotFixtureV1) { f.proof.Native.CheckpointSignature[0] ^= 1 }},
		{"native-mark-lease", true, func(f *bi2xBotFixtureV1) { f.proof.Native.ReaderLeaseBytes = nil }},
		{"expired-independent-approval", true, func(f *bi2xBotFixtureV1) { f.pins.ApprovedUntilUnix = f.now / 1000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBI2XBotFixtureV1(t, "futures_twap", tc.market, true)
			tc.edit(&f)
			v, err := VerifyBI2XFeeBotNativeOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
			if err == nil || len(v.Originals().NativeProof) != 0 {
				t.Fatal("unauthorized input reached verified candidate")
			}
		})
	}
}
