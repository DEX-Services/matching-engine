package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestStockFeeBotLaneEnrollmentDistinctCurrentRootsV5(t *testing.T) {
	signer := func(ref string, x byte) (OwnerFeeSignerPinV1, ed25519.PrivateKey) {
		priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{x}, ed25519.SeedSize))
		return OwnerFeeSignerPinV1{Ref: ref, Key: priv.Public().(ed25519.PublicKey)}, priv
	}
	key := func(ref string, x byte) OwnerFeeSignerPinV1 { p, _ := signer(ref, x); return p }
	issuer, priv := signer("enrollment-reviewer", 1)
	pins := StockFeeBotEnrollmentPinsV5{
		EnrollmentRef: "enrolled-a", StockReleaseApprovalRef: "native-release", FeeScopeApprovalRef: "native-fee-scope",
		FeeScopeApprovalSHA256: ownerModeDigestV3([]byte("actual-fee-approved-synthetic")), MaxOpenQtyRaw: 300000000, ApprovedUntilUnix: 200,
		Enrollment: issuer, Grant: key("grant-signer", 2), Binding: key("binding-signer", 3), RegistryReader: key("registry-signature", 4),
		Owner: key("owner-signer", 5), Policy: key("policy-signer", 6), CurrentRecipient: key("current-recipient", 7), Checkpoint: key("checkpoint", 8), Publication: key("publisher", 9),
		Makers: []OwnerFeeSignerPinV1{key("actual-maker", 10), key("actual-maker", 10)},
	}
	type packet struct {
		pins  StockFeeBotEnrollmentPinsV5
		scope StockFeeBotOpenScopeV5
		raw   []byte
		sig   []byte
	}
	sign := func(p StockFeeBotEnrollmentPinsV5, s StockFeeBotOpenScopeV5, e StockFeeBotLaneEnrollmentV5, k ed25519.PrivateKey) packet {
		t.Helper()
		raw, er := json.Marshal(e)
		if er != nil {
			t.Fatal(er)
		}
		s.LaneEnrollmentSHA256 = ownerModeDigestV3(raw)
		return packet{p, s, raw, ed25519.Sign(k, append([]byte(StockFeeBotLaneEnrollmentDomainV5), raw...))}
	}
	prepare := func(bot, approval, client string) (packet, StockFeeBotLaneEnrollmentV5) {
		p := pins
		p.EnrollmentRef = approval
		hash := func(x string) string { return ownerModeDigestV3([]byte(x)) }
		root := BotNativePriorRootIdentityV1{BotID: bot, OwnerID: "registered-owner", Symbol: "BTC-BI2XUSD",
			SpecSHA256: hash("same-dca-strategy-spec"), ReleaseRef: "fresh-release", ReleaseEpoch: 7}
		r, _ := json.Marshal([]any{"bitdx-futures-bot-dynamic-root-v1", root.BotID, root.OwnerID, root.Symbol, root.SpecSHA256, root.ReleaseRef, root.ReleaseEpoch})
		root.RootSHA256 = ownerModeDigestV3(r)
		h := ConditionalProtectionHeadV1{ReleaseRef: root.ReleaseRef, ReleaseEpoch: root.ReleaseEpoch, Symbol: root.Symbol,
			WriterID: "actual-writer", WriterGeneration: 9, LeaseSHA256: hash("native-lease"), CheckpointRef: "checkpoint-original",
			SourceSequence: 12, BookSequence: 11, SourceSHA256: hash("source"), BookSHA256: hash("Book")}
		s := StockFeeBotOpenScopeV5{Root: root, Strategy: "futures_dca", Head: h,
			InceptionEvidenceSHA256: hash(bot + "-inception"), ChildPlanSHA256: hash(bot + "-child"), CycleBindingSHA256: hash(bot + "-cycle"),
			ChildEvidenceSHA256: hash(bot + "-child-evidence"), ChildRegisteredUnix: 100,
			WorkerID: "actual-worker", WorkerGeneration: 3, WorkerLeaseSHA256: hash("worker-lease"), WorkerEvidenceSHA256: hash("worker-evidence"), WorkerRegisteredUnix: 90,
			RegistryWindowRef: "registry-window", RegistryReaderApprovalRef: "registry-approval", RegistrySnapshotSHA256: hash(bot + "-snapshot"),
			RegistryReadProofSHA256: hash(bot + "-proof"), RegistryReadExpiresUnix: 180, ClientID: client,
			OrderID: OwnerModeOrderIDV3(root.Symbol, root.ReleaseRef, root.OwnerID, client)}
		e := StockFeeBotLaneEnrollmentV5{Version: 1, Kind: "STOCK_FEE_V5_BOT_LANE_ENROLLMENT", Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE",
			ActorKind: "STOCK_FEE_V5_BOT", ActorRole: StockFeeBotNativeExecutorRoleV5, EnrollmentRef: approval,
			SignerRef: issuer.Ref, SignerKeySHA256: ownerModeDigestV3(issuer.Key), Root: root, InceptionEvidenceSHA256: s.InceptionEvidenceSHA256,
			StockReleaseApprovalRef: p.StockReleaseApprovalRef, FeeScopeApprovalRef: p.FeeScopeApprovalRef, FeeScopeApprovalSHA256: p.FeeScopeApprovalSHA256,
			GrantIssuerRef: p.Grant.Ref, GrantIssuerKeySHA256: ownerModeDigestV3(p.Grant.Key),
			BindingIssuerRef: p.Binding.Ref, BindingIssuerKeySHA256: ownerModeDigestV3(p.Binding.Key),
			RegistryReaderSignerRef: p.RegistryReader.Ref, RegistryReaderSignerKeySHA256: ownerModeDigestV3(p.RegistryReader.Key),
			MaxOpenQtyRaw: p.MaxOpenQtyRaw, ObservedUnix: 70, ExpiresUnix: p.ApprovedUntilUnix}
		return sign(p, s, e, priv), e
	}
	a, original := prepare("bot-a", "enrolled-a", "client-a")
	b, _ := prepare("bot-b", "enrolled-b", "client-b")
	v := func(x packet, qty, now int64) (VerifiedStockFeeBotEnrollmentV5, error) {
		return VerifyStockFeeBotEnrollmentOriginalV5(x.pins, x.scope, qty, x.raw, x.sig, now)
	}
	for _, distinct := range []packet{a, b} {
		got, err := v(distinct, 300000000, 150)
		manifest, h, ok := got.OriginalManifest()
		if err != nil || !ok || manifest.Root != distinct.scope.Root || h != distinct.scope.LaneEnrollmentSHA256 {
			t.Fatalf("separate approved same-symbol root rejected: %v", err)
		}
	}
	if a.scope.Root.Symbol != b.scope.Root.Symbol || a.scope.Root.RootSHA256 == b.scope.Root.RootSHA256 {
		t.Fatal("fixture did not exercise distinct roots in one market")
	}
	tests := map[string]func() packet{
		"other-root-with-repinned-raw-digest": func() packet {
			x := a
			x.scope = b.scope
			x.scope.LaneEnrollmentSHA256 = a.scope.LaneEnrollmentSHA256
			return x
		},
		"genuinely-resigned-wrong-fee-scope": func() packet {
			e := original
			e.FeeScopeApprovalRef = "other-fee-approval"
			return sign(a.pins, a.scope, e, priv)
		},
		"genuinely-resigned-registry-key-alias": func() packet {
			e := original
			p := a.pins
			p.RegistryReader.Key = p.Checkpoint.Key
			e.RegistryReaderSignerKeySHA256 = ownerModeDigestV3(p.RegistryReader.Key)
			return sign(p, a.scope, e, priv)
		},
		"genuinely-resigned-registry-ref-alias": func() packet {
			e := original
			p := a.pins
			p.RegistryReader.Ref = p.Owner.Ref
			e.RegistryReaderSignerRef = p.RegistryReader.Ref
			return sign(p, a.scope, e, priv)
		},
		"genuinely-resigned-observed-after-worker": func() packet {
			e := original
			e.ObservedUnix = a.scope.WorkerRegisteredUnix
			return sign(a.pins, a.scope, e, priv)
		},
		"protected-reader-role-as-writer": func() packet {
			x := a
			x.scope.Head.WriterID = StockFeeBotOriginalReaderRoleV5
			return x
		},
		"outer-maker-role-alias": func() packet {
			x := a
			x.pins.Makers = append([]OwnerFeeSignerPinV1(nil), x.pins.Owner)
			return x
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := v(mutate(), 300000000, 150)
			_, _, ok := got.OriginalManifest()
			if err == nil || ok {
				t.Fatal("wrong proof yielded an enrollment")
			}
		})
	}
	if _, er := v(a, 300000001, 150); er == nil {
		t.Fatal("one-atom excess accepted")
	}
	if _, er := v(a, 300000000, 200); er == nil {
		t.Fatal("expired original accepted")
	}
}
