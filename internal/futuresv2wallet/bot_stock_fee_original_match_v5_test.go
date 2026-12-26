package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"testing"
)

// Independently paired public synthetic proof artifacts only. No native
// actor, real role, ledger SQL, broker, or source service was executed.
//
//go:embed testdata/stock_fee_bot_v5_paired_original_synthetic.json
var stockFeeBotPairedOriginalSyntheticV5 []byte

type stockFeeBotPairedProofFixtureV5 struct {
	Kind   string `json:"kind"`
	Native struct {
		BindingOriginal, BindingSignature, ConservationOriginal, EventOriginal, GrantOriginal, GrantSignature,
		OutcomeOriginal, PostBook, PostSource, PreBook, PreSource, RecoveryRead, RequestOriginal, TerminalOriginal []byte
		BindingPins StockFeeBotOpenBindingPinsV5
		OwnerPins   map[string]OwnerFeeSignerPinV1
		Scope       StockFeeBotOpenScopeV5
	}
	Registry struct {
		DurableChildClaimSHA256                  string
		RegistryReadProof, RegistryReadSignature []byte
		Rows                                     []stockFeeBotRegistryRecordV5
		Scope                                    StockFeeBotOpenScopeV5
		RegistryPins                             struct {
			EnrollmentRef, StockReleaseApprovalRef, FeeScopeApprovalRef, FeeScopeApprovalSHA256                                 string
			Enrollment, Reader, Checkpoint, Recipient, Policy, GrantIssuer, BindingIssuer, Inception, Physical, Child, Claim    OwnerFeeSignerPinV1
			InceptionApprovalRef, PhysicalApprovalRef, ChildApprovalRef, ClaimApprovalRef                                       string
			PriorInventorySHA256, LegacyObligationSHA256, PredecessorFenceSHA256, BirthReceiptSHA256, WorkerClaimEvidenceSHA256 string
			ApprovedUntilUnix                                                                                                   int64
		}
	}
}

type stockFeeBotOriginalProofMaterialV5 struct {
	Pin               StockFeeBotOriginalPinsV5
	R                 StockFeeBotOriginalReadV5
	A                 StockFeeBotOriginalApprovalV5
	Pub               stockFeeBotPublicationApprovalV5
	PubKey, ReviewKey ed25519.PrivateKey
	CPKey             ed25519.PrivateKey
}

func makeStockFeeBotOriginalProofMaterialV5(t *testing.T) stockFeeBotOriginalProofMaterialV5 {
	t.Helper()
	var q stockFeeBotPairedProofFixtureV5
	if err := json.Unmarshal(stockFeeBotPairedOriginalSyntheticV5, &q); err != nil || q.Kind != "SYNTHETIC_STOCK_V5_ORIGINAL_OFFLINE_ONLY" || q.Native.Scope != q.Registry.Scope || len(q.Registry.Rows) != 5 {
		t.Fatal("exact independent paired source fixture unavailable", err)
	}
	n, c := q.Native, q.Registry
	g := c.RegistryPins
	key := func(ref string, x byte) (OwnerFeeSignerPinV1, ed25519.PrivateKey) {
		s := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{x}, 32))
		return OwnerFeeSignerPinV1{ref, s.Public().(ed25519.PublicKey)}, s
	}
	reviewer, rs := key("v5-bot-archive-reviewer", 240)
	pub, ps := key("v5-bot-distinct-publication-signer", 241)
	cp, cs := key("v5-bot-current-checkpoint-signer", 242)
	term, ok := stockFeeBotPositiveTerminalShapeV5(n.TerminalOriginal)
	var req AtomicFeeV5CurrentOpenRequest
	var economic ownerFeeRecoveryReadV5
	var enrollment StockFeeBotLaneEnrollmentV5
	if !ok || json.Unmarshal(n.RequestOriginal, &req) != nil || json.Unmarshal(n.RecoveryRead, &economic) != nil || json.Unmarshal(c.Rows[0].Raw, &enrollment) != nil {
		t.Fatal("partial native fixture missing")
	}
	s := n.Scope
	head := s.Head
	head.CheckpointRef = "v5-bot-current-independent-post-head"
	head.SourceSequence = economic.CurrentSourceSequence
	head.BookSequence = economic.CurrentBookSequence
	head.SourceSHA256 = economic.CurrentSourceSHA256
	head.BookSHA256 = economic.CurrentBookSHA256
	currentCP := OwnerFeeCheckpointManifestV5{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: head.CheckpointRef, ReleaseRef: head.ReleaseRef, ReleaseEpoch: head.ReleaseEpoch, Symbol: head.Symbol,
		WriterID: head.WriterID, WriterGeneration: head.WriterGeneration, SourceSequence: head.SourceSequence, BookSequence: head.BookSequence,
		SourceSHA256: head.SourceSHA256, BookSHA256: head.BookSHA256, ObservedUnix: 118, ExpiresUnix: 140}
	currentRaw := feeRecoveryTestRawV5(t, currentCP)
	currentSig := ed25519.Sign(cs, append([]byte(OwnerFeeCheckpointDomainV5), currentRaw...))
	pin := StockFeeBotOriginalPinsV5{Approval: StockFeeBotOriginalApprovalPinsV5{
		ApprovalRef: "v5-bot-original-reviewed-case", Reviewer: reviewer, CurrentCheckpoint: cp, PlanRef: term.PlanRef, RootSHA256: s.Root.RootSHA256, ApprovedUntilUnix: 130,
		Current: StockFeeBotOriginalCurrentV5{Head: head, DispatchNo: term.DispatchNo, CheckpointSignerRef: cp.Ref, CheckpointSignerSHA256: ownerModeDigestV3(cp.Key),
			CheckpointSHA256: ownerModeDigestV3(currentRaw), CheckpointSignatureSHA256: ownerModeDigestV3(currentSig)}},
		Binding: n.BindingPins, NativeOwners: n.OwnerPins, Destination: "synthetic-v5-topic", GrantEpoch: 1,
		Registry: StockFeeBotOriginalRegistryPinsV5{Inception: g.Inception, Physical: g.Physical, Child: g.Child, Claim: g.Claim,
			InceptionApprovalRef: g.InceptionApprovalRef, PhysicalApprovalRef: g.PhysicalApprovalRef, ChildApprovalRef: g.ChildApprovalRef, ClaimApprovalRef: g.ClaimApprovalRef,
			PriorInventorySHA256: g.PriorInventorySHA256, LegacyObligationSHA256: g.LegacyObligationSHA256, PredecessorFenceSHA256: g.PredecessorFenceSHA256,
			BirthReceiptSHA256: g.BirthReceiptSHA256, WorkerClaimEvidenceSHA256: g.WorkerClaimEvidenceSHA256},
		Enrollment: StockFeeBotEnrollmentPinsV5{EnrollmentRef: g.EnrollmentRef, StockReleaseApprovalRef: g.StockReleaseApprovalRef, FeeScopeApprovalRef: g.FeeScopeApprovalRef,
			FeeScopeApprovalSHA256: g.FeeScopeApprovalSHA256, ApprovedUntilUnix: g.ApprovedUntilUnix, MaxOpenQtyRaw: enrollment.MaxOpenQtyRaw,
			Enrollment: g.Enrollment, Grant: g.GrantIssuer, Binding: g.BindingIssuer, RegistryReader: g.Reader, Owner: n.OwnerPins[s.Root.OwnerID], Policy: g.Policy,
			CurrentRecipient: g.Recipient, Checkpoint: g.Checkpoint, Publication: pub}}
	stock := []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	pre, after := map[string]stockFeeBotStockHeadV5{}, map[string]stockFeeBotStockHeadV5{}
	for _, symbol := range stock {
		v := stockFeeBotStockHeadV5{SourceSequence: 1, BookSequence: 1, DispatchNo: 0, SourceSHA256: ownerModeDigestV3([]byte(symbol + "-source-before")),
			BookSHA256: ownerModeDigestV3([]byte(symbol + "-book")), SiblingProjectionSHA256: ownerModeDigestV3([]byte(symbol + "-normalized-positions-effects-postings-outcomes-outbox")),
			ClearingSHA256: ownerModeDigestV3([]byte("fixed-ordinary-clearing")), WriterID: "fixture-sibling-writer", WriterGeneration: 7, LeaseSHA256: ownerModeDigestV3([]byte(symbol + "-lease"))}
		w := v
		w.SourceSequence++
		w.SourceSHA256 = ownerModeDigestV3([]byte(symbol + "-source-after-shared-custody"))
		if symbol == s.Root.Symbol {
			v.SourceSequence, v.BookSequence, v.DispatchNo = s.Head.SourceSequence, s.Head.BookSequence, term.PreDispatch
			v.SourceSHA256, v.BookSHA256, v.WriterID, v.WriterGeneration, v.LeaseSHA256 = term.PreSourceSHA256, term.PreBookSHA256, s.Head.WriterID, s.Head.WriterGeneration, s.Head.LeaseSHA256
			w = v
			w.SourceSequence, w.BookSequence, w.DispatchNo = economic.PostSourceSequence, economic.PostBookSequence, term.DispatchNo
			w.SourceSHA256, w.BookSHA256 = term.PostSourceSHA256, term.PostBookSHA256
			w.SiblingProjectionSHA256 = ownerModeDigestV3([]byte("affected-target-orders-and-source"))
		}
		pre[symbol], after[symbol] = v, w
	}
	r := StockFeeBotOriginalReadV5{Version: 5, Kind: StockFeeBotOriginalReadKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", ActorKind: "STOCK_FEE_V5_BOT",
		ReaderRole: StockFeeBotOriginalReaderRoleV5, PlanRef: term.PlanRef, Scope: s,
		LaneEnrollmentOriginal: c.Rows[0].Raw, LaneEnrollmentSignature: c.Rows[0].Signature, DispatchOriginal: n.RequestOriginal,
		CheckpointOriginal: req.CheckpointManifest, CheckpointSignature: req.CheckpointSignature, GrantOriginal: n.GrantOriginal, GrantSignature: n.GrantSignature,
		BindingOriginal: n.BindingOriginal, BindingSignature: n.BindingSignature, RegistryReadOriginal: c.RegistryReadProof, RegistryReadSignature: c.RegistryReadSignature,
		RegistrySnapshotOriginal: feeRecoveryTestRawV5(t, c.Rows), PreSourceOriginal: n.PreSource, PreBookOriginal: n.PreBook, PostSourceOriginal: n.PostSource, PostBookOriginal: n.PostBook,
		PreStockHeadsOriginal: feeRecoveryTestRawV5(t, pre), PostStockHeadsOriginal: feeRecoveryTestRawV5(t, after),
		OutcomeOriginal: n.OutcomeOriginal, EventOriginal: n.EventOriginal, ConservationOriginal: n.ConservationOriginal, TerminalOriginal: n.TerminalOriginal, EconomicReaderOriginal: n.RecoveryRead,
		CurrentCheckpointOriginal: currentRaw, CurrentCheckpointSignature: currentSig, CurrentSourceOriginal: n.PostSource, CurrentBookOriginal: n.PostBook}
	doc := StockFeeBotOriginalApprovalV5{Version: 5, Kind: StockFeeBotOriginalReviewKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", ActorKind: "STOCK_FEE_V5_BOT",
		ReaderRole: StockFeeBotOriginalReaderRoleV5, ApprovalRef: pin.Approval.ApprovalRef, Nonce: "v5-bot-original-case", ReviewerRef: reviewer.Ref, ReviewerKeySHA256: ownerModeDigestV3(reviewer.Key),
		PlanRef: term.PlanRef, ObservedUnix: 119, ExpiresUnix: 126, Current: pin.Approval.Current,
		Original: StockFeeBotOriginalDigestsV5{RootSHA256: s.Root.RootSHA256, DurableChildClaimSHA256: c.DurableChildClaimSHA256, NativeTxID: term.NativeTxID,
			DecisionUnix: term.DecisionUnix, PreDispatch: term.PreDispatch, DispatchNo: term.DispatchNo}}
	pdoc := stockFeeBotPublicationApprovalV5{Version: 5, Kind: "STOCK_FEE_V5_BOT_PUBLICATION_APPROVAL", Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", ActorKind: "STOCK_FEE_V5_BOT",
		ReaderRole: StockFeeBotPublicationRoleV5, PlanRef: term.PlanRef, ReleaseRef: s.Root.ReleaseRef, ReleaseEpoch: s.Root.ReleaseEpoch, Symbol: s.Root.Symbol,
		OuterPlanSHA256: ownerModeDigestV3(req.Plan), GrantEvidenceSHA256: term.GrantEvidenceSHA256, BindingEvidenceSHA256: term.BindingEvidenceSHA256,
		PriorDispatch: term.PreDispatch, Destination: pin.Destination, GrantEpoch: pin.GrantEpoch, SignerRef: pub.Ref, SignerKeySHA256: ownerModeDigestV3(pub.Key),
		ObservedUnix: 107, ExpiresUnix: 114}
	return stockFeeBotOriginalProofMaterialV5{pin, r, doc, pdoc, ps, rs, cs}
}

func (v stockFeeBotOriginalProofMaterialV5) exact(t *testing.T) (StockFeeBotOriginalPinsV5, []byte, []byte, []byte) {
	t.Helper()
	r, a, p := v.R, v.A, v.Pin
	r.PublicationApprovalOriginal = feeRecoveryTestRawV5(t, v.Pub)
	r.PublicationSignature = ed25519.Sign(v.PubKey, append([]byte(stockFeeBotPublicationDomainV5), r.PublicationApprovalOriginal...))
	d := &a.Original
	h := ownerModeDigestV3
	d.LaneEnrollmentSHA256, d.LaneEnrollmentSignatureSHA256 = h(r.LaneEnrollmentOriginal), h(r.LaneEnrollmentSignature)
	d.DispatchSHA256, d.CheckpointSHA256, d.CheckpointSignatureSHA256 = h(r.DispatchOriginal), h(r.CheckpointOriginal), h(r.CheckpointSignature)
	d.GrantEvidenceSHA256 = StockFeeBotSignedEvidenceV5(StockFeeBotGrantDomainV5, r.GrantOriginal, r.GrantSignature)
	d.BindingEvidenceSHA256 = StockFeeBotSignedEvidenceV5(StockFeeBotBindingDomainV5, r.BindingOriginal, r.BindingSignature)
	d.RegistryReadProofSHA256 = h(append(bytes.Clone(r.RegistryReadOriginal), r.RegistryReadSignature...))
	d.RegistrySnapshotSHA256 = h(r.RegistrySnapshotOriginal)
	d.PublicationApprovalSHA256, d.PublicationSignatureSHA256 = h(r.PublicationApprovalOriginal), h(r.PublicationSignature)
	d.TerminalSHA256, d.OutcomeSHA256, d.EventSHA256, d.ConservationSHA256 = h(r.TerminalOriginal), h(r.OutcomeOriginal), h(r.EventOriginal), h(r.ConservationOriginal)
	d.PreSourceSHA256, d.PreBookSHA256, d.PostSourceSHA256, d.PostBookSHA256 = h(r.PreSourceOriginal), h(r.PreBookOriginal), h(r.PostSourceOriginal), h(r.PostBookOriginal)
	d.PreStockHeadsSHA256, d.PostStockHeadsSHA256, d.EconomicReaderSHA256 = h(r.PreStockHeadsOriginal), h(r.PostStockHeadsOriginal), h(r.EconomicReaderOriginal)
	r.ApprovalOriginal = feeRecoveryTestRawV5(t, a)
	r.ApprovalSignature = ed25519.Sign(v.ReviewKey, append([]byte(StockFeeBotOriginalReviewDomainV5), r.ApprovalOriginal...))
	p.Approval.ApprovalSHA256 = h(r.ApprovalOriginal)
	return p, feeFixtureJSONBLikeV1(t, r), r.ApprovalOriginal, r.ApprovalSignature
}

func TestStockFeeBotRetainedPairedOriginalV5(t *testing.T) {
	a := makeStockFeeBotOriginalProofMaterialV5(t)
	p, r, b, s := a.exact(t)
	got, e := VerifyStockFeeBotRetainedOriginalV5(p, r, b, s, 121)
	x, hash, ok := got.Terminal()
	if e != nil || !ok || hash != ownerModeDigestV3(r) || x.FilledRaw != 100000000 || x.CanceledRaw != 200000000 ||
		x.PaidFeeRaw != "67500" || x.ChildPaidFeeRaw != "45000" || len(x.ChildLots) != 1 {
		t.Fatalf("exact independently signed actual-shaped original failed: %v", e)
	}
	risk := x.ChildLots[0].RiskRaw
	x.ChildLots[0].RiskRaw++
	y, _, _ := got.Terminal()
	if y.ChildLots[0].RiskRaw != risk {
		t.Fatal("retained terminal projection mutated")
	}
	tests := map[string]func(*stockFeeBotOriginalProofMaterialV5){
		"sibling-outcome-digest-changed": func(v *stockFeeBotOriginalProofMaterialV5) {
			var d map[string]stockFeeBotStockHeadV5
			_ = json.Unmarshal(v.R.PostStockHeadsOriginal, &d)
			x := d["ETH-BI2XUSD"]
			x.SiblingProjectionSHA256 = ownerModeDigestV3([]byte("extra sibling outcome"))
			d["ETH-BI2XUSD"] = x
			v.R.PostStockHeadsOriginal = feeRecoveryTestRawV5(t, d)
		},
		"separate-clearing-atom-changed": func(v *stockFeeBotOriginalProofMaterialV5) {
			var d map[string]stockFeeBotStockHeadV5
			_ = json.Unmarshal(v.R.PostStockHeadsOriginal, &d)
			x := d["SOL-BI2XUSD"]
			x.ClearingSHA256 = ownerModeDigestV3([]byte("ordinary clearing +1 atom"))
			d["SOL-BI2XUSD"] = x
			v.R.PostStockHeadsOriginal = feeRecoveryTestRawV5(t, d)
		},
		"wrong-root-presented":                     func(v *stockFeeBotOriginalProofMaterialV5) { v.R.Scope.Root.BotID = "different-registered-bot" },
		"independently-resigned-wrong-publication": func(v *stockFeeBotOriginalProofMaterialV5) { v.Pub.Destination = "wrong-destination" },
		"independently-resigned-overpaid-terminal": func(v *stockFeeBotOriginalProofMaterialV5) {
			var d map[string]any
			_ = json.Unmarshal(v.R.TerminalOriginal, &d)
			d["paidFeeRaw"] = "67501"
			v.R.TerminalOriginal = feeFixtureJSONBLikeV1(t, d)
		},
		"reviewer-aliases-actual-publication": func(v *stockFeeBotOriginalProofMaterialV5) {
			v.ReviewKey = v.PubKey
			v.Pin.Approval.Reviewer = v.Pin.Enrollment.Publication
			v.A.ReviewerRef = v.Pin.Approval.Reviewer.Ref
			v.A.ReviewerKeySHA256 = ownerModeDigestV3(v.Pin.Approval.Reviewer.Key)
		},
		"invalid-original-native-tx": func(v *stockFeeBotOriginalProofMaterialV5) { v.A.Original.NativeTxID = "000501" },
		"original-lease-disguised-as-new-generation": func(v *stockFeeBotOriginalProofMaterialV5) {
			v.A.Current.Head.WriterGeneration++
			v.Pin.Approval.Current = v.A.Current
		},
		"replacement-claim-digest": func(v *stockFeeBotOriginalProofMaterialV5) {
			v.A.Original.DurableChildClaimSHA256 = ownerModeDigestV3([]byte("wrong one-use child"))
		},
	}
	for name, mut := range tests {
		t.Run(name, func(t *testing.T) {
			m := a
			mut(&m)
			p, r, b, s := m.exact(t)
			y, e := VerifyStockFeeBotRetainedOriginalV5(p, r, b, s, 120)
			_, _, ok := y.Terminal()
			if e == nil || ok {
				t.Fatal("changed proof created a historical V5 terminal")
			}
		})
	}
}

func TestStockFeeBotRetainedSameSequenceWriterRotationV5(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "metadata-only"
		if changed {
			name = "rewritten-custody"
		}
		t.Run(name, func(t *testing.T) {
			f := makeStockFeeBotOriginalProofMaterialV5(t)
			h := &f.A.Current.Head
			h.WriterID = "fresh-v5-archive-current-writer"
			h.WriterGeneration++
			h.LeaseSHA256 = ownerModeDigestV3([]byte("distinct current independently approved lease"))
			var src map[string]json.RawMessage
			var e ownerFeeRecoveryReadV5
			var cp OwnerFeeCheckpointManifestV5
			if json.Unmarshal(f.R.CurrentSourceOriginal, &src) != nil || json.Unmarshal(f.R.EconomicReaderOriginal, &e) != nil || json.Unmarshal(f.R.CurrentCheckpointOriginal, &cp) != nil {
				t.Fatal("missing current native fixture")
			}
			src["writerId"] = feeRecoveryTestRawV5(t, h.WriterID)
			src["writerGeneration"] = feeRecoveryTestRawV5(t, h.WriterGeneration)
			if changed {
				var rows []ownerModeRecoveryCustodyV3
				if json.Unmarshal(src["custody"], &rows) != nil || len(rows) < 1 {
					t.Fatal("missing actual current custody")
				}
				rows[0].CustodySHA256 = ownerModeDigestV3([]byte("same-sequence newer cash fact"))
				src["custody"] = feeRecoveryTestRawV5(t, rows)
			}
			f.R.CurrentSourceOriginal = feeFixtureJSONBLikeV1(t, src)
			h.SourceSHA256 = ownerModeDigestV3(f.R.CurrentSourceOriginal)
			cp.WriterID, cp.WriterGeneration, cp.SourceSHA256 = h.WriterID, h.WriterGeneration, h.SourceSHA256
			f.R.CurrentCheckpointOriginal = feeRecoveryTestRawV5(t, cp)
			f.R.CurrentCheckpointSignature = ed25519.Sign(f.CPKey, append([]byte(OwnerFeeCheckpointDomainV5), f.R.CurrentCheckpointOriginal...))
			f.A.Current.CheckpointSHA256 = ownerModeDigestV3(f.R.CurrentCheckpointOriginal)
			f.A.Current.CheckpointSignatureSHA256 = ownerModeDigestV3(f.R.CurrentCheckpointSignature)
			f.Pin.Approval.Current = f.A.Current
			e.WriterID, e.WriterGeneration, e.CurrentSourceSHA256 = h.WriterID, h.WriterGeneration, h.SourceSHA256
			f.R.EconomicReaderOriginal = feeRecoveryTestRawV5(t, e)
			p, raw, a, s := f.exact(t)
			v, err := VerifyStockFeeBotRetainedOriginalV5(p, raw, a, s, 120)
			_, _, ok := v.Terminal()
			if ok == changed || (err == nil) == changed {
				t.Fatalf("wrong writer-rotation outcome: %v", err)
			}
		})
	}
}

func TestStockFeeBotRetainedOriginalProvesSiblingCustodyOnlyV5(t *testing.T) {
	for _, mutation := range []string{"", "missing-raw", "new-price", "new-order", "wrong-custody", "head-jump"} {
		name := mutation
		if name == "" {
			name = "legitimate-native-shared-custody-only-plus-one"
		}
		t.Run(name, func(t *testing.T) {
			m := makeStockFeeBotOriginalProofMaterialV5(t)
			const sibling = "ETH-BI2XUSD"
			var reference ownerFeeRecoveryBookV5
			var oldSource, newSource ownerFeeRecoverySourceV5
			var pre, post map[string]stockFeeBotStockHeadV5
			if json.Unmarshal(m.R.PreBookOriginal, &reference) != nil || len(reference.Orders) != 1 ||
				json.Unmarshal(m.R.PreSourceOriginal, &oldSource) != nil || json.Unmarshal(m.R.PostSourceOriginal, &newSource) != nil ||
				json.Unmarshal(m.R.PreStockHeadsOriginal, &pre) != nil || json.Unmarshal(m.R.PostStockHeadsOriginal, &post) != nil {
				t.Fatal("paired actual-shaped source unavailable")
			}
			var resting OwnerFeeRecoveryBookRowV5
			if json.Unmarshal(reference.Orders[0], &resting) != nil {
				t.Fatal("missing exact resting maker")
			}
			lookup := func(rows []json.RawMessage, id string) ownerModeRecoveryCustodyV3 {
				for _, r := range rows {
					var x ownerModeRecoveryCustodyV3
					if json.Unmarshal(r, &x) == nil && x.OwnerID == id {
						return x
					}
				}
				t.Fatalf("actual target custody missing owner %s", id)
				return ownerModeRecoveryCustodyV3{}
			}
			oldC, newC := lookup(oldSource.Custody, resting.Account), lookup(newSource.Custody, resting.Account)
			if oldC.CustodyRef != newC.CustodyRef || oldC.Version >= newC.Version {
				t.Fatal("fixture lacks genuine maker custody change")
			}
			resting.ClientID = "controlled-sibling-resting-maker"
			resting.ID = OwnerModeOrderIDV3(sibling, reference.ReleaseRef, resting.Account, resting.ClientID)
			resting.CustodyRef, resting.CustodyVersion, resting.CustodySHA256 = oldC.CustodyRef, oldC.Version, oldC.CustodySHA256
			updated := resting
			updated.CustodyVersion, updated.CustodySHA256 = newC.Version, newC.CustodySHA256
			switch mutation {
			case "new-price":
				updated.PriceRaw++
			case "new-order":
				updated.ClientID = "unapproved-sibling-replacement"
				updated.ID = OwnerModeOrderIDV3(sibling, reference.ReleaseRef, updated.Account, updated.ClientID)
			case "wrong-custody":
				updated.CustodyVersion++
				updated.CustodySHA256 = ownerModeDigestV3([]byte("unsupported custody tuple"))
			}
			before, after := pre[sibling], post[sibling]
			after.BookSequence = before.BookSequence + 1
			if mutation == "head-jump" {
				after.BookSequence++
			}
			raw := func(seq int64, row OwnerFeeRecoveryBookRowV5) []byte {
				p := reference
				p.Symbol = sibling
				p.BookSequence = seq
				p.Orders = []json.RawMessage{feeRecoveryTestRawV5(t, row)}
				return feeFixtureJSONBLikeV1(t, p)
			}
			before.BookOriginal, after.BookOriginal = raw(before.BookSequence, resting), raw(after.BookSequence, updated)
			before.BookSHA256, after.BookSHA256 = ownerModeDigestV3(before.BookOriginal), ownerModeDigestV3(after.BookOriginal)
			if mutation == "missing-raw" {
				after.BookOriginal = nil
			}
			pre[sibling], post[sibling] = before, after
			m.R.PreStockHeadsOriginal, m.R.PostStockHeadsOriginal = feeRecoveryTestRawV5(t, pre), feeRecoveryTestRawV5(t, post)
			p, rawRead, approval, sig := m.exact(t)
			got, err := VerifyStockFeeBotRetainedOriginalV5(p, rawRead, approval, sig, 121)
			x, _, ok := got.Terminal()
			if mutation == "" {
				if err != nil || !ok || x.ChildPaidFeeRaw != "45000" {
					t.Fatalf("legitimate custody-only sibling movement rejected: %v", err)
				}
			} else if err == nil || ok {
				t.Fatal("independently re-signed unsupported sibling alteration produced a terminal")
			}
		})
	}
}
