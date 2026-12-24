package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

type bi2xRecoveryFixtureV1 struct {
	plan []byte
	r    ownerModeRecoveryReadV3
	pin  BI2XAtomicRecoveryPinV1
	key  ed25519.PrivateKey
}

func newBI2XRecoveryFixtureV1(t *testing.T, mode string) bi2xRecoveryFixtureV1 {
	t.Helper()
	marked, _, markKey := bi2xFixtureMarkedPlan(t)
	p := marked.Plan
	p.Fills[0].MakerOrderID = OwnerModeOrderIDV3(p.Intent.Symbol, p.Intent.ReleaseRef, p.Fills[0].MakerOwnerID, "maker-client")
	makerFill := p.Fills[0]
	seq := p.BookSequence + 1
	rows := []json.RawMessage{}
	taker := ownerModeRecoveryCustodyV3{p.Intent.OwnerID, p.Intent.CustodyRef, p.Intent.CustodyVersion + 3, modeFixtureHashV3("e")}
	maker := ownerModeRecoveryCustodyV3{"fixture-maker", "maker-custody", 4, modeFixtureHashV3("f")}
	positions := []json.RawMessage{}
	switch mode {
	case "gtc", "post-only":
		p.Intent.TimeInForce, p.Intent.PostOnly = "GTC", mode == "post-only"
		p.MatchableQtyRaw = 0
		p.Fills = []OwnerModeFillV3{}
		p.Remainder = nil
		taker.Version = p.Intent.CustodyVersion + 1
		rows = recoveryRowsV3(t, OwnerModeRecoveryBookRowV3{
			ID: p.Intent.OrderID, Account: p.Intent.OwnerID, ClientID: p.Intent.ClientID, Side: p.Intent.Side,
			PriceRaw: p.Intent.LimitPriceRaw, MaxPriceRaw: p.Intent.MaxPriceRaw, QtyRaw: p.Intent.QtyRaw, RemainingRaw: p.Intent.QtyRaw,
			Leverage: p.Intent.Leverage, HeldRaw: json.Number("2"), HeldRiskRaw: 1, HeldFeeRaw: 1, CreatedNS: 123, Version: 1,
			PolicyRef: p.Intent.PolicyRef, PolicySHA256: p.Intent.PolicySHA256, CustodyRef: taker.CustodyRef, CustodyVersion: taker.Version, CustodySHA256: taker.CustodySHA256,
		})
	case "refused":
		p.Intent.TimeInForce = "FOK"
		p.RefusalReason = "FOK_UNFILLABLE"
		p.Fills = []OwnerModeFillV3{}
		p.Reserve = nil
		p.Remainder = nil
		// Same actual Book projection on a no-effect refusal.
		seq = p.BookSequence
		taker.Version, taker.CustodySHA256 = p.Intent.CustodyVersion, p.Intent.CustodySHA256
		maker.Version, maker.CustodySHA256 = makerFill.MakerCustodyVersion, makerFill.MakerCustodySHA256
		rows = recoveryRowsV3(t, OwnerModeRecoveryBookRowV3{ID: makerFill.MakerOrderID, Account: makerFill.MakerOwnerID, ClientID: "maker-client", Side: makerFill.MakerSide,
			PriceRaw: makerFill.PriceRaw, MaxPriceRaw: makerFill.PriceRaw, QtyRaw: makerFill.MakerAvailableQtyRaw, RemainingRaw: makerFill.MakerAvailableQtyRaw,
			Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: makerFill.MakerOrderVersion,
			PolicyRef: "fixture-maker-policy", PolicySHA256: makerFill.MakerPolicySHA256, CustodyRef: maker.CustodyRef, CustodyVersion: maker.Version, CustodySHA256: maker.CustodySHA256})
	default:
		f := p.Fills[0]
		positions = recoveryRowsV3(t,
			ownerModeRecoveryLotV3{f.TradeID + ":" + p.Intent.Side, p.Intent.OwnerID, p.Intent.Side, f.QtyRaw, f.PriceRaw, json.Number("123"), 1, 0, 1, p.Intent.OrderID},
			ownerModeRecoveryLotV3{f.TradeID + ":" + f.MakerSide, f.MakerOwnerID, f.MakerSide, f.QtyRaw, f.PriceRaw, json.Number("123"), 1, 0, 1, f.MakerOrderID})
	}
	b := recoveryJSONV3(t, struct {
		ownerModeRecoveryBookImageV3
		CustodyLane string `json:"custodyLane"`
	}{ownerModeRecoveryBookImageV3{4, p.Intent.ReleaseRef, p.Intent.ReleaseEpoch, p.Intent.Symbol, seq, rows}, BI2XAtomicCustodyLaneV1})
	bookSHA := ownerModeDigestV3(b)
	if mode == "refused" {
		p.BookHeadSHA256 = bookSHA
	}
	marked.Plan = p
	bindBI2XIntent(t, &marked)
	p = marked.Plan
	marked.Mark.BookHeadSHA256 = p.BookHeadSHA256
	rawmark, err := BI2XAtomicMarkSignBytesV1(marked.Mark)
	if err != nil {
		t.Fatal(err)
	}
	marked.MarkSHA256 = ownerModeDigestV3(rawmark)
	marked.MarkSignature = ed25519.Sign(ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", ed25519.SeedSize))), rawmark)
	planRaw, e := EncodeBI2XAtomicPlanV1(marked)
	if e != nil {
		t.Fatal(e)
	}
	planSHA := ownerModeDigestV3(planRaw)
	o := OwnerModeOutcomeV3{Version: 4, PlanSHA256: planSHA, DecisionUnix: p.ObservedUnix, WriterGeneration: p.WriterGeneration, DecisionEvidenceSHA256: modeFixtureHashV3("e"), Fills: []OwnerModeReceiptV3{}}
	receipt := func(spec *OwnerModeEffectV3, kind, evidence string, q, v int64) *OwnerModeReceiptV3 {
		if spec == nil {
			return nil
		}
		raw := recoveryJSONV3(t, OwnerModeStoredReceiptV3{Version: 4, EffectID: spec.EffectID, Kind: kind, Symbol: p.Intent.Symbol, EvidenceID: evidence, PlanSHA256: planSHA, CommandSHA256: spec.CommandSHA256, WriterGeneration: p.WriterGeneration, QtyRaw: q, ReceiptVersion: v, Status: "applied"})
		return &OwnerModeReceiptV3{Effect: *spec, ReceiptBytes: raw, ReceiptSHA256: ownerModeDigestV3(raw), WriterGeneration: p.WriterGeneration, QtyRaw: q}
	}
	if p.RefusalReason != "" {
		o.Outcome = "REFUSED"
		o.RefusalReason = p.RefusalReason
	} else {
		o.Outcome = "COMMITTED"
		o.Reserve = receipt(p.Reserve, "reserve", "", p.Intent.QtyRaw, 1)
		for j, f := range p.Fills {
			o.FilledRaw += f.QtyRaw
			o.Fills = append(o.Fills, *receipt(&f.Effect, "execute", f.EvidenceID, f.QtyRaw, int64(j)+2))
		}
		if ownerModeRestingInScopeV3(ownerModeBI2XScopeV1, p.Intent) {
			o.RestingRaw = p.Intent.QtyRaw
		} else {
			o.CanceledRaw = p.Intent.QtyRaw - o.FilledRaw
		}
		o.Remainder = receipt(p.Remainder, "cancel", "", o.CanceledRaw, int64(len(p.Fills))+2)
	}
	if o.Outcome == "COMMITTED" {
		o.AtomicCommitRef = "atomic-" + planSHA
	}
	outRaw, e := EncodeBI2XAtomicOutcomeV1(BI2XAtomicOutcomeV1{Version: 1, CustodyLane: BI2XAtomicCustodyLaneV1, Outcome: o}, marked)
	if e != nil {
		t.Fatal(e)
	}
	outSHA := ownerModeDigestV3(outRaw)
	var effects []json.RawMessage
	effects = append(effects, recoveryRowsV3(t)...)
	if effects == nil {
		effects = []json.RawMessage{}
	}
	add := func(rec *OwnerModeReceiptV3) {
		if rec != nil {
			effects = append(effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{rec.Effect.EffectID, planSHA, rec.ReceiptSHA256}))
		}
	}
	add(o.Reserve)
	for j := range o.Fills {
		add(&o.Fills[j])
	}
	add(o.Remainder)
	outbox := []json.RawMessage{}
	if o.Outcome == "COMMITTED" {
		outbox = recoveryRowsV3(t, ownerModeRecoveryEventV3{planSHA, modeFixtureHashV3("a")})
	}
	s := recoveryJSONV3(t, struct {
		ownerModeRecoverySourceImageV3
		CustodyLane string `json:"custodyLane"`
	}{ownerModeRecoverySourceImageV3{
		Version: 4, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		SourceSequence: p.CheckpointSequence + 1, BookSequence: seq, BookSHA256: bookSHA,
		Custody: recoveryRowsV3(t, maker, taker), Positions: positions, Effects: effects,
		Outcomes: recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{planSHA, outSHA}), Outbox: outbox}, BI2XAtomicCustodyLaneV1})
	sourceSHA := ownerModeDigestV3(s)
	r := ownerModeRecoveryReadV3{Version: 4, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		PlanSHA256: planSHA, OutcomeSHA256: outSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(outRaw),
		PreSourceSequence: p.CheckpointSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceHeadSHA256, PreBookSHA256: p.BookHeadSHA256,
		PostSourceSequence: p.CheckpointSequence + 1, PostBookSequence: seq, PostSourceSHA256: sourceSHA, PostBookSHA256: bookSHA,
		PostSourceBytes: base64.StdEncoding.EncodeToString(s), PostBookBytes: base64.StdEncoding.EncodeToString(b),
		CurrentSourceSequence: p.CheckpointSequence + 1, CurrentBookSequence: seq, CurrentSourceSHA256: sourceSHA, CurrentBookSHA256: bookSHA}
	seed := sha256.Sum256([]byte("synthetic V3 recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := BI2XAtomicRecoveryPinV1{OwnerModeRecoveryPinV3: OwnerModeRecoveryPinV3{ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration,
		CurrentCheckpointRef: "fixture-post-checkpoint", LeaseSHA256: modeFixtureHashV3("b"), RecoverySignerRef: "synthetic-recovery",
		CheckpointSignerRef: "synthetic-checkpoint", CheckpointSignerSHA256: modeFixtureHashV3("c"), RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: 1700000140}, OriginalMarkSignerRef: marked.Mark.MarkSignerRef, OriginalMarkHostRef: marked.Mark.HostRef, OriginalReaderPolicySHA256: marked.Mark.ReaderPolicySHA256, OriginalMarkSigner: markKey}
	return bi2xRecoveryFixtureV1{planRaw, r, pin, key}
}
func (f bi2xRecoveryFixtureV1) sealed(t *testing.T, overrideReader []byte) (BI2XAtomicRecoveryPinV1, []byte, []byte, []byte) {
	t.Helper()
	r := f.r
	pin := f.pin
	pin.CurrentSourceSequence, pin.CurrentBookSequence = r.CurrentSourceSequence, r.CurrentBookSequence
	pin.CurrentSourceSHA256, pin.CurrentBookSHA256 = r.CurrentSourceSHA256, r.CurrentBookSHA256
	reader := recoveryJSONV3(t, struct {
		ownerModeRecoveryReadV3
		CustodyLane string `json:"custodyLane"`
	}{r, BI2XAtomicCustodyLaneV1})
	if overrideReader != nil {
		reader = overrideReader
	}
	i, e := DecodeBI2XAtomicPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	m := BI2XAtomicRecoveryManifestV1{Version: 4, CustodyLane: BI2XAtomicCustodyLaneV1, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol,
		WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: pin.CurrentCheckpointRef, OrderID: i.Plan.Intent.OrderID,
		PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(reader),
		PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256,
		PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256,
		CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256,
		ObservedUnix: 1700000110, ExpiresUnix: 1700000130}
	raw := recoveryJSONV3(t, m)
	return pin, reader, raw, ed25519.Sign(f.key, append([]byte(BI2XAtomicRecoveryDomainV1), raw...))
}
func (f bi2xRecoveryFixtureV1) verify(t *testing.T) (BI2XAtomicVerifiedRecoveryV1, error) {
	t.Helper()
	pin, raw, m, sig := f.sealed(t, nil)
	return VerifyBI2XAtomicRecoveryV1(pin, f.plan, raw, m, sig, 1700000115)
}
func TestBI2XSignedRecoveryV1OriginalAndCurrent(t *testing.T) {
	for _, mode := range []string{"ioc", "gtc", "post-only", "refused"} {
		t.Run(mode, func(t *testing.T) {
			f := newBI2XRecoveryFixtureV1(t, mode)
			v, e := f.verify(t)
			if e != nil {
				t.Fatal(e)
			}
			original, ok := v.OriginalOutcome()
			want, _ := base64.StdEncoding.DecodeString(f.r.OutcomeBytes)
			if !ok || !bytes.Equal(original, want) {
				t.Fatal("original bytes changed")
			}
			_, book, ok := v.CurrentBook()
			if !ok {
				t.Fatal("exact current post-image unavailable")
			}
			if mode == "post-only" || mode == "gtc" {
				if len(book) != 1 || book[0].RemainingRaw != 5 {
					t.Fatal("actual untouched resting order missing")
				}
			} else if mode == "refused" {
				if len(book) != 1 || book[0].Account != "fixture-maker" {
					t.Fatal("no-effect refusal changed original maker roster")
				}
			} else if len(book) != 0 {
				t.Fatal("terminal order visible")
			}
			original[0] ^= 1
			o, _ := v.OriginalOutcome()
			if !bytes.Equal(o, want) {
				t.Fatal("mutable returned original")
			}
			if len(book) > 0 {
				wantedQty := book[0].QtyRaw
				book[0].QtyRaw = 1
				_, next, _ := v.CurrentBook()
				if next[0].QtyRaw != wantedQty {
					t.Fatal("mutable returned book")
				}
			}
		})
	}
	f := newBI2XRecoveryFixtureV1(t, "ioc")
	f.r.CurrentSourceSequence++
	f.r.CurrentSourceSHA256 = modeFixtureHashV3("d")
	v, e := f.verify(t)
	if e != nil {
		t.Fatal("valid historic original", e)
	}
	if _, ok := v.OriginalOutcome(); !ok {
		t.Fatal("historic original lost")
	}
	if _, _, ok := v.CurrentBook(); ok {
		t.Fatal("stale original adopted as current")
	}
}

func TestBI2XSignedRecoveryV1RequiresIndependentExactLaneMarkAndHead(t *testing.T) {
	f := newBI2XRecoveryFixtureV1(t, "gtc")
	pin, raw, m, sig := f.sealed(t, nil)
	deny := func(p BI2XAtomicRecoveryPinV1, r, manifest, s []byte) {
		t.Helper()
		if _, e := VerifyBI2XAtomicRecoveryV1(p, f.plan, r, manifest, s, 1700000115); e == nil {
			t.Fatal("invalid BI2X recovery accepted")
		}
	}
	wrong := pin
	wrong.OriginalMarkSignerRef = "wrong-mark"
	deny(wrong, raw, m, sig)
	wrong = pin
	wrong.OriginalReaderPolicySHA256 = modeFixtureHashV3("f")
	deny(wrong, raw, m, sig)
	wrong = pin
	wrong.OriginalMarkSigner = pin.RecoverySigner
	deny(wrong, raw, m, sig)
	wrong = pin
	wrong.Symbol = "BTC-BI2XUSD"
	deny(wrong, raw, m, sig)
	wrong = pin
	wrong.CurrentBookSHA256 = modeFixtureHashV3("a")
	deny(wrong, raw, m, sig)
	wrong = pin
	wrong.CurrentCheckpointRef = "fixture-checkpoint"
	deny(wrong, raw, m, sig)
	deny(pin, raw, m, ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), m...)))
	var rr map[string]json.RawMessage
	if json.Unmarshal(raw, &rr) != nil {
		t.Fatal("fixture")
	}
	delete(rr, "custodyLane")
	r := recoveryJSONV3(t, rr)
	p, q, mm, ss := f.sealed(t, r)
	deny(p, q, mm, ss)
	// A wrong signed current lane or original image still denies even when signed by the fixture recovery key.
	var obj map[string]json.RawMessage
	if json.Unmarshal(m, &obj) != nil {
		t.Fatal("fixture")
	}
	obj["custodyLane"] = json.RawMessage(`"STOCK"`)
	mm = recoveryJSONV3(t, obj)
	deny(pin, raw, mm, ed25519.Sign(f.key, append([]byte(BI2XAtomicRecoveryDomainV1), mm...)))
}
