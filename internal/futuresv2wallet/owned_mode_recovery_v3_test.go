package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

type recoveryFixtureV3 struct {
	plan []byte
	r    ownerModeRecoveryReadV3
	pin  OwnerModeRecoveryPinV3
	key  ed25519.PrivateKey
}

func recoveryJSONV3(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func recoveryRowsV3(t *testing.T, v ...any) []json.RawMessage {
	t.Helper()
	out := make([]json.RawMessage, 0, len(v))
	for _, x := range v {
		out = append(out, recoveryJSONV3(t, x))
	}
	return out
}
func newRecoveryFixtureV3(t *testing.T, mode string) recoveryFixtureV3 {
	t.Helper()
	p := modeFixturePlanV3(t)
	p.Fills[0].MakerOrderID = OwnerModeOrderIDV3(p.Intent.Symbol, p.Intent.ReleaseRef, p.Fills[0].MakerOwnerID, "maker-client")
	makerFill := p.Fills[0]
	seq := p.BookSequence + 1
	rows := []json.RawMessage{}
	taker := ownerModeRecoveryCustodyV3{p.Intent.OwnerID, p.Intent.CustodyRef, p.Intent.CustodyVersion + 3, modeFixtureHashV3("e")}
	maker := ownerModeRecoveryCustodyV3{"fixture-maker", "maker-custody", 4, modeFixtureHashV3("f")}
	positions := []json.RawMessage{}
	switch mode {
	case "post-only":
		p.Intent.TimeInForce, p.Intent.PostOnly = "GTC", true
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
	b := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{3, p.Intent.ReleaseRef, p.Intent.ReleaseEpoch, p.Intent.Symbol, seq, rows})
	bookSHA := ownerModeDigestV3(b)
	if mode == "refused" {
		p.BookHeadSHA256 = bookSHA
	}
	modeFixtureBindIntentV3(t, &p)
	planRaw, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	planSHA := ownerModeDigestV3(planRaw)
	o := modeFixtureOutcomeV3(t, p)
	if o.Outcome == "COMMITTED" {
		o.AtomicCommitRef = "atomic-" + planSHA
	}
	receiptVersion := func(rec *OwnerModeReceiptV3, v int64) {
		if rec == nil {
			return
		}
		stored, e := DecodeOwnerModeStoredReceiptV3(rec.ReceiptBytes)
		if e != nil {
			t.Fatal(e)
		}
		stored.ReceiptVersion = v
		raw, e := EncodeOwnerModeStoredReceiptV3(stored)
		if e != nil {
			t.Fatal(e)
		}
		rec.ReceiptBytes, rec.ReceiptSHA256 = raw, ownerModeDigestV3(raw)
	}
	for j := range o.Fills {
		receiptVersion(&o.Fills[j], int64(j)+2)
	}
	receiptVersion(o.Remainder, int64(len(o.Fills))+2)
	outRaw, e := EncodeOwnerModeOutcomeV3(o, p)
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
	s := recoveryJSONV3(t, ownerModeRecoverySourceImageV3{
		Version: 3, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		SourceSequence: p.CheckpointSequence + 1, BookSequence: seq, BookSHA256: bookSHA,
		Custody: recoveryRowsV3(t, maker, taker), Positions: positions, Effects: effects,
		Outcomes: recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{planSHA, outSHA}), Outbox: outbox})
	sourceSHA := ownerModeDigestV3(s)
	r := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		PlanSHA256: planSHA, OutcomeSHA256: outSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(outRaw),
		PreSourceSequence: p.CheckpointSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceHeadSHA256, PreBookSHA256: p.BookHeadSHA256,
		PostSourceSequence: p.CheckpointSequence + 1, PostBookSequence: seq, PostSourceSHA256: sourceSHA, PostBookSHA256: bookSHA,
		PostSourceBytes: base64.StdEncoding.EncodeToString(s), PostBookBytes: base64.StdEncoding.EncodeToString(b),
		CurrentSourceSequence: p.CheckpointSequence + 1, CurrentBookSequence: seq, CurrentSourceSHA256: sourceSHA, CurrentBookSHA256: bookSHA}
	seed := sha256.Sum256([]byte("synthetic V3 recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := OwnerModeRecoveryPinV3{ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration,
		CurrentCheckpointRef: "fixture-post-checkpoint", LeaseSHA256: modeFixtureHashV3("b"), RecoverySignerRef: "synthetic-recovery",
		CheckpointSignerRef: "synthetic-checkpoint", CheckpointSignerSHA256: modeFixtureHashV3("c"), RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: 140}
	return recoveryFixtureV3{planRaw, r, pin, key}
}
func (f recoveryFixtureV3) sealed(t *testing.T, overrideReader []byte) (OwnerModeRecoveryPinV3, []byte, []byte, []byte) {
	t.Helper()
	r := f.r
	pin := f.pin
	pin.CurrentSourceSequence, pin.CurrentBookSequence = r.CurrentSourceSequence, r.CurrentBookSequence
	pin.CurrentSourceSHA256, pin.CurrentBookSHA256 = r.CurrentSourceSHA256, r.CurrentBookSHA256
	reader := recoveryJSONV3(t, r)
	if overrideReader != nil {
		reader = overrideReader
	}
	i, e := DecodeOwnerModePlanV3(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	m := OwnerModeRecoveryManifestV3{Version: 3, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol,
		WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: pin.CurrentCheckpointRef, OrderID: i.Intent.OrderID,
		PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(reader),
		PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256,
		PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256,
		CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256,
		ObservedUnix: 110, ExpiresUnix: 130}
	raw := recoveryJSONV3(t, m)
	return pin, reader, raw, ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), raw...))
}
func (f recoveryFixtureV3) verify(t *testing.T) (OwnerModeVerifiedRecoveryV3, error) {
	t.Helper()
	pin, raw, m, sig := f.sealed(t, nil)
	return VerifyOwnerModeRecoveryV3(pin, f.plan, raw, m, sig, 115)
}
func TestOwnerModeSignedRecoveryV3OriginalAndCurrent(t *testing.T) {
	for _, mode := range []string{"ioc", "post-only", "refused"} {
		t.Run(mode, func(t *testing.T) {
			f := newRecoveryFixtureV3(t, mode)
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
			if mode == "post-only" {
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
	f := newRecoveryFixtureV3(t, "ioc")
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
func TestOwnerModeSignedRecoveryV3RejectsUnboundEvidence(t *testing.T) {
	f := newRecoveryFixtureV3(t, "post-only")
	pin, raw, m, sig := f.sealed(t, nil)
	for _, c := range []struct {
		name   string
		mutate func(*OwnerModeRecoveryPinV3, *[]byte, *[]byte, *[]byte)
	}{
		{"wrong independently pinned head", func(p *OwnerModeRecoveryPinV3, r, m, s *[]byte) { p.CurrentSourceSHA256 = modeFixtureHashV3("a") }},
		{"different checkpoint", func(p *OwnerModeRecoveryPinV3, r, m, s *[]byte) { p.CurrentCheckpointRef = "other" }},
		{"same pre signer", func(p *OwnerModeRecoveryPinV3, r, m, s *[]byte) {
			p.CheckpointSignerSHA256 = ownerModeDigestV3(p.RecoverySigner)
		}},
		{"changed raw reader", func(p *OwnerModeRecoveryPinV3, r, m, s *[]byte) { *r = append(bytes.Clone(*r), ' ') }},
		{"wrong signature", func(p *OwnerModeRecoveryPinV3, r, m, s *[]byte) { *s = bytes.Clone(*s); (*s)[0] ^= 1 }},
		{"expired pin", func(p *OwnerModeRecoveryPinV3, r, m, s *[]byte) { p.ExpiresUnix = 115 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, x, y, z := pin, raw, m, sig
			c.mutate(&p, &x, &y, &z)
			v, e := VerifyOwnerModeRecoveryV3(p, f.plan, x, y, z, 115)
			if e == nil {
				t.Fatal("unbound evidence accepted")
			}
			if _, ok := v.OriginalOutcome(); ok {
				t.Fatal("refusal leaked original as verified")
			}
		})
	}
	badReader := append([]byte("{\"version\":3,"), raw[1:]...)
	pin, x, y, z := f.sealed(t, badReader)
	if _, e := VerifyOwnerModeRecoveryV3(pin, f.plan, x, y, z, 115); e == nil {
		t.Fatal("signed duplicate-key reader accepted")
	}
	g := f
	g.r.CurrentSourceSHA256 = modeFixtureHashV3("a")
	if _, e := g.verify(t); e == nil {
		t.Fatal("contradictory same-generation same-sequence head accepted")
	}
	g = f
	g.r.PreBookSHA256 = modeFixtureHashV3("a")
	if _, e := g.verify(t); e == nil {
		t.Fatal("signed mismatched original pre-image accepted")
	}
	// A valid post signer does not substitute for actual matching stored
	// receipt/effect and exact typed post-image linkage.
	b, _ := base64.StdEncoding.DecodeString(f.r.PostBookBytes)
	b = bytes.Replace(b, []byte("\"heldRaw\":2"), []byte("\"heldRaw\":\"2\""), 1)
	if bytes.Equal(b, mustDecodeRecoveryFixtureV3(f.r.PostBookBytes)) {
		t.Fatal("test did not mutate native numeric field")
	}
	g = f
	g.r.PostBookBytes = base64.StdEncoding.EncodeToString(b)
	g.r.PostBookSHA256 = ownerModeDigestV3(b)
	g.r.CurrentBookSHA256 = g.r.PostBookSHA256
	s := mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes)
	s = bytes.Replace(s, []byte(f.r.PostBookSHA256), []byte(g.r.PostBookSHA256), 1)
	g.r.PostSourceBytes = base64.StdEncoding.EncodeToString(s)
	g.r.PostSourceSHA256 = ownerModeDigestV3(s)
	g.r.CurrentSourceSHA256 = g.r.PostSourceSHA256
	if _, e := g.verify(t); e == nil {
		t.Fatal("quoted native numeric accepted")
	}
	h := newRecoveryFixtureV3(t, "ioc")
	s = mustDecodeRecoveryFixtureV3(h.r.PostSourceBytes)
	var image ownerModeRecoverySourceImageV3
	if e := json.Unmarshal(s, &image); e != nil {
		t.Fatal(e)
	}
	image.Effects = image.Effects[:len(image.Effects)-1]
	s = recoveryJSONV3(t, image)
	h.r.PostSourceBytes = base64.StdEncoding.EncodeToString(s)
	h.r.PostSourceSHA256 = ownerModeDigestV3(s)
	h.r.CurrentSourceSHA256 = h.r.PostSourceSHA256
	if _, e := h.verify(t); e == nil {
		t.Fatal("missing original receipt membership accepted")
	}
}
func mustDecodeRecoveryFixtureV3(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}
