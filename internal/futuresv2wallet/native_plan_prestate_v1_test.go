package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

// Independently constructed synthetic currently signed native stock snapshot
// with two FIFO makers at the same price, not a historical outcome reader.
func TestNativePlanPreparationExactFIFO(t *testing.T) {
	i := modeFixturePlanV3(t).Intent
	i.QtyRaw = 5
	i.LimitPriceRaw = 100
	i.MaxPriceRaw = 100
	i.CustodySHA256 = modeFixtureHashV3("a")
	taker := ownerModeRecoveryCustodyV3{i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256}
	makerRow := func(owner, client string, qty, created int64) OwnerModeRecoveryBookRowV3 {
		return OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, owner, client), Account: owner, ClientID: client, Side: "SHORT", PriceRaw: 99, MaxPriceRaw: 100, QtyRaw: qty, RemainingRaw: qty, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: created, Version: 2, PolicyRef: "maker-policy", PolicySHA256: modeFixtureHashV3("b"), CustodyRef: owner + "-custody", CustodyVersion: 3, CustodySHA256: modeFixtureHashV3("c")}
	}
	r1, r2 := makerRow("owner-maker-one", "client-maker-one", 3, 1), makerRow("owner-maker-two", "client-maker-two", 4, 2)
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	prepKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: "writer", WriterGeneration: 7, CheckpointRef: "current-checkpoint", SourceSequence: 2, BookSequence: 2, LeaseSHA256: modeFixtureHashV3("d"), CheckpointSignerRef: "checkpoint-signer", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: 129}
	rawB := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "bookSequence": 2, "orders": []OwnerModeRecoveryBookRowV3{r1, r2}})
	pin.BookSHA256 = ownerModeDigestV3(rawB)
	rawS := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "writerId": pin.WriterID, "writerGeneration": 7, "sourceSequence": 2, "bookSequence": 2, "bookSha256": pin.BookSHA256, "custody": []ownerModeRecoveryCustodyV3{taker, {r1.Account, r1.CustodyRef, r1.CustodyVersion, r1.CustodySHA256}, {r2.Account, r2.CustodyRef, r2.CustodyVersion, r2.CustodySHA256}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	pin.SourceSHA256 = ownerModeDigestV3(rawS)
	read := feeRecoveryTestRawV5(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(rawS), BookBytes: base64.StdEncoding.EncodeToString(rawB)})
	cp := feeRecoveryTestRawV5(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: pin.CheckpointRef, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, ObservedUnix: 100, ExpiresUnix: 128})
	sig := ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), cp...))
	v, e := VerifyNativePlanPrestateV1(pin, read, cp, sig, 110)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyNativePlanPrestateV1(pin, append(bytes.Clone(read), 'x'), cp, sig, 110); e == nil {
		t.Fatal("altered read accepted")
	}
	alloc := func(r OwnerModeRecoveryBookRowV3, s string) NativePlanFillAllocationV1 {
		return NativePlanFillAllocationV1{MakerOrderID: r.ID, MakerVersion: r.Version, EffectID: "effect-" + s, TradeID: "trade-" + s, EvidenceID: "evidence-" + s, EvidenceSHA256: modeFixtureHashV3("e")}
	}
	g := NativePlanPreparationV1{Version: 1, Lane: pin.Lane, GrantRef: "grant", SignerRef: "prep-signer", Intent: i, PlanRef: "fresh-plan", ApprovalRef: "intent-approval", ApprovalSHA256: modeFixtureHashV3("f"), WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, CheckpointRef: pin.CheckpointRef, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "reserve", Fills: []NativePlanFillAllocationV1{alloc(r1, "one"), alloc(r2, "two")}, ObservedUnix: 101, ExpiresUnix: 120}
	submit := func(x NativePlanPreparationV1) (NativePlanPreparedV1, error) {
		t.Helper()
		d, e := OwnerModeIntentDigestV3(x.Intent)
		if e != nil {
			t.Fatal(e)
		}
		x.IntentSHA256 = d
		raw := feeRecoveryTestRawV5(t, x)
		return PrepareNativeOwnerModeV1(v, NativePlanPreparationPinV1{SignerRef: x.SignerRef, GrantRef: x.GrantRef, IntentSHA256: d, Signer: prepKey.Public().(ed25519.PublicKey)}, raw, ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), raw...)), NativePlanPreparationTermsV1{}, nil, 110)
	}
	p, e := submit(g)
	if e != nil || len(p.Core.Fills) != 2 || p.Core.Fills[0].MakerOrderID != r1.ID || p.Core.Fills[0].QtyRaw != 3 || p.Core.Fills[1].MakerOrderID != r2.ID || p.Core.Fills[1].QtyRaw != 2 || p.Core.Remainder != nil {
		t.Fatal("FIFO plan", e)
	}
	d, _ := OwnerModeIntentDigestV3(i)
	expected := `{"version":3,"planRef":"fresh-plan","intentSha256":"` + d + `","effectId":"effect-one","kind":"execute","symbol":"` + i.Symbol + `","releaseRef":"` + i.ReleaseRef + `","releaseEpoch":9,"writerGeneration":7,"orderId":"` + i.OrderID + `","ownerId":"` + i.OwnerID + `","makerOrderId":"` + r1.ID + `","makerOwnerId":"` + r1.Account + `","makerVersion":2,"tradeId":"trade-one","evidenceId":"evidence-one","qtyRaw":3,"priceRaw":99}`
	if p.Core.Fills[0].Effect.CommandSHA256 != ownerModeDigestV3([]byte(expected)) {
		t.Fatal("native canonical command mismatch")
	}
	repeat, e := submit(g)
	if e != nil || !bytes.Equal(p.Raw, repeat.Raw) {
		t.Fatal("nondeterministic plan")
	}
	reversed := g
	reversed.Fills = []NativePlanFillAllocationV1{g.Fills[1], g.Fills[0]}
	if _, e = submit(reversed); e == nil {
		t.Fatal("reordered allocation")
	}
	stale := g
	stale.Intent.CustodyVersion--
	if _, e = submit(stale); e == nil {
		t.Fatal("stale owner head")
	}
	crossed := g
	crossed.Intent.PostOnly = true
	crossed.Intent.TimeInForce = "GTC"
	crossed.ReserveEffectID = ""
	crossed.Fills = []NativePlanFillAllocationV1{}
	p, e = submit(crossed)
	if e != nil || p.Core.RefusalReason != "POST_ONLY_CROSS" || p.Core.Reserve != nil {
		t.Fatal("post-only cross", e)
	}
	fok := g
	fok.Intent.TimeInForce = "FOK"
	fok.Intent.QtyRaw = 8
	fok.ReserveEffectID = ""
	fok.Fills = []NativePlanFillAllocationV1{}
	p, e = submit(fok)
	if e != nil || p.Core.RefusalReason != "FOK_UNFILLABLE" || p.Core.MatchableQtyRaw != 7 {
		t.Fatal("FOK original refusal", e)
	}
	ioc := g
	ioc.Intent.QtyRaw = 8
	ioc.RemainderEffectID = "terminal-remainder"
	p, e = submit(ioc)
	if e != nil || p.Core.MatchableQtyRaw != 7 || p.Core.Remainder == nil {
		t.Fatal("IOC remainder identity", e)
	}
	missing := ioc
	missing.RemainderEffectID = ""
	if _, e = submit(missing); e == nil {
		t.Fatal("manufactured remainder")
	}
	wrong := g
	wrong.Intent.OwnerID = "new-owner"
	wrong.Intent.OrderID = OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, wrong.Intent.OwnerID, i.ClientID)
	if _, e = submit(wrong); e == nil {
		t.Fatal("missing owner custody")
	}
	market := g
	market.Intent.OrderType = "MARKET"
	market.Intent.LimitPriceRaw = 0
	market.Intent.MarketWorstPriceRaw = 100
	p, e = submit(market)
	if e != nil || p.Core.MatchableQtyRaw != 5 {
		t.Fatal("bounded market", e)
	}
	v.lots["opposed-owner"] = ownerModeRecoveryLotV3{Account: i.OwnerID, Side: "SHORT"}
	if _, e = submit(g); e == nil {
		t.Fatal("opposed owner opening")
	}
	delete(v.lots, "opposed-owner")
	v.lots["opposed-maker"] = ownerModeRecoveryLotV3{Account: r1.Account, Side: "LONG"}
	if _, e = submit(g); e == nil {
		t.Fatal("opposed maker opening")
	}
	delete(v.lots, "opposed-maker")
	bad := g
	bad.SourceSHA256 = strings.Repeat("a", 64)
	if _, e = submit(bad); e == nil {
		t.Fatal("stale signed source")
	}
}

func TestNativePlanPreparationSeparateBI2XFeeLanes(t *testing.T) {
	for _, version := range []int{4, 5} {
		t.Run(map[int]string{4: "BI2X", 5: "fee"}[version], func(t *testing.T) {
			now := int64(1700000000)
			i := modeFixturePlanV3(t).Intent
			i.PostOnly = true
			i.TimeInForce = "GTC"
			i.QtyRaw = 100000000
			i.LimitPriceRaw = 10000000000
			i.MaxPriceRaw = i.LimitPriceRaw
			i.NotBeforeUnix = now - 5
			i.ExpiresUnix = now + 40
			lane := OwnerFeeLaneV1
			domain := OwnerFeeCheckpointDomainV5
			if version == 4 {
				i.Version = 4
				i.Symbol = "BI2X-BI2XUSD"
				lane = BI2XAtomicCustodyLaneV1
				domain = BI2XAtomicCheckpointDomainV1
			}
			i.OrderID = OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
			cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
			prepKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
			markKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
			pin := NativePlanPrestatePinV1{Version: version, Lane: lane, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: "writer", WriterGeneration: 7, CheckpointRef: "fresh-checkpoint", SourceSequence: 1, BookSequence: 1, LeaseSHA256: modeFixtureHashV3("d"), CheckpointSignerRef: "cp", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: now + 10}
			b := map[string]any{"version": version, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "bookSequence": 1, "orders": []any{}}
			src := map[string]any{"version": version, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "writerId": pin.WriterID, "writerGeneration": 7, "sourceSequence": 1, "bookSequence": 1, "custody": []ownerModeRecoveryCustodyV3{{i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}}
			terms := NativePlanPreparationTermsV1{}
			if version == 4 {
				b["custodyLane"], src["custodyLane"] = lane, lane
			} else {
				b["lane"], src["lane"] = lane, lane
				src["feePostings"] = []any{}
				sample := OwnerModePlanV3{Intent: i}
				ft := feeTermsFixtureV1(sample, i.OwnerID, i.PolicyRef, i.PolicySHA256)
				ft.ObservedUnix = now - 5
				ft.ExpiresUnix = now + 40
				var e error
				terms.Taker, e = EncodeOwnerFeeTermsV1(ft)
				if e != nil {
					t.Fatal(e)
				}
				rec := []ownerFeeImageRecipientV5{}
				for _, r := range []OwnerFeeRecipientV1{*ft.Referral, ft.Treasury} {
					rec = append(rec, ownerFeeImageRecipientV5{Symbol: i.Symbol, RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256, CreditedRaw: "0", Version: r.CustodyVersion, CustodySHA256: r.CustodySHA256})
				}
				src["feeRecipients"] = rec
			}
			bRaw := feeRecoveryTestRawV5(t, b)
			pin.BookSHA256 = ownerModeDigestV3(bRaw)
			src["bookSha256"] = pin.BookSHA256
			sRaw := feeRecoveryTestRawV5(t, src)
			pin.SourceSHA256 = ownerModeDigestV3(sRaw)
			read := nativePlanPrestateReadV1{Version: version, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 1, BookSequence: 1, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(sRaw), BookBytes: base64.StdEncoding.EncodeToString(bRaw)}
			checkpoint := NativePlanCheckpointV1{Version: version, CheckpointRef: pin.CheckpointRef, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 1, BookSequence: 1, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, ObservedUnix: now - 2, ExpiresUnix: now + 5}
			if version == 4 {
				read.CustodyLane, checkpoint.CustodyLane = lane, lane
			} else {
				read.Lane, checkpoint.Lane = lane, lane
			}
			cp := feeRecoveryTestRawV5(t, checkpoint)
			v, e := VerifyNativePlanPrestateV1(pin, feeRecoveryTestRawV5(t, read), cp, ed25519.Sign(cpKey, append([]byte(domain), cp...)), now)
			if e != nil {
				t.Fatal(e)
			}
			other := pin
			other.Version = 3
			other.Lane = NativeStockPlanLaneV1
			if _, e = VerifyNativePlanPrestateV1(other, feeRecoveryTestRawV5(t, read), cp, ed25519.Sign(cpKey, append([]byte(domain), cp...)), now); e == nil {
				t.Fatal("wrong lane accepted")
			}
			g := NativePlanPreparationV1{Version: 1, Lane: lane, GrantRef: "grant", SignerRef: "prep", Intent: i, PlanRef: "plan", ApprovalRef: "approval", ApprovalSHA256: modeFixtureHashV3("f"), WriterID: pin.WriterID, WriterGeneration: 7, CheckpointRef: pin.CheckpointRef, SourceSequence: 1, BookSequence: 1, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "reserve", Fills: []NativePlanFillAllocationV1{}, ObservedUnix: now, ExpiresUnix: now + 2}
			var mark *NativePlanPreparationMarkV1
			if version == 4 {
				g.IntentSHA256, e = BI2XAtomicIntentDigestV1(i)
				if e != nil {
					t.Fatal(e)
				}
				m := BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: lane, Symbol: i.Symbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X", HostRef: "native-host", ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, WriterID: pin.WriterID, WriterGeneration: 7, CheckpointRef: pin.CheckpointRef, SourceSequence: 1, BookSequence: 1, SourceHeadSHA256: pin.SourceSHA256, BookHeadSHA256: pin.BookSHA256, PriceRaw: 10000000000, OriginalTimestampMillis: now*1000 - 100, ReadAtMillis: now * 1000, ExpiresMillis: now*1000 + 3000, RawFrameSHA256: modeFixtureHashV3("a"), ReaderPolicySHA256: modeFixtureHashV3("b"), ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: now*1000 - 1000, ReaderLeaseEndMillis: now*1000 + 10000, MarkSignerRef: "mark"}
				raw, e := BI2XAtomicMarkSignBytesV1(m)
				if e != nil {
					t.Fatal(e)
				}
				g.MarkSHA256 = ownerModeDigestV3(raw)
				mark = &NativePlanPreparationMarkV1{Mark: m, Signature: ed25519.Sign(markKey, raw), MarkSignerRef: m.MarkSignerRef, HostRef: m.HostRef, ReaderPolicySHA256: m.ReaderPolicySHA256, MarkSigner: markKey.Public().(ed25519.PublicKey), Observation: BI2XStandingObservationV1{HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, ReaderPolicySHA256: m.ReaderPolicySHA256, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: m.ReaderLeaseStartMillis, ReaderLeaseEndMillis: m.ReaderLeaseEndMillis, PriceRaw: m.PriceRaw, SourceTimestampMillis: m.OriginalTimestampMillis, ReadAtMillis: m.ReadAtMillis, RawFrameSHA256: m.RawFrameSHA256}, NowMillis: now*1000 + 10}
			} else {
				g.IntentSHA256, e = OwnerModeIntentDigestV3(i)
				if e != nil {
					t.Fatal(e)
				}
				g.TakerFeeTermsSHA256 = ownerModeDigestV3(terms.Taker)
			}
			submit := func(m *NativePlanPreparationMarkV1) (NativePlanPreparedV1, error) {
				raw := feeRecoveryTestRawV5(t, g)
				return PrepareNativeOwnerModeV1(v, NativePlanPreparationPinV1{SignerRef: g.SignerRef, GrantRef: g.GrantRef, IntentSHA256: g.IntentSHA256, Signer: prepKey.Public().(ed25519.PublicKey)}, raw, ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), raw...)), terms, m, now)
			}
			p, e := submit(mark)
			if e != nil || p.Core.Reserve == nil {
				t.Fatal("separate plan", e)
			}
			if version == 4 {
				if _, e := DecodeBI2XAtomicPlanV1(p.Raw); e != nil {
					t.Fatal(e)
				}
				// Exact immutable attempt proof; all native facts and signatures
				// below are synthetic inputs, not issuance or a native send.
				roleKey := func(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)) }
				ownerKey, policyKey, recoveryKey, issuerKey := roleKey(71), roleKey(72), roleKey(73), roleKey(74)
				asPin := func(ref string, key ed25519.PrivateKey) OwnerFeeSignerPinV1 {
					return OwnerFeeSignerPinV1{Ref: ref, Key: key.Public().(ed25519.PublicKey)}
				}
				m := mark.Mark
				claims := feeRecoveryTestRawV5(t, bi2xV4TransportReaderClaims{Version: 1, Role: "BI2X_MARK_READER", HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, PolicySHA256: m.ReaderPolicySHA256, Generation: m.ReaderLeaseGeneration, NotBeforeUnixMS: m.ReaderLeaseStartMillis, ExpiresUnixMS: m.ReaderLeaseEndMillis, Status: "active"})
				leaseFor := func(k ed25519.PrivateKey) []byte {
					return append(feeRecoveryTestRawV5(t, bi2xV4TransportReaderEnvelope{claims, ed25519.Sign(k, append([]byte("BITDX_BI2X_STANDING_MARK_LEASE_V1\n"), claims...))}), '\n')
				}
				req := AtomicBI2XV4OpenRequest{Symbol: i.Symbol, Plan: p.Raw, OwnerSignature: ed25519.Sign(ownerKey, append([]byte(BI2XAtomicOwnerDomainV1), p.Raw...)), PolicySignature: ed25519.Sign(policyKey, append([]byte(BI2XAtomicPolicyDomainV1), p.Raw...)), CheckpointManifest: cp, CheckpointSignature: ed25519.Sign(cpKey, append([]byte(domain), cp...)), Makers: []AtomicBI2XV4MakerSignature{}, ReaderLeaseBytes: leaseFor(issuerKey)}
				pp := BI2XZeroAttemptPinsV4{Prestate: pin, Preparation: asPin(g.SignerRef, prepKey), Policy: asPin("final-policy", policyKey), Recovery: asPin("original-recovery", recoveryKey), Mark: asPin(m.MarkSignerRef, markKey), ReaderIssuer: asPin("standing-issuer", issuerKey), Owners: map[string]OwnerFeeSignerPinV1{i.OwnerID: asPin("actual-owner", ownerKey)}, PreparationGrantRef: g.GrantRef, PreparationIntentSHA256: g.IntentSHA256, MarkHostRef: m.HostRef, ReaderPolicySHA256: m.ReaderPolicySHA256}
				gRaw := feeRecoveryTestRawV5(t, g)
				readRaw := feeRecoveryTestRawV5(t, read)
				auth := time.UnixMilli(mark.NowMillis)
				pinsSHA, pinsOK := BI2XZeroAttemptPinsDigestV4(pp)
				if !pinsOK {
					t.Fatal("independent exact original pins")
				}
				proof := BI2XZeroAttemptProofV4{pinsSHA, BI2XZeroAttemptPartitionV4, auth.UnixMilli(), feeRecoveryTestRawV5(t, req), gRaw, ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), gRaw...)), readRaw, bytes.Clone(readRaw), mark.Observation}
				fv, e := VerifyFreshBI2XZeroAttemptV4(proof, pp, auth)
				original, d, valid := fv.OriginalPlan()
				hash, proofOK := fv.ProofSHA256()
				if e != nil || !valid || !proofOK || !bytes.Equal(original, p.Raw) || d != ownerModeDigestV3(p.Raw) {
					t.Fatal("actual exact V4 durable payload", e)
				}
				// A historical retained proof never becomes fresh after the signed
				// horizon. Independently pinned original digest includes auth time.
				if _, e = VerifyFreshBI2XZeroAttemptV4(proof, pp, auth.Add(4*time.Second)); e == nil {
					t.Fatal("expired original reused for fresh attempt")
				}
				historical, e := VerifyRetainedBI2XZeroAttemptV4(proof, pp, hash)
				_, _, valid = historical.OriginalPlan()
				if e != nil || !valid {
					t.Fatal("retained exact original proof unreadable", e)
				}
				changedPins := pp
				changedPins.Recovery = asPin("other-independent-original-recovery", roleKey(75))
				if _, e = VerifyRetainedBI2XZeroAttemptV4(proof, changedPins, hash); e == nil {
					t.Fatal("substituted historical recovery signer")
				}
				alteredTime := proof
				alteredTime.AuthenticationMillis++
				if _, e = VerifyRetainedBI2XZeroAttemptV4(alteredTime, pp, hash); e == nil {
					t.Fatal("historical auth time changed")
				}
				bad := proof
				bad.SecondPrestate = append(bytes.Clone(bad.SecondPrestate), ' ')
				if _, e = VerifyFreshBI2XZeroAttemptV4(bad, pp, auth); e == nil {
					t.Fatal("mismatched independent prestate reads")
				}
				bad = proof
				bad.Partition = "BI2X_ONLY"
				if _, e = VerifyFreshBI2XZeroAttemptV4(bad, pp, auth); e == nil {
					t.Fatal("wrong attempt partition")
				}
				bad = proof
				wrongReq := req
				wrongReq.ReaderLeaseBytes = leaseFor(recoveryKey)
				bad.Request = feeRecoveryTestRawV5(t, wrongReq)
				if _, e = VerifyFreshBI2XZeroAttemptV4(bad, pp, auth); e == nil {
					t.Fatal("wrong standing issuer proof")
				}
				bad = proof
				wrongReq = req
				wrongReq.OwnerSignature = ed25519.Sign(policyKey, append([]byte(BI2XAtomicOwnerDomainV1), p.Raw...))
				bad.Request = feeRecoveryTestRawV5(t, wrongReq)
				if _, e = VerifyFreshBI2XZeroAttemptV4(bad, pp, auth); e == nil {
					t.Fatal("wrong final owner proof")
				}
				alias := pp
				alias.ReaderIssuer = alias.Recovery
				if _, e = VerifyFreshBI2XZeroAttemptV4(proof, alias, auth); e == nil {
					t.Fatal("issuer and recovery roles share key")
				}

				mark.Signature[0] ^= 1
				if _, e := submit(mark); e == nil {
					t.Fatal("invalid signed mark")
				}
				mark.Signature[0] ^= 1
				mark.Observation.PriceRaw++
				if _, e := submit(mark); e == nil {
					t.Fatal("different original observation")
				}
			} else {
				f, e := DecodeOwnerFeePlanV1(p.Raw)
				if e != nil || f.OpeningFeeReserveRaw != 45000 {
					t.Fatal("fee reserve", e)
				}
				for k, r := range v.feeRecipients {
					r.Version++
					v.feeRecipients[k] = r
					break
				}
				if _, e := submit(nil); e == nil {
					t.Fatal("stale recipient head")
				}
				// Actual fresh signed native source may contain advanced posting heads.
				// Original fee terms are retained, not rerated; only explicit current
				// recipient proposal encoding accepts this state.
				currentRows := append([]ownerFeeImageRecipientV5(nil), src["feeRecipients"].([]ownerFeeImageRecipientV5)...)
				for j := range currentRows {
					currentRows[j].Version += 4
					currentRows[j].CustodySHA256 = feeReceiptFixtureDigestV1("new actual recipient " + currentRows[j].RecipientID)
					currentRows[j].CreditedRaw = "700"
				}
				src["feeRecipients"] = currentRows
				signedSource := feeRecoveryTestRawV5(t, src)
				pin.SourceSHA256 = ownerModeDigestV3(signedSource)
				read.SourceSHA256 = pin.SourceSHA256
				read.SourceBytes = base64.StdEncoding.EncodeToString(signedSource)
				checkpoint.SourceSHA256 = pin.SourceSHA256
				cp = feeRecoveryTestRawV5(t, checkpoint)
				fresh, e := VerifyNativePlanPrestateV1(pin, feeRecoveryTestRawV5(t, read), cp, ed25519.Sign(cpKey, append([]byte(domain), cp...)), now)
				if e != nil {
					t.Fatal("fresh advanced source", e)
				}
				g.SourceSHA256 = pin.SourceSHA256
				grant := feeRecoveryTestRawV5(t, g)
				gsig := ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), grant...))
				gp := NativePlanPreparationPinV1{SignerRef: g.SignerRef, GrantRef: g.GrantRef, IntentSHA256: g.IntentSHA256, Signer: prepKey.Public().(ed25519.PublicKey)}
				if _, e := PrepareNativeOwnerModeV1(fresh, gp, grant, gsig, terms, nil, now); e == nil {
					t.Fatal("legacy quietly accepted advanced recipient head")
				}
				newPlan, e := PrepareNativeOwnerFeeCurrentRecipientV1(fresh, gp, grant, gsig, terms, now)
				if e != nil {
					t.Fatal("explicit current unsigned proposal", e)
				}
				decoded, e := decodeOwnerFeePlanRecipientModeV1(newPlan.Raw, true)
				if e != nil || !bytes.Equal(decoded.TakerTerms, terms.Taker) || decoded.OpeningFeeReserveRaw != 45000 {
					t.Fatal("original fee terms or amount changed")
				}
				proofKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{18}, 32))
				signer := OwnerFeeSignerPinV1{Ref: "current-recipient", Key: proofKey.Public().(ed25519.PublicKey)}
				proof := OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: OwnerFeeLaneV1, SignerRef: signer.Ref, OuterPlanSHA256: ownerModeDigestV3(newPlan.Raw), InnerPlanSHA256: decoded.InnerPlanSHA256, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration, LeaseSHA256: g.LeaseSHA256, CheckpointRef: g.CheckpointRef, SourceSequence: g.SourceSequence, BookSequence: g.BookSequence, SourceSHA256: g.SourceSHA256, BookSHA256: g.BookSHA256, ObservedUnix: now, ExpiresUnix: g.ExpiresUnix}
				for _, r := range currentRows {
					proof.Recipients = append(proof.Recipients, OwnerFeeCurrentRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256, CustodyVersion: r.Version, CustodySHA256: r.CustodySHA256, CreditedRaw: r.CreditedRaw, TermsSHA256s: []string{g.TakerFeeTermsSHA256}})
				}
				sort.Slice(proof.Recipients, func(a, b int) bool { return proof.Recipients[a].RecipientID < proof.Recipients[b].RecipientID })
				pr, e := EncodeOwnerFeeCurrentRecipientProofV1(proof)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = VerifyOwnerFeeCurrentRecipientsAgainstPrestateV1(fresh, newPlan.Raw, pr, ed25519.Sign(proofKey, append([]byte(OwnerFeeCurrentRecipientDomainV1), pr...)), signer, now); e != nil {
					t.Fatal("actual signed current posting heads rejected", e)
				}
				proof.Recipients[0].CreditedRaw = "701"
				pr, e = EncodeOwnerFeeCurrentRecipientProofV1(proof)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = VerifyOwnerFeeCurrentRecipientsAgainstPrestateV1(fresh, newPlan.Raw, pr, ed25519.Sign(proofKey, append([]byte(OwnerFeeCurrentRecipientDomainV1), pr...)), signer, now); e == nil {
					t.Fatal("signed but wrong actual current credited head accepted")
				}
				// Actual cumulative fee source includes a prior exit close/posting.
				oldOuter, oldReceipt, oldPost := modeFixtureHashV3("2"), modeFixtureHashV3("3"), modeFixtureHashV3("4")
				rr := currentRows[0]
				src["effects"] = []ownerFeeImageEffectV5{{EffectID: "exit-historical", Kind: "exit-close", OuterPlanSHA256: oldOuter, ReceiptSHA256: oldReceipt}}
				src["outcomes"] = []ownerFeeImageOutcomeV5{{oldOuter, oldReceipt}}
				src["outbox"] = []ownerFeeImageEventV5{{oldOuter, modeFixtureHashV3("5")}}
				src["feePostings"] = []ownerFeeImagePostingV5{{EffectID: "exit-historical", Role: "MAKER", Kind: "TREASURY", RecipientID: rr.RecipientID, CustodyRef: rr.CustodyRef, CreditRaw: 1, VersionAfter: rr.Version, OuterPlanSHA256: oldOuter, PostingSHA256: oldPost}}
				signedSource = feeRecoveryTestRawV5(t, src)
				pin.SourceSHA256 = ownerModeDigestV3(signedSource)
				read.SourceSHA256 = pin.SourceSHA256
				read.SourceBytes = base64.StdEncoding.EncodeToString(signedSource)
				checkpoint.SourceSHA256 = pin.SourceSHA256
				cp = feeRecoveryTestRawV5(t, checkpoint)
				cps := ed25519.Sign(cpKey, append([]byte(domain), cp...))
				g.SourceSHA256 = pin.SourceSHA256
				grant = feeRecoveryTestRawV5(t, g)
				gsig = ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), grant...))
				if _, e = VerifyNativePlanPrestateV1(pin, feeRecoveryTestRawV5(t, read), cp, cps, now); e == nil {
					t.Fatal("old current parser accepted exit source")
				}
				cumulative, e := VerifyNativeFeeCumulativePrestateV1(pin, feeRecoveryTestRawV5(t, read), cp, cps, now)
				if e != nil {
					t.Fatal("explicit fee cumulative current source", e)
				}
				if _, e = PrepareNativeOwnerFeeCurrentRecipientV1(cumulative, gp, grant, gsig, terms, now); e == nil {
					t.Fatal("implicit old proposal widened")
				}
				newer, e := PrepareNativeOwnerFeeCumulativeV1(cumulative, gp, grant, gsig, terms, now)
				if e != nil {
					t.Fatal("new cumulative next opening", e)
				}
				newerOuter, e := decodeOwnerFeePlanRecipientModeV1(newer.Raw, true)
				if e != nil || !bytes.Equal(newerOuter.TakerTerms, terms.Taker) || newerOuter.OpeningFeeReserveRaw != 45000 {
					t.Fatal("immutable economic terms drift")
				}
				proof.Recipients[0].CreditedRaw = "700"
				proof.OuterPlanSHA256 = ownerModeDigestV3(newer.Raw)
				proof.InnerPlanSHA256 = newerOuter.InnerPlanSHA256
				proof.SourceSHA256 = g.SourceSHA256
				pr, e = EncodeOwnerFeeCurrentRecipientProofV1(proof)
				if e != nil {
					t.Fatal(e)
				}
				ps := ed25519.Sign(proofKey, append([]byte(OwnerFeeCurrentRecipientDomainV1), pr...))
				if _, e = VerifyOwnerFeeRecipientsAgainstCumulativePrestateV1(cumulative, newer.Raw, pr, ps, signer, now); e != nil {
					t.Fatal("current actual recipient heads", e)
				}
				if _, e = VerifyOwnerFeeCurrentRecipientsAgainstPrestateV1(cumulative, newer.Raw, pr, ps, signer, now); e == nil {
					t.Fatal("old proof path widened")
				}
				g.ReserveEffectID = "exit-historical"
				grant = feeRecoveryTestRawV5(t, g)
				gsig = ed25519.Sign(prepKey, append([]byte(NativePlanPreparationDomainV1), grant...))
				if _, e = PrepareNativeOwnerFeeCumulativeV1(cumulative, gp, grant, gsig, terms, now); e == nil {
					t.Fatal("already consumed exit effect reused")
				}

			}
		})
	}
}
