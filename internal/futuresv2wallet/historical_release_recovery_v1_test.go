package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestHistoricalReleaseRecoveryExactOriginalAndCurrentV1(t *testing.T) {
	for _, lane := range []string{NativeStockPlanLaneV1, BI2XAtomicCustodyLaneV1, OwnerFeeLaneV1} {
		t.Run(lane, func(t *testing.T) {
			d := func(s string) string { return ownerModeDigestV3([]byte(s)) }
			p := HistoricalReleasePlanV1{Version: 1, Lane: lane, ActionRef: "hist-action", EffectID: "hist-effect", ReleaseRef: "old-release", ReleaseEpoch: 4, Symbol: "BTC-BI2XUSD", OwnerID: "owner-a", ClientID: "client-a", OrderVersion: 8, OriginalPlanSHA256: d("old plan"), OriginalReserveReceiptSHA256: d("old reserve"), OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d("original terms"), RemainingQtyRaw: 3000000, RiskRaw: 300, PositionFeeRaw: 51, Asset: "BI2XUSD", CustodyRef: "original-custody", CustodyVersion: 6, CustodySHA256: d("current custody"), TotalRaw: "1000", HeldRaw: "468", OriginalWriterID: "old-writer", OriginalWriterGeneration: 10, SourceSequence: 22, BookSequence: 21, SourceSHA256: d("old physical source"), BookSHA256: d("current book"), ReleaseAuthorityRef: "original-release-only", ReleaseAuthoritySHA256: d("new independent release only"), CancelWriterID: "original-cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: d("original cancel lease"), CheckpointRef: "old-cancel-checkpoint", ObservedUnix: 100, ExpiresUnix: 110}
			version := 3
			if lane == BI2XAtomicCustodyLaneV1 {
				p.Symbol = bi2xAtomicSymbol
				version = 4
			}
			if lane == OwnerFeeLaneV1 {
				p.OpeningFeeRaw = 17
				p.OriginalFeeTermsSHA256 = d("original fee escrow")
				version = 5
			}
			p.OrderID = OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID)
			plan, e := EncodeHistoricalReleasePlanV1(p)
			if e != nil {
				t.Fatal(e)
			}
			okey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
			rkey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
			ckey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
			recKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
			originalPin := HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner-sign", ReleaseSignerRef: "release-sign", CheckpointSignerRef: "checkpoint-sign", Owner: okey.Public().(ed25519.PublicKey), Release: rkey.Public().(ed25519.PublicKey), Checkpoint: ckey.Public().(ed25519.PublicKey), Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, WriterGeneration: p.CancelWriterGeneration, LatestExpiryUnix: 111}
			sign := func(k ed25519.PrivateKey, role string) []byte {
				return ed25519.Sign(k, append([]byte(HistoricalReleaseDomainV1+role+"\n"), plan...))
			}
			proof := HistoricalReleaseProofV1{sign(okey, "owner"), sign(rkey, "release"), sign(ckey, "checkpoint")}
			held, e := p.ReleasedHeld()
			if e != nil {
				t.Fatal(e)
			}
			receipt := HistoricalReleaseReceiptV1{Version: 1, Lane: lane, PlanSHA256: d(string(plan)), ActionRef: p.ActionRef, EffectID: p.EffectID, OrderID: p.OrderID, OwnerID: p.OwnerID, OrderVersionBefore: p.OrderVersion, OrderVersionAfter: p.OrderVersion + 1, CustodyVersionBefore: p.CustodyVersion, CustodyVersionAfter: p.CustodyVersion + 1, CustodySHA256Before: p.CustodySHA256, CustodySHA256After: d("native after"), TotalBeforeRaw: p.TotalRaw, TotalAfterRaw: p.TotalRaw, HeldBeforeRaw: p.HeldRaw, HeldAfterRaw: held, CanceledQtyRaw: p.RemainingQtyRaw, RiskReleasedRaw: p.RiskRaw, PositionFeeReleasedRaw: p.PositionFeeRaw, OpeningFeeReleasedRaw: p.OpeningFeeRaw, Status: "CANCELED"}
			survivor := OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, "other-owner", "other-client"), Account: "other-owner", ClientID: "other-client", Side: "SHORT", PriceRaw: 100, MaxPriceRaw: 101, QtyRaw: 3, RemainingRaw: 3, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 1, Version: 1, PolicyRef: "other-policy", PolicySHA256: d("other policy"), CustodyRef: "other-custody", CustodyVersion: 1, CustodySHA256: d("other custody")}
			book := map[string]any{"version": version, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": p.BookSequence + 1, "orders": []any{survivor}}
			if version == 4 {
				book["custodyLane"] = lane
			}
			if version == 5 {
				book["lane"] = lane
				survivor.HeldRaw = json.Number("2")
				book["orders"] = []any{OwnerFeeRecoveryBookRowV5{OwnerModeRecoveryBookRowV3: survivor, HeldOpeningFeeRaw: 1, OpeningFeeTermsSHA256: d("other original fee")}}
			}
			custody := []ownerModeRecoveryCustodyV3{{p.OwnerID, p.CustodyRef, p.CustodyVersion + 1, receipt.CustodySHA256After}, {survivor.Account, survivor.CustodyRef, survivor.CustodyVersion, survivor.CustodySHA256}}
			lot := map[string]any{"id": "prior-trade:LONG", "account": p.OwnerID, "side": "LONG", "qtyRaw": 1, "entryPriceRaw": 100, "entryNotionalRaw": 1, "riskRaw": 1, "feeRaw": 0, "version": 1, "originOrderId": p.OrderID}
			cumulative := false
			build := func(historical bool, missingEvent bool) (HistoricalReleaseRecoveryPinV1, []byte, []byte, []byte) {
				b := feeRecoveryTestRawV5(t, book)
				bh := d(string(b))
				original := feeRecoveryTestRawV5(t, receipt)
				rh := d(string(original))
				ph := d(string(plan))
				src := map[string]any{"version": version, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "writerId": p.OriginalWriterID, "writerGeneration": p.OriginalWriterGeneration, "sourceSequence": p.SourceSequence + 1, "bookSequence": p.BookSequence + 1, "bookSha256": bh, "custody": custody, "positions": []any{lot}}
				if version == 4 {
					src["custodyLane"] = lane
				}
				if version == 5 {
					src["lane"] = lane
					src["feeRecipients"] = []any{}
					src["feePostings"] = []any{}
					src["effects"] = []ownerFeeImageEffectV5{{EffectID: "reserve-original", Kind: "reserve", OuterPlanSHA256: p.OriginalPlanSHA256, ReceiptSHA256: p.OriginalReserveReceiptSHA256}, {EffectID: p.EffectID, Kind: "cancel", OuterPlanSHA256: ph, ReceiptSHA256: rh}}
					src["outcomes"] = []ownerFeeImageOutcomeV5{{p.OriginalPlanSHA256, d("old outcome")}, {ph, rh}}
					events := []ownerFeeImageEventV5{{p.OriginalPlanSHA256, d("old event")}}
					if !missingEvent {
						events = append(events, ownerFeeImageEventV5{ph, d("cancel event")})
					}
					src["outbox"] = events
				} else {
					src["effects"] = []ownerModeRecoveryEffectV3{{"reserve-original", p.OriginalPlanSHA256, p.OriginalReserveReceiptSHA256}, {p.EffectID, ph, rh}}
					src["outcomes"] = []ownerModeRecoveryOutcomeV3{{p.OriginalPlanSHA256, d("old outcome")}, {ph, rh}}
					events := []ownerModeRecoveryEventV3{{p.OriginalPlanSHA256, d("old event")}}
					if !missingEvent {
						events = append(events, ownerModeRecoveryEventV3{ph, d("cancel event")})
					}
					src["outbox"] = events
				}
				if cumulative {
					q, r := d("prior fee exit plan"), d("prior fee exit receipt")
					head := ownerFeeImageRecipientV5{Symbol: p.Symbol, RecipientID: "prior-fee", CustodyRef: "fee-recipient-custody", ApprovalRef: "fee-recipient-approval", ApprovalSHA256: d("prior fee approval"), CreditedRaw: "100", Version: 2, CustodySHA256: d("actual recipient head")}
					src["feeRecipients"] = []ownerFeeImageRecipientV5{head}
					src["feePostings"] = []ownerFeeImagePostingV5{{EffectID: "exit-prior", Role: "MAKER", Kind: "TREASURY", RecipientID: head.RecipientID, CustodyRef: head.CustodyRef, CreditRaw: 1, VersionAfter: 2, OuterPlanSHA256: q, PostingSHA256: d("prior fee posting")}}
					src["effects"] = append(src["effects"].([]ownerFeeImageEffectV5), ownerFeeImageEffectV5{EffectID: "exit-prior", Kind: "exit-close", OuterPlanSHA256: q, ReceiptSHA256: r})
					src["outcomes"] = append(src["outcomes"].([]ownerFeeImageOutcomeV5), ownerFeeImageOutcomeV5{q, r})
					src["outbox"] = append(src["outbox"].([]ownerFeeImageEventV5), ownerFeeImageEventV5{q, d("prior exit event")})
				}
				source := feeRecoveryTestRawV5(t, src)
				sh := d(string(source))
				pin := HistoricalReleaseRecoveryPinV1{Lane: p.Lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, OwnerID: p.OwnerID, OrderID: p.OrderID, ActionRef: p.ActionRef, AuthorityRef: "new-release-only", CancelWriterID: "new-cancel-writer", CancelWriterGeneration: p.CancelWriterGeneration + 1, CancelLeaseSHA256: d("new cancel lease"), CurrentCheckpointRef: "new-post-checkpoint", CurrentSourceSequence: p.SourceSequence + 1, CurrentBookSequence: p.BookSequence + 1, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, RecoverySignerRef: "independent-recovery", CurrentCheckpointSignerRef: "new-checkpoint-signer", CurrentCheckpointSignerSHA256: d("new checkpoint key"), CurrentReleaseSignerRef: "new-release-signer", CurrentReleaseSignerSHA256: d("new release key"), RecoverySigner: recKey.Public().(ed25519.PublicKey), ExpiresUnix: 140}
				if historical {
					pin.CurrentSourceSequence++
					pin.CurrentSourceSHA256 = d("later source")
				}
				r := historicalReleaseReadV1{Version: 1, Lane: p.Lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, AuthorityRef: pin.AuthorityRef, CancelWriterID: pin.CancelWriterID, CancelWriterGeneration: pin.CancelWriterGeneration, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: ph, ReceiptSHA256: rh, ReceiptBytes: base64.StdEncoding.EncodeToString(original), PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256, PostSourceSequence: p.SourceSequence + 1, PostBookSequence: p.BookSequence + 1, PostSourceSHA256: sh, PostBookSHA256: bh, PostSourceBytes: base64.StdEncoding.EncodeToString(source), PostBookBytes: base64.StdEncoding.EncodeToString(b), CurrentSourceSequence: pin.CurrentSourceSequence, CurrentBookSequence: pin.CurrentBookSequence, CurrentSourceSHA256: pin.CurrentSourceSHA256, CurrentBookSHA256: pin.CurrentBookSHA256}
				raw := feeRecoveryTestRawV5(t, r)
				m := HistoricalReleaseRecoveryManifestV1{Version: 1, Lane: p.Lane, SignerRef: pin.RecoverySignerRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, OwnerID: p.OwnerID, OrderID: p.OrderID, ActionRef: p.ActionRef, EffectID: p.EffectID, OriginalAuthorityRef: p.ReleaseAuthorityRef, OriginalCancelWriterID: p.CancelWriterID, OriginalCancelWriterGeneration: p.CancelWriterGeneration, OriginalWriterID: p.OriginalWriterID, OriginalWriterGeneration: p.OriginalWriterGeneration, AuthorityRef: pin.AuthorityRef, CancelWriterID: pin.CancelWriterID, CancelWriterGeneration: pin.CancelWriterGeneration, CancelLeaseSHA256: pin.CancelLeaseSHA256, CurrentCheckpointRef: pin.CurrentCheckpointRef, PlanSHA256: ph, ReceiptSHA256: rh, ReaderSHA256: d(string(raw)), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: 119, ExpiresUnix: 130}
				signed := feeRecoveryTestRawV5(t, m)
				return pin, raw, signed, ed25519.Sign(recKey, append([]byte(HistoricalReleaseRecoveryDomainV1), signed...))
			}
			verify := func(historical, missingEvent, want bool) {
				t.Helper()
				pin, r, m, sig := build(historical, missingEvent)
				v, e := VerifyHistoricalReleaseRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 120)
				if (e == nil) != want {
					t.Fatalf("historical=%v missingEvent=%v expected=%v err=%v", historical, missingEvent, want, e)
				}
				if want {
					_, rows, ok := v.CurrentReleaseBook()
					if ok == historical || (!historical && (len(rows) != 1 || rows[0].ID != survivor.ID)) {
						t.Fatal("wrong cleanup view")
					}
					original, ok := v.OriginalReceipt()
					if !ok || d(string(original)) != d(string(feeRecoveryTestRawV5(t, receipt))) {
						t.Fatal("exact original receipt")
					}
				}
			}
			verify(false, false, true)
			verify(true, false, true)
			verify(false, true, false)
			receipt.RevenueRaw = 1
			verify(false, false, false)
			receipt.RevenueRaw = 0
			priorHeld := receipt.HeldAfterRaw
			receipt.HeldAfterRaw = "99"
			verify(false, false, false)
			receipt.HeldAfterRaw = priorHeld
			priorCust := custody[0].CustodySHA256
			custody[0].CustodySHA256 = d("wrong custody")
			verify(false, false, false)
			custody[0].CustodySHA256 = priorCust
			pin, r, m, sig := build(false, false)
			pin.CancelLeaseSHA256 = d("wrong current lease")
			if _, e := VerifyHistoricalReleaseRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 120); e == nil {
				t.Fatal("wrong current lease accepted")
			}
			pin, r, m, sig = build(false, false)
			if _, e := VerifyHistoricalReleaseRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 130); e == nil {
				t.Fatal("expired current observation")
			}
			corrupted := proof
			corrupted.OwnerSignature = bytes.Clone(proof.OwnerSignature)
			corrupted.OwnerSignature[0] ^= 1
			if _, e := VerifyHistoricalReleaseRecoveryV1(pin, originalPin, corrupted, plan, r, m, sig, 120); e == nil {
				t.Fatal("bad historical original consent")
			}
			if lane == OwnerFeeLaneV1 {
				cumulative = true
				pin, r, m, sig = build(false, false)
				if _, e := VerifyHistoricalReleaseRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 120); e == nil {
					t.Fatal("old historical fee source widened")
				}
				v, e := VerifyHistoricalReleaseFeeCumulativeRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 120)
				if e != nil {
					t.Fatal("explicit cumulative fee cleanup", e)
				}
				if _, rows, ok := v.CurrentReleaseBook(); !ok || len(rows) != 1 || rows[0].ID != survivor.ID {
					t.Fatal("current fee cleanup")
				}
				pin, r, m, sig = build(true, false)
				v, e = VerifyHistoricalReleaseFeeCumulativeRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 120)
				if e != nil {
					t.Fatal("historical cumulative original", e)
				}
				if _, _, ok := v.CurrentReleaseBook(); ok {
					t.Fatal("old fee cleanup adopted")
				}
			} else {
				if _, e := VerifyHistoricalReleaseFeeCumulativeRecoveryV1(pin, originalPin, proof, plan, r, m, sig, 120); e == nil {
					t.Fatal("cumulative scope not fee-only")
				}
			}
		})
	}
}
