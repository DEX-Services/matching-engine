//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func stockAttemptSyntheticJournalV1(t *testing.T, lane, release, symbol string, epoch int64, head ConditionalProtectionHeadV1) (*StockAttemptJournalV1, StockAttemptJournalPinV1, *NativeAttemptRosterV1) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	h := StockAttemptJournalHeaderV1{Version: 1, Lane: lane, StoreRef: "synthetic-stock-v1", ReleaseRef: release, ReleaseEpoch: epoch, Symbol: symbol}
	raw := recoveryJSONV3(t, h)
	path := filepath.Join(dir, stockAttemptJournalNameV1)
	if e = os.WriteFile(path, append(bytes.Clone(raw), '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	fs := st.Sys().(*syscall.Stat_t)
	pin := StockAttemptJournalPinV1{Directory: dir, StoreRef: h.StoreRef, Lane: lane, ReleaseRef: release, ReleaseEpoch: epoch, Symbol: symbol, HeaderSHA256: ownerModeDigestV3(raw), Device: uint64(fs.Dev), Inode: uint64(fs.Ino)}
	j, e := OpenStockAttemptJournalV1(pin)
	if e != nil {
		t.Fatal(e)
	}
	roster, _ := syntheticNativeAttemptRosterV1(t, lane, NativeAttemptRosterStoreV1{Symbol: symbol, Directory: pin.Directory, StoreRef: pin.StoreRef, HeaderSHA256: pin.HeaderSHA256, Device: pin.Device, Inode: pin.Inode, InitialHead: head})
	if e = j.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	return j, pin, roster
}

func stockAttemptTestCheckpointV1(t *testing.T, p AtomicV3ExitPlan, version int, lane string, key ed25519.PrivateKey, current bool, r OwnerModeRecoveryPinV3, now int64) ([]byte, []byte) {
	t.Helper()
	cp := NativePlanCheckpointV1{Version: version, Lane: lane, CheckpointRef: p.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, ObservedUnix: p.ObservedUnix - 1, ExpiresUnix: p.ExpiresUnix + 5}
	if current {
		cp.CheckpointRef = r.CurrentCheckpointRef
		cp.SourceSequence, cp.BookSequence = r.CurrentSourceSequence, r.CurrentBookSequence
		cp.SourceSHA256, cp.BookSHA256 = r.CurrentSourceSHA256, r.CurrentBookSHA256
		cp.ObservedUnix = now
		cp.ExpiresUnix = now + 30
	}
	raw := recoveryJSONV3(t, cp)
	domain := nativeStockCheckpointDomainV1
	if version == 5 {
		domain = OwnerFeeCheckpointDomainV5
	}
	return raw, ed25519.Sign(key, append([]byte(domain), raw...))
}

// Actual independently signed synthetic pre-decision complete source and
// Book used by the public claim; not an original recovery post-image.
func stockAttemptPreFixtureV1(t *testing.T, p *AtomicV3ExitPlan, mode string) ([]byte, []byte) {
	t.Helper()
	l := p.First
	row := OwnerModeRecoveryBookRowV3{ID: l.OrderID, Account: l.OwnerID, ClientID: "long", Side: l.Side, PriceRaw: 100, MaxPriceRaw: 100, QtyRaw: l.QtyRaw, RemainingRaw: l.QtyRaw, Leverage: 10, HeldRaw: json.Number(strconv.FormatInt(l.RiskRaw+l.FeeRaw, 10)), HeldRiskRaw: l.RiskRaw, HeldFeeRaw: l.FeeRaw, CreatedNS: 1, Version: l.Version, PolicyRef: l.PolicyRef, PolicySHA256: l.PolicySHA256, CustodyRef: l.CustodyRef, CustodyVersion: l.CustodyVersion, CustodySHA256: l.CustodySHA256}
	h := modeFixtureHashV3("a")
	other := OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, "unrelated-owner", "rest"), Account: "unrelated-owner", ClientID: "rest", Side: "SHORT", PriceRaw: 101, MaxPriceRaw: 101, QtyRaw: 2, RemainingRaw: 2, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1, PolicyRef: "unrelated-policy", PolicySHA256: h, CustodyRef: "unrelated-custody", CustodyVersion: 1, CustodySHA256: h}
	bookDoc := map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": p.BookSequence, "orders": recoveryRowsV3(t, row, other)}
	sourceDoc := map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "writerId": p.WriterID, "writerGeneration": p.WriterGeneration, "sourceSequence": p.SourceSequence, "bookSequence": p.BookSequence, "custody": recoveryRowsV3(t, ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256}, ownerModeRecoveryCustodyV3{other.Account, other.CustodyRef, other.CustodyVersion, other.CustodySHA256}), "positions": recoveryRowsV3(t, ownerModeRecoveryLotV3{"old-trade:LONG", l.OwnerID, "LONG", 1, 100, json.Number("1"), 1, 0, 1, l.OrderID}), "effects": recoveryRowsV3(t), "outcomes": recoveryRowsV3(t), "outbox": recoveryRowsV3(t)}
	if mode == "V5_EXIT" {
		row.HeldRaw = json.Number(strconv.FormatInt(l.RiskRaw+l.FeeRaw+1000, 10))
		bookDoc["version"], bookDoc["lane"], bookDoc["orders"] = 5, OwnerFeeLaneV1, recoveryRowsV3(t, OwnerFeeRecoveryBookRowV5{row, 1000, h}, OwnerFeeRecoveryBookRowV5{other, 0, h})
		sourceDoc["version"], sourceDoc["lane"], sourceDoc["feeRecipients"], sourceDoc["feePostings"] = 5, OwnerFeeLaneV1, recoveryRowsV3(t), recoveryRowsV3(t)
	}
	book := recoveryJSONV3(t, bookDoc)
	sourceDoc["bookSha256"] = ownerModeDigestV3(book)
	source := recoveryJSONV3(t, sourceDoc)
	p.BookSHA256, p.SourceSHA256 = ownerModeDigestV3(book), ownerModeDigestV3(source)
	return source, book
}
func stockAttemptVerifiedStatesV1(t *testing.T, p AtomicV3ExitPlan, lane, lease string, signer OwnerFeeSignerPinV1, source, book, cp, sig []byte, now int64) [2]NativePlanVerifiedPrestateV1 {
	t.Helper()
	version := 3
	ll := ""
	if lane == OwnerFeeLaneV1 {
		version = 5
		ll = lane
	}
	pin := NativePlanPrestatePinV1{Version: version, Lane: lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, CheckpointRef: p.CheckpointRef, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, LeaseSHA256: lease, CheckpointSignerRef: signer.Ref, CheckpointSigner: signer.Key, ExpiresUnix: p.ExpiresUnix + 5}
	raw := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: version, Lane: ll, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
	var states [2]NativePlanVerifiedPrestateV1
	for i := range states {
		var e error
		if version == 3 {
			states[i], e = VerifyNativePlanPrestateV1(pin, raw, cp, sig, now)
		} else {
			states[i], e = VerifyNativeFeeCumulativePrestateV1(pin, raw, cp, sig, now)
		}
		if e != nil {
			t.Fatal("actual current source fixture", e)
		}
	}
	return states
}

func stockAttemptNextCancelV1(t *testing.T, previous AtomicV3ExitPlan, scope OwnerModeRecoveryPinV3, reader []byte, mode string, now int64) (AtomicV3ExitPlan, []byte, []byte, int64, string) {
	t.Helper()
	var x struct{ PostBookBytes, PostSourceBytes string }
	if json.Unmarshal(reader, &x) != nil {
		t.Fatal("current post read")
	}
	source, book := mustDecodeRecoveryFixtureV3(x.PostSourceBytes), mustDecodeRecoveryFixtureV3(x.PostBookBytes)
	var image struct{ Orders []json.RawMessage }
	if json.Unmarshal(book, &image) != nil || len(image.Orders) != 1 {
		t.Fatal("current unrelated resting row")
	}
	var row OwnerModeRecoveryBookRowV3
	var opening int64
	var terms string
	if mode == "V5_EXIT" {
		var fee OwnerFeeRecoveryBookRowV5
		if json.Unmarshal(image.Orders[0], &fee) != nil {
			t.Fatal("fee row")
		}
		row = fee.OwnerModeRecoveryBookRowV3
		opening, terms = fee.HeldOpeningFeeRaw, fee.OpeningFeeTermsSHA256
	} else {
		if json.Unmarshal(image.Orders[0], &row) != nil {
			t.Fatal("stock row")
		}
	}
	p := previous
	p.ActionRef, p.EffectID, p.ApprovalRef = "exit-other-next", "exit-other-next-effect", "next-independent-approval"
	p.ApprovalSHA256 = modeFixtureHashV3("7")
	p.CheckpointRef, p.SourceSequence, p.BookSequence = scope.CurrentCheckpointRef, scope.CurrentSourceSequence, scope.CurrentBookSequence
	p.SourceSHA256, p.BookSHA256 = scope.CurrentSourceSHA256, scope.CurrentBookSHA256
	p.ObservedUnix, p.ExpiresUnix = now, now+25
	oldWriter, oldGen := p.WriterID, p.WriterGeneration
	p.WriterID, p.WriterGeneration, p.CheckpointRef = oldWriter+"-next", oldGen+1, "new-current-writer-checkpoint"
	var doc map[string]json.RawMessage
	if json.Unmarshal(source, &doc) != nil {
		t.Fatal("current source rotation")
	}
	doc["writerId"], doc["writerGeneration"] = recoveryJSONV3(t, p.WriterID), recoveryJSONV3(t, p.WriterGeneration)
	source = recoveryJSONV3(t, doc)
	p.SourceSHA256 = ownerModeDigestV3(source)

	p.First = AtomicV3ExitLeg{OwnerID: row.Account, OrderID: row.ID, Side: row.Side, Version: row.Version, QtyRaw: row.RemainingRaw, RiskRaw: row.HeldRiskRaw, FeeRaw: row.HeldFeeRaw, CustodyRef: row.CustodyRef, CustodyVersion: row.CustodyVersion, CustodySHA256: row.CustodySHA256, PolicyRef: row.PolicyRef, PolicySHA256: row.PolicySHA256}
	return p, source, book, opening, terms
}

// Actual OS fsync/lock/reopen and exact public stock V3 and V5 client
// paths. Network is a local synthetic RoundTripper; no process or DB.
func TestStockAttemptDurableRestartOriginalOnlyV1(t *testing.T) {
	for _, mode := range []string{"V3_EXIT", "V5_EXIT"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now().UTC().Unix()
			ck := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{70}, 32))
			okey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, 32))
			pk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{72}, 32))
			signer := func(k ed25519.PrivateKey, ref string) OwnerFeeSignerPinV1 {
				return OwnerFeeSignerPinV1{Ref: ref, Key: k.Public().(ed25519.PublicKey)}
			}
			sign := func(k ed25519.PrivateKey, d string, raw []byte) []byte {
				return ed25519.Sign(k, append([]byte(d), raw...))
			}
			token := strings.Repeat("x", 43)
			leaseSHA := ownerModeDigestV3([]byte(token))
			var plan, reader, manifest, msig, cp, cps, current, currentSig, body []byte
			var p AtomicV3ExitPlan
			var rp OwnerModeRecoveryPinV3
			var recovery ed25519.PrivateKey
			var claim, claimNext func() error
			var submit func() error
			var resolve func() (*StockAttemptResolutionV1, error)
			var setJournal func(*StockAttemptJournalV1)
			var original, preSource, preBook []byte
			prepin := func(p *AtomicV3ExitPlan) { preSource, preBook = stockAttemptPreFixtureV1(t, p, mode) }
			lane := NativeStockPlanLaneV1
			if mode == "V3_EXIT" {
				f := newExitRecoveryFixtureAtV3(t, "CANCEL", now, now+40, prepin)
				plan, recovery = f.plan, f.key
				p, _ = DecodeAtomicV3ExitPlan(plan)
				f.pin.LeaseSHA256, f.pin.CheckpointSignerRef, f.pin.CheckpointSignerSHA256, f.pin.ExpiresUnix = leaseSHA, "stock-checkpoint", ownerModeDigestV3(ck.Public().(ed25519.PublicKey)), now+30
				var tmp []byte
				rp, reader, tmp, _ = f.sealed(t)
				var m AtomicV3ExitRecoveryManifest
				if json.Unmarshal(tmp, &m) != nil {
					t.Fatal("fixture")
				}
				m.ObservedUnix, m.ExpiresUnix = now, now+20
				manifest = recoveryJSONV3(t, m)
				msig = sign(recovery, AtomicV3ExitRecoveryDomain, manifest)
				original = mustDecodeRecoveryFixtureV3(f.r.OutcomeBytes)
			} else {
				lane = OwnerFeeLaneV1
				f := newFeeExitFixtureAtV5(t, "CANCEL", now, now+40, prepin)
				plan, recovery = f.plan, f.key
				outer, _ := DecodeOwnerFeeExitPlanV1(plan)
				p, _ = DecodeAtomicV3ExitPlan(outer.InnerExitPlan)
				f.pin.LeaseSHA256, f.pin.CheckpointSignerRef, f.pin.CheckpointSignerSHA256, f.pin.ExpiresUnix = leaseSHA, "stock-checkpoint", ownerModeDigestV3(ck.Public().(ed25519.PublicKey)), now+30
				pin, r, m, _ := f.seal(t, false)
				rp, reader = pin.OwnerModeRecoveryPinV3, r
				var m2 OwnerFeeExitRecoveryManifestV5
				if json.Unmarshal(m, &m2) != nil {
					t.Fatal("fee fixture")
				}
				m2.ObservedUnix, m2.ExpiresUnix = now, now+20
				manifest = recoveryJSONV3(t, m2)
				msig = sign(recovery, OwnerFeeExitRecoveryDomainV5, manifest)
				original = mustDecodeRecoveryFixtureV3(f.r.ReceiptBytes)
			}
			pins := StockAttemptPinsV1{Owners: map[string]OwnerFeeSignerPinV1{p.First.OwnerID: signer(okey, "stock-owner")}, Policy: signer(pk, "stock-policy"), Checkpoint: signer(ck, rp.CheckpointSignerRef), Recovery: signer(recovery, rp.RecoverySignerRef)}
			head := ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, leaseSHA, p.CheckpointRef, p.SourceSequence, p.BookSequence, p.SourceSHA256, p.BookSHA256}
			j, jp, roster := stockAttemptSyntheticJournalV1(t, lane, p.ReleaseRef, p.Symbol, p.ReleaseEpoch, head)
			defer roster.Close()
			defer j.Close()
			if other, e := OpenStockAttemptJournalV1(jp); e == nil {
				other.Close()
				t.Fatal("duplicate live store owner")
			}
			wrong := jp
			if lane == NativeStockPlanLaneV1 {
				wrong.Lane = OwnerFeeLaneV1
			} else {
				wrong.Lane = NativeStockPlanLaneV1
			}
			if other, e := OpenStockAttemptJournalV1(wrong); e == nil {
				other.Close()
				t.Fatal("cross-mode storage")
			}
			calls, reads := 0, 0
			rt := atomicV3TestRoundTripper(func(req *http.Request) (*http.Response, error) {
				path := req.URL.Path
				if path == AtomicV3ExitPath || path == AtomicFeeV5ExitPath {
					calls++
					b, _ := io.ReadAll(req.Body)
					if !bytes.Equal(b, body) || req.GetBody != nil {
						t.Fatal("exact immutable request")
					}
					if sha, _, ok := j.PendingOriginal(); !ok || sha != ownerModeDigestV3(plan) {
						t.Fatal("actual request before durable pending")
					}
					return nil, errors.New("synthetic lost ACK")
				}
				var response []byte
				switch path {
				case AtomicV3ExitObservationPath:
					response = recoveryJSONV3(t, AtomicV3SignedObservationReply{Reader: reader, Manifest: manifest, Signature: msig})
				case AtomicFeeV5ExitObservationPath:
					response = recoveryJSONV3(t, AtomicFeeV5SignedExitObservationReply{Reader: reader, Manifest: manifest, Signature: msig})
				case AtomicV3ExitOriginalPath, AtomicFeeV5ExitOriginalPath:
					reads++
					response = reader
				default:
					t.Fatal("unexpected path", path)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(response)), ContentLength: int64(len(response))}, nil
			})
			if mode == "V3_EXIT" {
				l, e := NewLease(p.Symbol, p.WriterID, p.WriterGeneration, token)
				if e != nil {
					t.Fatal(e)
				}
				cp, cps = stockAttemptTestCheckpointV1(t, p, 3, "", ck, false, rp, now)
				current, currentSig = stockAttemptTestCheckpointV1(t, p, 3, "", ck, true, rp, now)
				q := AtomicV3ExitRequest{Symbol: p.Symbol, Plan: plan, FirstSignature: sign(okey, "BITDX_FUTURES_V3_EXIT_V1/OWNER\n", plan), PolicySignature: sign(pk, "BITDX_FUTURES_V3_EXIT_V1/POLICY\n", plan), CheckpointManifest: cp, CheckpointSignature: cps}
				body = recoveryJSONV3(t, q)
				c := &AtomicV3Client{journal: j, base: "https://synthetic.invalid", symbol: p.Symbol, writer: p.WriterID, release: p.ReleaseRef, releaseEpoch: p.ReleaseEpoch, checkpointRef: rp.CheckpointSignerRef, recoveryRef: rp.RecoverySignerRef, checkpointKey: pins.Checkpoint.Key, recoveryKey: pins.Recovery.Key, http: &http.Client{Transport: rt}}
				setJournal = func(s *StockAttemptJournalV1) { c.journal = s }
				states := stockAttemptVerifiedStatesV1(t, p, lane, leaseSHA, pins.Checkpoint, preSource, preBook, cp, cps, now)
				if e := c.ClaimStockExit(l, q, pins, [2]NativePlanVerifiedPrestateV1{}); e == nil {
					t.Fatal("no independently verified native current admission")
				}
				claim = func() error { return c.ClaimStockExit(l, q, pins, states) }
				claimNext = func() error {
					next, source, book, _, _ := stockAttemptNextCancelV1(t, p, rp, reader, mode, now)
					raw, e := EncodeAtomicV3ExitPlan(next)
					if e != nil {
						return e
					}
					np := pins
					np.Owners = map[string]OwnerFeeSignerPinV1{next.First.OwnerID: signer(okey, "next-stock-owner")}
					newLease, e := NewLease(next.Symbol, next.WriterID, next.WriterGeneration, strings.Repeat("y", 43))
					if e != nil {
						return e
					}
					nextCP, nextSig := stockAttemptTestCheckpointV1(t, next, 3, "", ck, false, rp, now)
					ns := stockAttemptVerifiedStatesV1(t, next, lane, ownerModeDigestV3([]byte(newLease.token)), np.Checkpoint, source, book, nextCP, nextSig, now)
					q2 := AtomicV3ExitRequest{Symbol: next.Symbol, Plan: raw, FirstSignature: sign(okey, "BITDX_FUTURES_V3_EXIT_V1/OWNER\n", raw), PolicySignature: sign(pk, "BITDX_FUTURES_V3_EXIT_V1/POLICY\n", raw), CheckpointManifest: nextCP, CheckpointSignature: nextSig}
					c2 := *c
					c2.writer = next.WriterID
					c2.journal = j
					return c2.ClaimStockExit(newLease, q2, np, ns)
				}
				submit = func() error { _, e := c.SubmitExitOriginal(t.Context(), l, q); return e }
				resolve = func() (*StockAttemptResolutionV1, error) {
					v, e := c.ObserveExit(t.Context(), l, AtomicV3ObservationRequest{Symbol: p.Symbol, Plan: plan, CurrentCheckpointManifest: current, CurrentCheckpointSignature: currentSig})
					if e != nil {
						return nil, e
					}
					return c.StockResolution(l, v)
				}
			} else {
				l, e := NewOwnerFeeRecoveryLeaseV5(p.Symbol, p.WriterID, p.WriterGeneration, token)
				if e != nil {
					t.Fatal(e)
				}
				cp, cps = stockAttemptTestCheckpointV1(t, p, 5, lane, ck, false, rp, now)
				current, currentSig = stockAttemptTestCheckpointV1(t, p, 5, lane, ck, true, rp, now)
				outer, _ := DecodeOwnerFeeExitPlanV1(plan)
				q := AtomicFeeV5ExitRequest{Symbol: p.Symbol, Plan: plan, InnerFirstSignature: sign(okey, "BITDX_FUTURES_V3_EXIT_V1/OWNER\n", outer.InnerExitPlan), InnerPolicySignature: sign(pk, "BITDX_FUTURES_V3_EXIT_V1/POLICY\n", outer.InnerExitPlan), CheckpointManifest: cp, CheckpointSignature: cps, OuterFirstSignature: sign(okey, OwnerFeeExitDomainV1+"first\n", plan), OuterPolicySignature: sign(pk, OwnerFeeExitDomainV1+"policy\n", plan)}
				body = recoveryJSONV3(t, q)
				c := &AtomicFeeV5ExitClient{journal: j, base: "https://synthetic.invalid", symbol: p.Symbol, writer: p.WriterID, release: p.ReleaseRef, releaseEpoch: p.ReleaseEpoch, checkpointRef: rp.CheckpointSignerRef, recoveryRef: rp.RecoverySignerRef, checkpointKey: pins.Checkpoint.Key, recoveryKey: pins.Recovery.Key, http: &http.Client{Transport: rt}}
				setJournal = func(s *StockAttemptJournalV1) { c.journal = s }
				states := stockAttemptVerifiedStatesV1(t, p, lane, leaseSHA, pins.Checkpoint, preSource, preBook, cp, cps, now)
				if e := c.ClaimStockExit(l, q, pins, [2]NativePlanVerifiedPrestateV1{}); e == nil {
					t.Fatal("no independently verified native current admission")
				}
				claim = func() error { return c.ClaimStockExit(l, q, pins, states) }
				claimNext = func() error {
					next, source, book, opening, terms := stockAttemptNextCancelV1(t, p, rp, reader, mode, now)
					inner, e := EncodeAtomicV3ExitPlan(next)
					if e != nil {
						return e
					}
					raw, e := EncodeOwnerFeeExitPlanV1(OwnerFeeExitPlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerExitPlan: inner, InnerExitPlanSHA256: ownerModeDigestV3(inner), CancelOpeningFeeRaw: opening, CancelOriginalTermsSHA256: terms})
					if e != nil {
						return e
					}
					np := pins
					np.Owners = map[string]OwnerFeeSignerPinV1{next.First.OwnerID: signer(okey, "next-fee-owner")}
					newLease, e := NewOwnerFeeRecoveryLeaseV5(next.Symbol, next.WriterID, next.WriterGeneration, strings.Repeat("y", 43))
					if e != nil {
						return e
					}
					nextCP, nextSig := stockAttemptTestCheckpointV1(t, next, 5, lane, ck, false, rp, now)
					ns := stockAttemptVerifiedStatesV1(t, next, lane, ownerModeDigestV3([]byte(newLease.token)), np.Checkpoint, source, book, nextCP, nextSig, now)
					q2 := AtomicFeeV5ExitRequest{Symbol: next.Symbol, Plan: raw, InnerFirstSignature: sign(okey, "BITDX_FUTURES_V3_EXIT_V1/OWNER\n", inner), InnerPolicySignature: sign(pk, "BITDX_FUTURES_V3_EXIT_V1/POLICY\n", inner), CheckpointManifest: nextCP, CheckpointSignature: nextSig, OuterFirstSignature: sign(okey, OwnerFeeExitDomainV1+"first\n", raw), OuterPolicySignature: sign(pk, OwnerFeeExitDomainV1+"policy\n", raw)}
					c2 := *c
					c2.writer = next.WriterID
					c2.journal = j
					return c2.ClaimStockExit(newLease, q2, np, ns)
				}
				submit = func() error { _, e := c.SubmitExitOriginal(t.Context(), l, q); return e }
				resolve = func() (*StockAttemptResolutionV1, error) {
					v, e := c.ObserveExitOriginal(t.Context(), l, AtomicFeeV5ExitObservationRequest{Symbol: p.Symbol, Plan: plan, CurrentCheckpointManifest: current, CurrentCheckpointSignature: currentSig})
					if e != nil {
						return nil, e
					}
					return c.StockResolution(l, v)
				}
			}
			if e := submit(); e == nil || calls != 0 {
				t.Fatal("send without claim", e)
			}
			prior := j.size
			j.events = stockAttemptJournalEventMaxV1 - 1
			if e := claim(); e == nil || j.size != prior || j.poisoned {
				t.Fatal("line capacity stranding")
			}
			j.events = 0
			j.size = stockAttemptJournalMaxV1 - stockAttemptJournalResolutionMaxV1 + 1
			if e := claim(); e == nil || j.poisoned || j.pending != "" {
				t.Fatal("byte capacity stranding")
			}
			j.size = prior
			if e := claim(); e != nil {
				t.Fatal("actual durable claim", e)
			}
			disk, e := os.ReadFile(filepath.Join(jp.Directory, stockAttemptJournalNameV1))
			if e != nil || bytes.Contains(disk, []byte(token)) {
				t.Fatal("raw secret persisted or unreadable", e)
			}
			if e := submit(); e != ErrUnknown || calls != 1 {
				t.Fatal("unknown original send", e, calls)
			}
			j.Close()
			j, e = OpenStockAttemptJournalV1(jp)
			if e != nil {
				t.Fatal("cold reopen", e)
			}
			defer j.Close()
			if e = j.BindNativeAttemptRoster(roster); e != nil {
				t.Fatal(e)
			}
			setJournal(j)
			if e := submit(); e == nil || calls != 1 {
				t.Fatal("restarted permit revived")
			}
			if e := claim(); e == nil {
				t.Fatal("pending original re-claimed")
			}
			if e = claimNext(); e == nil {
				t.Fatal("new writer admitted while old original unresolved")
			}
			if sha, _, ok := j.PendingOriginal(); !ok || sha != ownerModeDigestV3(plan) {
				t.Fatal("rotation changed original pending")
			}

			retained, e := j.RetainedOriginal(ownerModeDigestV3(plan), pins)
			if e != nil || !bytes.Equal(retained.Request, body) || retained.LeaseSHA256 != leaseSHA || retained.Kind != mode {
				t.Fatal("exact retained original", e)
			}
			foreign := pins
			foreign.Policy = signer(ck, "wrong-policy")
			if _, e = j.RetainedOriginal(ownerModeDigestV3(plan), foreign); e == nil {
				t.Fatal("foreign original pins")
			}
			fn, e := resolve()
			if e != nil {
				t.Fatal(e)
			}
			before := j.size
			if e = fn.Resolve(context.Background(), ""); e == nil || j.size != before || reads != 0 {
				t.Fatal("observation alone resolved without actual native reads")
			}
			one, e := fn.ReadOriginal(t.Context())
			if e != nil {
				t.Fatal(e)
			}
			one[0] ^= 1
			if _, e = fn.ReadOriginal(t.Context()); e != nil || reads != 2 {
				t.Fatal("two actual fixed read calls", e, reads)
			}
			if e = fn.Resolve(context.Background(), modeFixtureHashV3("f")); e == nil || j.size != before {
				t.Fatal("contradictory provisional result resolved")
			}
			fn, e = resolve()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fn.ReadOriginal(t.Context()); e != nil {
				t.Fatal(e)
			}
			if _, e = fn.ReadOriginal(t.Context()); e != nil {
				t.Fatal(e)
			}
			if e = fn.Resolve(context.Background(), ownerModeDigestV3(original)); e != nil {
				t.Fatal("exact original durable resolution", e)
			}
			if _, _, ok := j.PendingOriginal(); ok {
				t.Fatal("pending not resolved")
			}
			if !bytes.Equal(j.entries[ownerModeDigestV3(plan)].outcome, original) {
				t.Fatal("exact native outcome not retained")
			}
			var post struct{ PostSourceBytes, PostBookBytes string }
			if json.Unmarshal(reader, &post) != nil {
				t.Fatal("current post")
			}
			reviewPlan := p
			reviewPlan.CheckpointRef = rp.CurrentCheckpointRef
			reviewPlan.SourceSequence, reviewPlan.BookSequence = rp.CurrentSourceSequence, rp.CurrentBookSequence
			reviewPlan.SourceSHA256, reviewPlan.BookSHA256 = rp.CurrentSourceSHA256, rp.CurrentBookSHA256
			reviewPlan.ExpiresUnix = now + 25
			reviewStates := stockAttemptVerifiedStatesV1(t, reviewPlan, lane, leaseSHA, pins.Checkpoint, mustDecodeRecoveryFixtureV3(post.PostSourceBytes), mustDecodeRecoveryFixtureV3(post.PostBookBytes), current, currentSig, now)
			report, e := j.ReviewLocalHandbackV1(reviewStates, now)
			if e != nil || !report.LocalAttemptsReconciled || report.HandbackAuthorized || report.RetainedOriginalCount != 1 || report.RestingOrders != 1 {
				t.Fatal("local original discharge did not confer handback", e, report)
			}

			j.Close()
			j, e = OpenStockAttemptJournalV1(jp)
			if e != nil {
				t.Fatal("resolved reopen", e)
			}
			defer j.Close()
			// Even the exact original store inode cannot be rebound to a new
			// independently well-formed roster after retained attempt history.
			rebound, _ := syntheticNativeAttemptRosterV1(t, lane, NativeAttemptRosterStoreV1{Symbol: jp.Symbol, Directory: jp.Directory, StoreRef: jp.StoreRef, HeaderSHA256: jp.HeaderSHA256, Device: jp.Device, Inode: jp.Inode, InitialHead: head})
			defer rebound.Close()
			if e = j.BindNativeAttemptRoster(rebound); e == nil {
				t.Fatal("different independently pinned roster rebound existing history")
			}
			if e = j.BindNativeAttemptRoster(roster); e != nil {
				t.Fatal(e)
			}
			if j.latestHead != nativeAttemptHeadFromRecoveryV1(rp) || nativeAttemptFenceAdvanceV1(j.latestHead, head, false) {
				t.Fatal("resolved current head not retained on reopen")
			}
			setJournal(j)
			size := j.size
			fn, e = resolve()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fn.ReadOriginal(t.Context()); e != nil {
				t.Fatal(e)
			}
			if _, e = fn.ReadOriginal(t.Context()); e != nil {
				t.Fatal(e)
			}
			if e = fn.Resolve(context.Background(), ""); e != nil || j.size != size {
				t.Fatal("same original replay appended again", e)
			}
			if e = claim(); e == nil || calls != 1 {
				t.Fatal("resolved identity revived")
			}
			if !j.matchesRetainedAttempt(retained) {
				t.Fatal("same reopened journal retained proof")
			}
			otherStore, _, otherRoster := stockAttemptSyntheticJournalV1(t, lane, p.ReleaseRef, p.Symbol, p.ReleaseEpoch, head)
			defer otherRoster.Close()
			defer otherStore.Close()
			if otherStore.matchesRetainedAttempt(retained) {
				t.Fatal("other independently pinned inode admitted")
			}
			// A second independently signed exact currently resting order can be
			// admitted as new pending, but never lets older receipt/current mirror
			// clear or bypass the unresolved next original.
			if e = claimNext(); e != nil {
				t.Fatal("new distinct actual pending claim", e)
			}
			nextSHA, _, ok := j.PendingOriginal()
			if !ok || nextSHA == ownerModeDigestV3(plan) || j.matchesRetainedAttempt(retained) || j.matchesRetained(mode, plan) {
				t.Fatal("other pending priority not enforced")
			}
			priorReads := reads
			if fn, e = resolve(); e == nil || fn != nil || reads != priorReads {
				t.Fatal("old completed original permitted while different pending")
			}
			j.Close()
			j, e = OpenStockAttemptJournalV1(jp)
			if e != nil {
				t.Fatal("second pending reopen", e)
			}
			defer j.Close()
			if e = j.BindNativeAttemptRoster(roster); e != nil {
				t.Fatal(e)
			}
			if sha, _, ok := j.PendingOriginal(); !ok || sha != nextSHA || calls != 1 || j.latestHead.WriterGeneration != p.WriterGeneration+1 || j.latestHead.LeaseSHA256 != ownerModeDigestV3([]byte(strings.Repeat("y", 43))) {
				t.Fatal("different pending lost or duplicate actual transport")
			}

		})
	}
}
