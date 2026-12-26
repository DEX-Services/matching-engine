package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type stockMixedCurrentFixtureV1 struct {
	config    StockMixedCurrentPreparationConfigV1
	raw       StockMixedIntakeRawV1
	approval  StockMixedSignedRawV1
	originals []StockMixedScopeRawV1
}

// Existing exact signed mixed intake fixture, with all current proof
// windows independently re-signed for this offline transport test. Each
// actual scope gets its own fixture lease; source/Book are unchanged.
func newStockMixedCurrentFixtureV1(t *testing.T, side string) stockMixedCurrentFixtureV1 {
	t.Helper()
	a := newMixedNativeIntakeFixtureV1(t, side)
	now := time.Now().UTC().Unix()
	offset := now - 110
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	invKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	reads := make([]StockMixedCurrentReadConfigV1, 9)
	var target NativePlanVerifiedPrestateV1
	for j, p := range a.pins.ScopeCheckpoints {
		token := strings.Repeat(string(rune('a'+j)), 43)
		l, e := NewLease(p.Symbol, p.WriterID, p.WriterGeneration, token)
		if e != nil {
			t.Fatal(e)
		}
		p.LeaseSHA256 = ownerModeDigestV3([]byte(token))
		p.ExpiresUnix += offset + 90
		var cp NativePlanCheckpointV1
		if !ownerModeDecodeV3(a.raw.Scopes[j].CheckpointOriginal, &cp, 8192) {
			t.Fatal("fixture cp")
		}
		cp.ObservedUnix += offset
		cp.ExpiresUnix += offset + 90
		cr := v8RawTest(t, cp)
		sig := v8FixtureSign(cpKey, nativeStockCheckpointDomainV1, cr)
		a.raw.Scopes[j].CheckpointOriginal, a.raw.Scopes[j].CheckpointSignature = cr, sig
		a.pins.ScopeCheckpoints[j] = p
		a.plan.ScopePreheads[j].LeaseSHA256 = p.LeaseSHA256
		a.plan.ScopePreheads[j].CheckpointManifestSHA256 = ownerModeDigestV3(cr)
		a.plan.ScopePreheads[j].CheckpointSignatureSHA256 = ownerModeDigestV3(sig)
		v, e := VerifyNativePlanPrestateV1(p, a.raw.Scopes[j].ReaderOriginal, cr, sig, now)
		if e != nil {
			t.Fatal("current fixture scope", p.Symbol, e)
		}
		if p.Symbol == a.pins.Book.Head.Symbol {
			target = v
		}
		cfg, _ := actorNativeTLSFixtureV1(t, fmt.Sprintf("spiffe://fixture.local/stock-mixed/current-reader-%d", j), byte(110+j), p.WriterID, p.Symbol)
		reads[j] = StockMixedCurrentReadConfigV1{NativePrestateClientConfigV1{cfg, modeFixtureHashV3("b"), p.ReleaseRef, p.ReleaseEpoch}, l, cr, sig}
	}
	h := conditionalHeadV1(target)
	a.pins.Book.Head = h
	a.pins.ApprovedUntilUnix += offset + 90
	var closeDoc StockMixedCloseInstructionV1
	var absence StockMixedProtectionAbsenceV1
	var inventory StockMixedProtectionInventoryV1
	if !ownerModeDecodeV3(a.raw.Close.Original, &closeDoc, 8192) || !ownerModeDecodeV3(a.raw.Absence.Original, &absence, 8192) || !ownerModeDecodeV3(a.raw.Inventory, &inventory, 8192) {
		t.Fatal("exact fixture role originals")
	}
	closeDoc.Head, absence.Head, inventory.Head = h, h, h
	closeDoc.ObservedUnix += offset
	closeDoc.ExpiresUnix += offset + 90
	absence.ObservedUnix += offset
	absence.ExpiresUnix += offset + 90
	a.raw.Inventory = v8RawTest(t, inventory)
	a.raw.Close.Original = v8RawTest(t, closeDoc)
	a.raw.Close.Signature = v8FixtureSign(ownerKey, StockMixedCloseInstructionDomainV1, a.raw.Close.Original)
	absence.CloseInstructionSHA256, absence.InventorySHA256 = ownerModeDigestV3(a.raw.Close.Original), ownerModeDigestV3(a.raw.Inventory)
	a.raw.Absence.Original = v8RawTest(t, absence)
	a.raw.Absence.Signature = v8FixtureSign(invKey, StockMixedProtectionAbsenceDomainV1, a.raw.Absence.Original)
	a.pins.Book.CloseInstructionSHA256, a.pins.Book.InventorySHA256, a.pins.Book.ProtectionAbsenceSHA256 = absence.CloseInstructionSHA256, absence.InventorySHA256, ownerModeDigestV3(a.raw.Absence.Original)
	var e error
	a.raw.Observation, e = PrepareStockMixedBookObservationV1(target, a.pins.Book, a.raw.Close.Original, a.raw.Close.Signature, a.raw.Absence.Original, a.raw.Absence.Signature, a.raw.Inventory, now)
	if e != nil {
		t.Fatal("re-signed exact live observation", e)
	}
	sha := ownerModeDigestV3(a.raw.Observation)
	a.maker.Head, a.maker.ObservationSHA256 = h, sha
	a.pool.Head, a.pool.ObservationSHA256 = h, sha
	a.pub.Head, a.pub.ObservationSHA256 = h, sha
	a.plan.Head, a.plan.ObservationSHA256 = h, sha
	a.maker.ObservedUnix += offset
	a.maker.ExpiresUnix += offset + 90
	a.pool.ObservedUnix += offset
	a.pool.ExpiresUnix += offset + 90
	a.pub.ObservedUnix += offset
	a.pub.ExpiresUnix += offset + 90
	a.plan.ObservedUnix += offset
	a.plan.ExpiresUnix += offset + 90
	a.sign(t)
	v, e := VerifyStockMixedIntakeV1(a.pins, a.raw, now)
	n, ok := v.NativeInvocation(now)
	if e != nil || !ok {
		t.Fatal("all-nine exact fixture intake", e)
	}
	approver, key := v8FixtureSigner(9, "independent-mixed-preadmission")
	approval := StockMixedPreadmissionApprovalV1{Version: 1, Kind: StockMixedPreadmissionKindV1, Role: StockMixedPreadmissionRoleV1, ApprovalRef: "mixed-preadmission-fixture", SignerRef: approver.Ref, ActionRef: n.ActionRef, EffectID: n.EffectID, TradeID: n.TradeID, Head: n.Head,
		ObservationSHA256: ownerModeDigestV3(n.ObservationOriginal), PlanSHA256: a.pins.PlanSHA256, ProofRosterSHA256: ownerModeDigestV3(n.ProofRosterOriginal), ObservedUnix: a.plan.ObservedUnix + 1, ExpiresUnix: n.ApprovedUntilUnix}
	ar := v8RawTest(t, approval)
	signed := StockMixedSignedRawV1{ar, v8FixtureSign(key, StockMixedPreadmissionDomainV1, ar)}
	pin := StockMixedPreadmissionPinsV1{Intake: a.pins, ApprovalRef: approval.ApprovalRef, ApprovalSHA256: ownerModeDigestV3(ar), Approver: approver}
	if v, e := VerifyStockMixedPreadmissionV1(pin, a.raw, signed, now); e != nil {
		t.Fatal("actual independent preadmission fixture", e)
	} else if _, ok = v.NativeAdmission(now); !ok {
		t.Fatal("exact fixture admission missing")
	}
	originals := a.raw.Scopes
	a.raw.Scopes = nil
	return stockMixedCurrentFixtureV1{StockMixedCurrentPreparationConfigV1{pin, reads}, a.raw, signed, originals}
}

func installMixedCurrentFixtureReadsV1(t *testing.T, c *StockMixedCurrentPreparerV1, f stockMixedCurrentFixtureV1, edit func(int, int, []byte) ([]byte, error)) *[]int {
	t.Helper()
	order := []int{}
	counts := [9]int{}
	for j, x := range c.reads {
		k := j
		p := f.config.Preadmission.Intake.ScopeCheckpoints[k]
		expected := v8RawTest(t, NativePrestateRequestV1{Symbol: p.Symbol})
		x.reader.core.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
			counts[k]++
			order = append(order, k)
			b, e := io.ReadAll(r.Body)
			if e != nil || r.Method != http.MethodPost || r.URL.String() != "https://127.0.0.1:1"+NativeStockPrestatePathV1 || r.GetBody != nil || !bytes.Equal(b, expected) || r.Header.Get("Content-Type") != "application/json" ||
				r.Header.Get(WriterOwnerHeader) != p.WriterID || r.Header.Get(WriterEpochHeader) != strconv.FormatInt(p.WriterGeneration, 10) || r.Header.Get(WriterTokenHeader) != f.config.Reads[k].Lease.token || len(r.Header) != 4 {
				t.Fatal("wrong independently scoped current reader request", k, e)
			}
			raw := bytes.Clone(f.originals[k].ReaderOriginal)
			if edit != nil {
				raw, e = edit(k, counts[k], raw)
				if e != nil {
					return nil, e
				}
			}
			return syntheticMixedHTTPReplyV1(raw), nil
		})
	}
	return &order
}

func TestStockMixedCurrentPreparerExactNineTwiceV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		t.Run(side, func(t *testing.T) {
			f := newStockMixedCurrentFixtureV1(t, side)
			c, e := NewStockMixedCurrentPreparerV1(f.config)
			if e != nil {
				t.Fatal("fixed all-nine concrete constructor", e)
			}
			defer c.Close()
			calls := installMixedCurrentFixtureReadsV1(t, c, f, nil)
			// Existing immutable current pin and role approval cannot be swapped by
			// mutation of caller's buffers following construction.
			f.config.Preadmission.Approver.Key[0] ^= 1
			f.config.Preadmission.Intake.Plan.Key[0] ^= 1
			f.config.Preadmission.Intake.ScopeCheckpoints[0].CheckpointSigner[0] ^= 1
			f.config.Reads[0].CheckpointOriginal[0] ^= 1
			f.config.Reads[0].CheckpointSignature[0] ^= 1
			v, e := c.PrepareCurrent(t.Context(), f.raw, f.approval)
			n, ok := v.NativeAdmission(time.Now().UTC().Unix())
			if e != nil || !ok || len(*calls) != 18 || n.Approval.ActionRef != c.pins.Intake.ActionRef || !bytes.Equal(n.Intake.PlanOriginal, f.raw.Plan.Original) || !bytes.Equal(n.ApprovalRaw.Original, f.approval.Original) || !bytes.Equal(n.Intake.ObservationOriginal, f.raw.Observation) {
				t.Fatal("exact all-nine independently verified current preparation", e, len(*calls))
			}
			for i, k := range *calls {
				if k != i%9 {
					t.Fatal("scope round incomplete/out of order", *calls)
				}
			}
			n.Intake.PlanOriginal[0] ^= 1
			again, ok := v.NativeAdmission(time.Now().UTC().Unix())
			if !ok || !bytes.Equal(again.Intake.PlanOriginal, f.raw.Plan.Original) {
				t.Fatal("prepared raw mutable")
			}
			exact, approved, ok := v.Originals(time.Now().UTC().Unix())
			if !ok || len(exact.Scopes) != 9 || !bytes.Equal(exact.Plan.Original, f.raw.Plan.Original) || !bytes.Equal(approved.Original, f.approval.Original) {
				t.Fatal("compatible exact Backend input not retained")
			}
			// Reverify the returned exact input through the actual paired Wire
			// verifier with the independently configured protected role pins.
			peer, err := VerifyStockMixedPreadmissionV1(c.pins, exact, approved, time.Now().UTC().Unix())
			if err != nil {
				t.Fatal("exact prepared Backend peer verification", err)
			}
			pn, ok := peer.NativeAdmission(time.Now().UTC().Unix())
			if !ok || !bytes.Equal(pn.Intake.ProofRosterOriginal, again.Intake.ProofRosterOriginal) {
				t.Fatal("prepared exact native roster mismatch")
			}
			first := bytes.Clone(exact.Scopes[0].ReaderOriginal)
			cp, sig := bytes.Clone(exact.Scopes[0].CheckpointOriginal), bytes.Clone(exact.Scopes[0].CheckpointSignature)
			if !bytes.Equal(first, f.originals[0].ReaderOriginal) {
				t.Fatal("read response bytes changed")
			}
			exact.Scopes[0].ReaderOriginal[0] ^= 1
			exact.Scopes[0].CheckpointOriginal[0] ^= 1
			exact.Scopes[0].CheckpointSignature[0] ^= 1
			exact.Plan.Original[0] ^= 1
			exact.Inventory[0] ^= 1
			approved.Original[0] ^= 1
			repeat, againApproval, ok := v.Originals(time.Now().UTC().Unix())
			if !ok || !bytes.Equal(repeat.Scopes[0].ReaderOriginal, first) || !bytes.Equal(repeat.Scopes[0].CheckpointOriginal, cp) || !bytes.Equal(repeat.Scopes[0].CheckpointSignature, sig) || !bytes.Equal(repeat.Plan.Original, f.raw.Plan.Original) || !bytes.Equal(againApproval.Original, f.approval.Original) {
				t.Fatal("returned current originals mutable")
			}
			if expired, signature, ok := v.Originals(n.Approval.ExpiresUnix); ok || len(expired.Scopes) != 0 || len(signature.Original) != 0 {
				t.Fatal("expired current proof export")
			}
			// Test-only copy moved outside its wallclock horizon. Supplying
			// the old previously valid time cannot make its retained bytes export.
			stale := v
			stale.verified.native.Approval.ExpiresUnix = time.Now().UTC().Unix()
			if r, sig, ok := stale.Originals(stale.verified.native.Approval.ExpiresUnix - 1); ok || len(r.Scopes) != 0 || len(sig.Original) != 0 {
				t.Fatal("historic caller clock bypassed live expiry")
			}
		})
	}
}

func TestStockMixedCurrentPreparerRejectsAnyDetachedScopeV1(t *testing.T) {
	f := newStockMixedCurrentFixtureV1(t, "LONG")
	for _, tc := range []struct {
		name string
		edit func(*StockMixedCurrentPreparationConfigV1)
	}{
		{"missing-scope", func(c *StockMixedCurrentPreparationConfigV1) { c.Reads = c.Reads[:8] }},
		{"swapped-reader", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			c.Reads[0], c.Reads[1] = c.Reads[1], c.Reads[0]
		}},
		{"wrong-lease", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			c.Reads[0].Lease = c.Reads[1].Lease
		}},
		{"stale-or-tampered-checkpoint", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			c.Reads[0].CheckpointSignature = bytes.Clone(c.Reads[0].CheckpointSignature)
			c.Reads[0].CheckpointSignature[0] ^= 1
		}},
		{"wrong-lane", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Preadmission.Intake.ScopeCheckpoints = append([]NativePlanPrestatePinV1(nil), c.Preadmission.Intake.ScopeCheckpoints...)
			c.Preadmission.Intake.ScopeCheckpoints[0].Lane = OwnerFeeLaneV1
		}},
		{"reserved-preadmission-role-is-maker", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Preadmission.Intake.Maker.Ref = StockMixedPreadmissionRoleV1
		}},
		{"reserved-preadmission-role-is-checkpoint", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Preadmission.Intake.ScopeCheckpoints = append([]NativePlanPrestatePinV1(nil), c.Preadmission.Intake.ScopeCheckpoints...)
			c.Preadmission.Intake.ScopeCheckpoints[0].CheckpointSignerRef = StockMixedPreadmissionRoleV1
		}},
		{"reserved-preadmission-role-is-writer", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Preadmission.Intake.ScopeCheckpoints = append([]NativePlanPrestatePinV1(nil), c.Preadmission.Intake.ScopeCheckpoints...)
			c.Preadmission.Intake.ScopeCheckpoints[0].WriterID = StockMixedPreadmissionRoleV1
		}},
		// Separately issued leaf with the actual approver key, but
		// an otherwise legitimate reader URI: identity labels cannot
		// make the reused cryptographic principal independent.
		{"reader-certificate-approver-key", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			old := c.Reads[2].Reader.TLS
			replacement, _ := actorNativeTLSFixtureV1(t, old.WriterURI, 9, old.Writer, old.Symbol)
			replacement.WalletURI = old.WalletURI
			c.Reads[2].Reader.TLS = replacement
		}},
		{"reader-certificate-checkpoint-key", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			old := c.Reads[4].Reader.TLS
			replacement, _ := actorNativeTLSFixtureV1(t, old.WriterURI, 1, old.Writer, old.Symbol)
			replacement.WalletURI = old.WalletURI
			c.Reads[4].Reader.TLS = replacement
		}},
		{"server-spki-maker-key", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			d, e := x509.MarshalPKIXPublicKey(c.Preadmission.Intake.Maker.Key)
			if e != nil {
				t.Fatal(e)
			}
			c.Reads[0].Reader.ServerSPKISHA256 = ownerModeDigestV3(d)
		}},
		{"server-spki-checkpoint-key", func(c *StockMixedCurrentPreparationConfigV1) {
			c.Reads = append([]StockMixedCurrentReadConfigV1(nil), c.Reads...)
			d, e := x509.MarshalPKIXPublicKey(c.Preadmission.Intake.ScopeCheckpoints[8].CheckpointSigner)
			if e != nil {
				t.Fatal(e)
			}
			c.Reads[0].Reader.ServerSPKISHA256 = ownerModeDigestV3(d)
		}},
		{"approver-is-checkpoint", func(c *StockMixedCurrentPreparationConfigV1) {
			p := c.Preadmission.Intake.ScopeCheckpoints[0]
			c.Preadmission.Approver = OwnerFeeSignerPinV1{p.CheckpointSignerRef, p.CheckpointSigner}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.config
			tc.edit(&cfg)
			if c, e := NewStockMixedCurrentPreparerV1(cfg); e == nil || c != nil {
				t.Fatal("detached fixed read scope accepted", e)
			}
		})
	}
	for _, tc := range []struct {
		name string
		want int
		edit func(int, int, []byte) ([]byte, error)
	}{
		{"partial-first-round", 4, func(j, k int, raw []byte) ([]byte, error) {
			if j == 3 {
				return nil, errors.New("fixture unavailable")
			}
			return raw, nil
		}},
		{"bad-first-current-source", 2, func(j, k int, raw []byte) ([]byte, error) {
			if j == 1 {
				return []byte("{}"), nil
			}
			return raw, nil
		}},
		{"same-semantic-but-changed-second", 18, func(j, k int, raw []byte) ([]byte, error) {
			if j == 8 && k == 2 {
				return append(raw, ' '), nil
			}
			return raw, nil
		}},
		{"missing-last-current-scope", 18, func(j, k int, raw []byte) ([]byte, error) {
			if j == 8 && k == 2 {
				return nil, errors.New("fixture unavailable")
			}
			return raw, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e := NewStockMixedCurrentPreparerV1(f.config)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			calls := installMixedCurrentFixtureReadsV1(t, c, f, tc.edit)
			v, e := c.PrepareCurrent(t.Context(), f.raw, f.approval)
			if _, ok := v.NativeAdmission(time.Now().UTC().Unix()); e == nil || ok || len(*calls) != tc.want {
				t.Fatal("partial/unstable all-nine result escaped", e, len(*calls))
			}
		})
	}
	c, e := NewStockMixedCurrentPreparerV1(f.config)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	calls := installMixedCurrentFixtureReadsV1(t, c, f, nil)
	raw := f.raw
	raw.Scopes = f.originals
	if v, e := c.PrepareCurrent(t.Context(), raw, f.approval); e == nil || v.verified.valid || len(*calls) != 0 {
		t.Fatal("caller/source substitution reached native reader")
	}
	wrong := f.approval
	wrong.Signature = bytes.Clone(wrong.Signature)
	wrong.Signature[0] ^= 1
	if v, e := c.PrepareCurrent(t.Context(), f.raw, wrong); e == nil || v.verified.valid || len(*calls) != 0 {
		t.Fatal("bad preadmission consent reached protected read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if v, e := c.PrepareCurrent(ctx, f.raw, f.approval); e == nil || v.verified.valid || len(*calls) != 0 {
		t.Fatal("canceled preparation read")
	}
	// Exact signed scope cannot use an approval from another current time.
	var approval StockMixedPreadmissionApprovalV1
	if json.Unmarshal(f.approval.Original, &approval) != nil {
		t.Fatal("fixture approval")
	}
	approval.ActionRef = "mixed-other-action"
	wrong.Original = v8RawTest(t, approval)
	_, key := v8FixtureSigner(9, "independent-mixed-preadmission")
	wrong.Signature = v8FixtureSign(key, StockMixedPreadmissionDomainV1, wrong.Original)
	if v, e := c.PrepareCurrent(t.Context(), f.raw, wrong); e == nil || v.verified.valid || len(*calls) != 0 {
		t.Fatal("differently signed admission reached protected read")
	}
}
