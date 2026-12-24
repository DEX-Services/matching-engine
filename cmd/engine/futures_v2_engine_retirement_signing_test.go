package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func engineSigningFixture(t *testing.T, now time.Time) (retirementEngineEvidence, string, retirementEngineSigningPins, []byte, ed25519.PrivateKey, retirementBundle) {
	t.Helper()
	_, b, e, sha := retirementEngineEvidenceFixture(t, now, nil)
	var bundle retirementBundle
	if json.Unmarshal(b, &bundle) != nil {
		t.Fatal("synthetic bundle decode")
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	p := retirementEngineSigningPins{
		Version: 1, Source: "engine", FencePinsSHA256: sha,
		SignedFenceSHA256: standardV2PreflightDigest(retirementMarshal(t, e.Fence)),
		ExpiresUnix:       now.Unix() + 20, PublicKey: key.Public().(ed25519.PublicKey),
	}
	return e, sha, p, retirementMarshal(t, p), key, bundle
}

func TestRetirementEngineSignedSourcePreparation(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	e, sha, p, raw, key, bundle := engineSigningFixture(t, now)
	got, err := verifyRetirementEngineSigningPins(raw, standardV2PreflightDigest(raw), e.FencePinsJSON, sha, e.Fence, now)
	if err != nil || !bytes.Equal(got.PublicKey, p.PublicKey) {
		t.Fatal("exact scoped signing pins refused")
	}
	body, err := prepareRetirementEngineAggregate(e.Fence.Fence, e.Observation, now)
	if err != nil || !bytes.Equal(body, bundle.Envelopes[0].Body) {
		t.Fatal("prepared engine does not match existing aggregate wire", err)
	}
	sig := ed25519.Sign(key, append([]byte(retirementAttestationDomain), body...))
	if verifyPreparedRetirementEngineSignature(got, body, sig, now) != nil ||
		!bytes.Equal(sig, bundle.Envelopes[0].Signature) {
		t.Fatal("exact existing source signature wire mismatch")
	}
	if verifyPreparedRetirementEngineSignature(got, body, sig, now.Add(20*time.Second)) == nil {
		t.Fatal("expired signer result admitted")
	}
	sig[0] ^= 1
	if verifyPreparedRetirementEngineSignature(got, body, sig, now) == nil {
		t.Fatal("tampered signer result admitted")
	}
	for _, tc := range []struct {
		name string
		edit func(*retirementEngineSigningPins)
	}{
		{"other-source", func(p *retirementEngineSigningPins) { p.Source = "wallet" }},
		{"fence-pin", func(p *retirementEngineSigningPins) { p.FencePinsSHA256 = strings.Repeat("b", 64) }},
		{"signed-fence", func(p *retirementEngineSigningPins) { p.SignedFenceSHA256 = strings.Repeat("b", 64) }},
		{"expired", func(p *retirementEngineSigningPins) { p.ExpiresUnix = now.Unix() }},
		{"outlives-fence", func(p *retirementEngineSigningPins) { p.ExpiresUnix = e.Fence.Fence.Expires + 1 }},
		{"shared-fence-key", func(p *retirementEngineSigningPins) {
			var fp retirementEngineFencePins
			if json.Unmarshal(e.FencePinsJSON, &fp) != nil {
				t.Fatal("fixture")
			}
			p.PublicKey = fp.PublicKey
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := p
			tc.edit(&bad)
			encoded := retirementMarshal(t, bad)
			if _, err := verifyRetirementEngineSigningPins(encoded, standardV2PreflightDigest(encoded), e.FencePinsJSON, sha, e.Fence, now); err == nil {
				t.Fatal("invalid signing authorization accepted")
			}
		})
	}
	if _, err := verifyRetirementEngineSigningPins(raw, strings.Repeat("d", 64), e.FencePinsJSON, sha, e.Fence, now); err == nil {
		t.Fatal("unapproved signing pins accepted")
	}
}

func TestRetirementEngineSignedSourceRefusesNonzeroAndUnobserved(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, tc := range []struct {
		name string
		edit func(*retirementEngineCountExport)
	}{
		{"extra-journal", func(o *retirementEngineCountExport) { o.Unattributed.UnresolvedEngineJournal = 1 }},
		{"named-order", func(o *retirementEngineCountExport) { o.Rows[0].WorkingOrders = 1 }},
		{"position", func(o *retirementEngineCountExport) { o.Unattributed.OpenPositions = 1 }},
		{"liquidation-pending", func(o *retirementEngineCountExport) { o.Rows[0].OpenPositions = 1; o.Rows[0].LiquidationPending = 1 }},
		{"future-observation", func(o *retirementEngineCountExport) { o.ObservedUnix = now.Unix() + 1 }},
		{"not-unsigned", func(o *retirementEngineCountExport) { o.Unsigned = false }},
		{"missing-coverage", func(o *retirementEngineCountExport) { o.UnverifiedSources = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, e, _ := retirementEngineEvidenceFixture(t, now, tc.edit)
			if body, err := prepareRetirementEngineAggregate(e.Fence.Fence, e.Observation, now); err == nil || body != nil {
				t.Fatal("incomplete or nonzero projection produced source envelope")
			}
		})
	}
	// No collector or signer supplied: refuse before any DB or signing work.
	if envelope, evidence, err := collectRetirementEngineSignedAggregate(context.Background(), nil, nil, "", retirementEngineSignedFence{}, nil, "", nil); err == nil ||
		envelope.Body != nil || evidence.Observation.Rows != nil {
		t.Fatal("missing source/signer produced evidence")
	}
}
