package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var errEngineRetirementSigning = errors.New("engine retirement source export refused: approved exact source observation and separate signer required")

// This optional source-adapter approval pins the actual already signed engine
// fence and its independently approved public-key packet. It is not the later
// all-source retirement pins packet and neither digest proves custody by itself.
type retirementEngineSigningPins struct {
	Version                            int
	Source                             string
	FencePinsSHA256, SignedFenceSHA256 string
	ExpiresUnix                        int64
	PublicKey                          []byte
}

// The explicitly provisioned signer must attest only this engine source's
// canonical body under the existing retirement aggregate domain. The holder
// must independently verify the source authorization; caller-supplied keys
// are not evidence of independent custody. No key or signer is discovered
// from an environment variable, request, private file or fixture by this code.
type retirementEngineAggregateSigner interface {
	SignEngineRetirementAggregate(context.Context, []byte) ([]byte, error)
}

func verifyRetirementEngineSigningPins(raw []byte, approvedSHA string, fencePinsRaw []byte, approvedFenceSHA string,
	sealed retirementEngineSignedFence, now time.Time) (retirementEngineSigningPins, error) {
	var p retirementEngineSigningPins
	var fp retirementEngineFencePins
	if now.IsZero() || len(raw) == 0 || len(raw) > 8192 || len(fencePinsRaw) == 0 || len(fencePinsRaw) > 8192 ||
		!validStandardV2Digest(approvedSHA) || standardV2PreflightDigest(raw) != approvedSHA ||
		standardV2PreflightDecode(raw, &p) != nil || p.Version != 1 || p.Source != "engine" ||
		p.FencePinsSHA256 != approvedFenceSHA || p.ExpiresUnix <= now.Unix() || p.ExpiresUnix > sealed.Fence.Expires ||
		!validOperatorPublicKey(p.PublicKey) ||
		verifyRetirementEngineFence(fencePinsRaw, approvedFenceSHA, sealed, now) != nil ||
		standardV2PreflightDecode(fencePinsRaw, &fp) != nil || bytes.Equal(p.PublicKey, fp.PublicKey) {
		return retirementEngineSigningPins{}, errEngineRetirementSigning
	}
	canonical, e := json.Marshal(p)
	fenceBytes, fe := json.Marshal(sealed)
	if e != nil || fe != nil || !bytes.Equal(canonical, raw) ||
		!validStandardV2Digest(p.SignedFenceSHA256) || standardV2PreflightDigest(fenceBytes) != p.SignedFenceSHA256 {
		return retirementEngineSigningPins{}, errEngineRetirementSigning
	}
	return p, nil
}

// Mapping is deliberately engine-only. The existing aggregate has six engine
// counters. The supplemental engine journal counter is additionally required
// zero, never omitted from the retained unsigned projection.
func retirementEngineAggregateCounters(r retirementEngineCount) map[string]*int64 {
	return map[string]*int64{
		"workingOrders": &r.WorkingOrders, "conditionalOrders": &r.ConditionalOrders,
		"openPositions": &r.OpenPositions, "liquidationPending": &r.LiquidationPending,
		"missingSettledFills": &r.MissingSettledFills, "unresolvedClientSubmissions": &r.UnresolvedClientSubmissions,
	}
}

// Called only with a successful real collector result in the production
// adapter below. This function alone does not prove a DB read or actual stop.
func prepareRetirementEngineAggregate(f retirementEngineFence, o retirementEngineCountExport, now time.Time) ([]byte, error) {
	catalog := retirementContractCatalog()
	if now.IsZero() || !slices.Equal(f.Symbols, catalog) || len(catalog) != 10 || !f.EngineWriterStopped ||
		o.Version != 1 || o.Source != "engine" || o.Release != f.Release || o.ReleaseEpoch != f.ReleaseEpoch ||
		o.Fence != f.Fence || o.ExpectedAndVerifiedHead != f.ExpectedSourceHead ||
		!o.Unsigned || !o.EngineSourceOnly || !slices.Equal(o.UnverifiedSources, retirementEngineUnverifiedSources()) ||
		o.ObservedUnix < f.FencedUnix || o.ObservedUnix > now.Unix() || now.Unix()-o.ObservedUnix > 300 ||
		o.ObservedUnix >= f.Expires || now.Unix() >= f.Expires || len(o.Rows) != len(catalog) {
		return nil, errEngineRetirementSigning
	}
	rows := append(slices.Clone(o.Rows), o.Unattributed)
	named, unknown, e := validateRetirementEngineProjection(f, o.Checkpoint, rows)
	if e != nil || unknown != (retirementEngineCount{}) {
		return nil, errEngineRetirementSigning
	}
	// The collector succeeds only after two independent repeatable-read
	// snapshots match both the approved exact checkpoint and projection head.
	// The writer-stop assertion belongs to the separately verified fence.
	// Complete is only completeness of the engine source's six counters.
	// Wallet, queues, journal/receipt sources and external persistent fencing
	// are not attested by this engine envelope.
	a := retirementAggregate{
		Version: 1, Source: "engine", Release: f.Release, ReleaseEpoch: f.ReleaseEpoch,
		GenerationBefore: o.Checkpoint.Generation, GenerationAfter: o.Checkpoint.Generation,
		FenceDigest: f.Fence, HeadBefore: o.ExpectedAndVerifiedHead, HeadAfter: o.ExpectedAndVerifiedHead,
		ObservedUnix: o.ObservedUnix, Complete: true, LegacyFenced: f.EngineWriterStopped,
		Unattributed: retirementEngineAggregateCounters(unknown),
	}
	for i, r := range named {
		if r != (retirementEngineCount{Symbol: catalog[i]}) {
			return nil, errEngineRetirementSigning
		}
		a.Rows = append(a.Rows, retirementRow{Symbol: r.Symbol, Counters: retirementEngineAggregateCounters(r)})
	}
	body, e := json.Marshal(a)
	if e != nil || len(body) == 0 || len(body) > 16<<10 {
		return nil, errEngineRetirementSigning
	}
	return body, nil
}

func verifyPreparedRetirementEngineSignature(p retirementEngineSigningPins, body, signature []byte, now time.Time) error {
	if now.IsZero() || now.Unix() >= p.ExpiresUnix || !validOperatorPublicKey(p.PublicKey) ||
		len(body) == 0 || len(body) > 16<<10 ||
		!ed25519.Verify(ed25519.PublicKey(p.PublicKey), append([]byte(retirementAttestationDomain), body...), signature) {
		return errEngineRetirementSigning
	}
	return nil
}

// Real read-only source collection plus independent explicitly injected signer.
// No startup, listener, signer implementation, key creation, database grant,
// or all-source retirement/activation is introduced. Signer implementations
// must respect the supplied context; no successful result survives expiry or
// cancellation. The separately approved full v1 pins/bundle verifier remains
// mandatory for any later cross-source consistency review.
func collectRetirementEngineSignedAggregate(ctx context.Context, pool *pgxpool.Pool, fencePinsRaw []byte,
	approvedFenceSHA string, sealed retirementEngineSignedFence, signingPinsRaw []byte, approvedSigningSHA string,
	signer retirementEngineAggregateSigner) (retirementEnvelope, retirementEngineEvidence, error) {
	var empty retirementEnvelope
	var emptyEvidence retirementEngineEvidence
	if ctx == nil || ctx.Err() != nil || pool == nil || signer == nil ||
		len(fencePinsRaw) == 0 || len(fencePinsRaw) > 8192 || len(signingPinsRaw) == 0 || len(signingPinsRaw) > 8192 ||
		len(sealed.Signature) != ed25519.SignatureSize || len(sealed.Fence.Symbols) != 10 {
		return empty, emptyEvidence, errEngineRetirementSigning
	}
	// Snapshot caller-owned buffers before validation and remote signing. As
	// with any Go slice, the caller must not write concurrently during capture.
	fencePinsRaw, signingPinsRaw = bytes.Clone(fencePinsRaw), bytes.Clone(signingPinsRaw)
	sealed.Signature = bytes.Clone(sealed.Signature)
	sealed.Fence.Symbols = slices.Clone(sealed.Fence.Symbols)
	now := time.Now().UTC()
	p, e := verifyRetirementEngineSigningPins(signingPinsRaw, approvedSigningSHA, fencePinsRaw, approvedFenceSHA, sealed, now)
	if e != nil {
		return empty, emptyEvidence, errEngineRetirementSigning
	}
	deadline := time.Unix(p.ExpiresUnix, 0)
	if maximum := now.Add(10 * time.Second); maximum.Before(deadline) {
		deadline = maximum
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// Retain the existing collector's exact shorter read budget.
	o, e := collectRetirementEngineCounts(bounded, pool, fencePinsRaw, approvedFenceSHA, sealed, now)
	if e != nil || bounded.Err() != nil {
		return empty, emptyEvidence, errEngineRetirementSigning
	}
	observed := time.Now().UTC()
	body, e := prepareRetirementEngineAggregate(sealed.Fence, o, observed)
	if e != nil || bounded.Err() != nil || observed.Unix() >= p.ExpiresUnix {
		return empty, emptyEvidence, errEngineRetirementSigning
	}
	sig, e := signer.SignEngineRetirementAggregate(bounded, bytes.Clone(body))
	if e != nil || len(sig) != ed25519.SignatureSize {
		return empty, emptyEvidence, errEngineRetirementSigning
	}
	sig = bytes.Clone(sig)
	after := time.Now().UTC()
	if bounded.Err() != nil || after.Before(observed) ||
		verifyPreparedRetirementEngineSignature(p, body, sig, after) != nil {
		return empty, emptyEvidence, errEngineRetirementSigning
	}
	return retirementEnvelope{Body: body, Signature: bytes.Clone(sig)},
		retirementEngineEvidence{FencePinsJSON: bytes.Clone(fencePinsRaw), Fence: sealed, Observation: o}, nil
}
