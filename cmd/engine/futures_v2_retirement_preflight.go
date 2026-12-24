package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/dex/matching-engine/internal/models"
)

const retirementPreflightCommand = "--futures-v2-retirement-preflight"
const retirementAttestationDomain = "BITDX_FUTURES_V2_RETIREMENT_AGGREGATE_V1\n"

var retirementRefusal = errors.New("V1 retirement evidence unavailable, incomplete, unresolved or not independently pinned")

var retirementSources = []struct {
	name     string
	counters []string
}{
	{"engine", []string{"workingOrders", "conditionalOrders", "openPositions", "liquidationPending", "missingSettledFills", "unresolvedClientSubmissions"}},
	{"wallet", []string{"orderHoldAtoms", "positionHoldAtoms", "feeHoldAtoms", "otherV1HoldAtoms", "unresolvedBalanceEffects", "unresolvedLiabilityAtoms"}},
	{"journal", []string{"pendingSettlementEffects", "blockedSettlementEffects", "pendingProtectionEffects", "pendingFundingEffects", "pendingWalletSync", "pendingDeliveryEffects", "pendingBotRequests"}},
}

// Pins must come from an independent previously approved operator packet,
// never from the source envelopes or a digest just generated from this input.
type retirementPins struct {
	Version          int
	Release          string
	ReleaseEpoch     int64
	LegacyGeneration int64
	FenceDigest      string
	FencedUnix       int64
	ExpiresUnix      int64
	Sources          []retirementSourcePin
}

type retirementSourcePin struct {
	Source, Head, SHA256 string
	PublicKey            []byte
}

type retirementEnvelope struct {
	Body, Signature []byte
}

type retirementBundle struct {
	Envelopes []retirementEnvelope
}

type retirementAggregate struct {
	Version          int
	Source, Release  string
	ReleaseEpoch     int64
	GenerationBefore int64
	GenerationAfter  int64
	FenceDigest      string
	HeadBefore       string
	HeadAfter        string
	ObservedUnix     int64
	Complete         bool
	LegacyFenced     bool
	Rows             []retirementRow
	Unattributed     map[string]*int64
}

type retirementRow struct {
	Symbol   string
	Counters map[string]*int64
}

type retirementReport struct {
	Status           string   `json:"status"`
	Release          string   `json:"release"`
	ReleaseEpoch     int64    `json:"releaseEpoch"`
	LegacyGeneration int64    `json:"legacyGeneration"`
	Contracts        []string `json:"contracts"`
	ReadOnly         bool     `json:"readOnly"`
	Retirement       bool     `json:"retirementPerformed"`
	V2Activation     bool     `json:"v2ActivationPerformed"`
}

func retirementContractCatalog() []string {
	var out []string
	for _, market := range currentMarkets {
		if market.market == models.Futures {
			out = append(out, market.symbol)
		}
	}
	slices.Sort(out)
	return out
}

func retirementAllExplicitZero(counts map[string]*int64, want []string) bool {
	if len(counts) != len(want) {
		return false
	}
	for _, k := range want {
		if p, ok := counts[k]; !ok || p == nil || *p != 0 {
			return false
		}
	}
	return true
}

func verifyV1RetirementExports(pinsRaw []byte, independentlyApprovedSHA string, bundleRaw []byte, now time.Time) (retirementReport, error) {
	var p retirementPins
	var b retirementBundle
	catalog := retirementContractCatalog()
	if len(catalog) != 10 || len(slices.Compact(slices.Clone(catalog))) != 10 ||
		!validStandardV2Digest(independentlyApprovedSHA) || independentlyApprovedSHA != standardV2PreflightDigest(pinsRaw) ||
		standardV2PreflightDecode(pinsRaw, &p) != nil || standardV2PreflightDecode(bundleRaw, &b) != nil ||
		p.Version != 1 || !v2DispatchID.MatchString(p.Release) || p.ReleaseEpoch < 1 || p.LegacyGeneration < 1 ||
		!validStandardV2Digest(p.FenceDigest) || p.FencedUnix <= 0 || p.FencedUnix > now.Unix() ||
		p.ExpiresUnix <= now.Unix() || p.ExpiresUnix-p.FencedUnix > 3600 ||
		len(p.Sources) != len(retirementSources) || len(b.Envelopes) != len(retirementSources) {
		return retirementReport{}, retirementRefusal
	}
	keys := make(map[string]struct{}, len(retirementSources))
	for i, want := range retirementSources {
		pin, envelope := p.Sources[i], b.Envelopes[i]
		if pin.Source != want.name || !validOperatorPublicKey(pin.PublicKey) ||
			!validStandardV2Digest(pin.Head) || !validStandardV2Digest(pin.SHA256) ||
			len(envelope.Body) == 0 || len(envelope.Body) > 16<<10 ||
			standardV2PreflightDigest(envelope.Body) != pin.SHA256 {
			return retirementReport{}, retirementRefusal
		}
		keyRef := string(pin.PublicKey)
		if _, duplicate := keys[keyRef]; duplicate {
			return retirementReport{}, retirementRefusal
		}
		keys[keyRef] = struct{}{}
		if !ed25519.Verify(ed25519.PublicKey(pin.PublicKey), append([]byte(retirementAttestationDomain), envelope.Body...), envelope.Signature) {
			return retirementReport{}, retirementRefusal
		}
		var a retirementAggregate
		if standardV2PreflightDecode(envelope.Body, &a) != nil {
			return retirementReport{}, retirementRefusal
		}
		canonical, err := json.Marshal(a)
		if err != nil || !bytes.Equal(canonical, envelope.Body) || a.Version != 1 ||
			a.Source != want.name || a.Release != p.Release || a.ReleaseEpoch != p.ReleaseEpoch ||
			a.GenerationBefore != p.LegacyGeneration || a.GenerationAfter != p.LegacyGeneration ||
			a.FenceDigest != p.FenceDigest || a.HeadBefore != pin.Head || a.HeadAfter != pin.Head ||
			a.ObservedUnix < p.FencedUnix || a.ObservedUnix > now.Unix() || now.Unix()-a.ObservedUnix > 300 ||
			!a.Complete || !a.LegacyFenced || len(a.Rows) != len(catalog) ||
			!retirementAllExplicitZero(a.Unattributed, want.counters) {
			return retirementReport{}, retirementRefusal
		}
		for j, row := range a.Rows {
			if row.Symbol != catalog[j] || !retirementAllExplicitZero(row.Counters, want.counters) {
				return retirementReport{}, retirementRefusal
			}
		}
	}
	return retirementReport{
		Status: "SIGNED_V1_ZERO_EXPORTS_VERIFIED_FOR_OPERATOR_REVIEW", Release: p.Release,
		ReleaseEpoch: p.ReleaseEpoch, LegacyGeneration: p.LegacyGeneration, Contracts: catalog, ReadOnly: true,
	}, nil
}

// The unsigned count projection is not another source signature. Correlate
// it only with independently pinned signed fence and aggregate evidence. An
// offline packet cannot establish that a database read or writer stop occurred.
type retirementEngineEvidence struct {
	FencePinsJSON []byte
	Fence         retirementEngineSignedFence
	Observation   retirementEngineCountExport
}

func verifyV1RetirementEngineEvidence(pinsRaw []byte, independentlyApprovedSHA string, bundleRaw, evidenceRaw []byte,
	independentFencePinsSHA string, now time.Time) (retirementReport, error) {
	report, err := verifyV1RetirementExports(pinsRaw, independentlyApprovedSHA, bundleRaw, now)
	if err != nil {
		return retirementReport{}, retirementRefusal
	}
	var p retirementPins
	var b retirementBundle
	var evidence retirementEngineEvidence
	if len(evidenceRaw) == 0 || len(evidenceRaw) > 64<<10 ||
		standardV2PreflightDecode(pinsRaw, &p) != nil ||
		standardV2PreflightDecode(bundleRaw, &b) != nil ||
		standardV2PreflightDecode(evidenceRaw, &evidence) != nil ||
		verifyRetirementEngineFence(evidence.FencePinsJSON, independentFencePinsSHA, evidence.Fence, now) != nil {
		return retirementReport{}, retirementRefusal
	}
	canonical, err := json.Marshal(evidence)
	var fencePins retirementEngineFencePins
	var engine retirementAggregate
	f, o := evidence.Fence.Fence, evidence.Observation
	if err != nil || !bytes.Equal(canonical, evidenceRaw) ||
		standardV2PreflightDecode(evidence.FencePinsJSON, &fencePins) != nil ||
		standardV2PreflightDecode(b.Envelopes[0].Body, &engine) != nil ||
		f.Release != p.Release || f.ReleaseEpoch != p.ReleaseEpoch || f.LegacyGeneration != p.LegacyGeneration ||
		f.Fence != p.FenceDigest || f.FencedUnix != p.FencedUnix || f.Expires > p.ExpiresUnix ||
		f.ExpectedSourceHead != p.Sources[0].Head ||
		o.Version != 1 || o.Source != "engine" || o.Release != f.Release || o.ReleaseEpoch != f.ReleaseEpoch ||
		o.Fence != f.Fence || o.ExpectedAndVerifiedHead != f.ExpectedSourceHead ||
		!o.Unsigned || !o.EngineSourceOnly || !slices.Equal(o.UnverifiedSources, retirementEngineUnverifiedSources()) ||
		o.ObservedUnix != engine.ObservedUnix || o.ObservedUnix < f.FencedUnix || o.ObservedUnix >= f.Expires ||
		len(o.Rows) != len(report.Contracts) {
		return retirementReport{}, retirementRefusal
	}
	for _, pin := range p.Sources {
		if bytes.Equal(pin.PublicKey, fencePins.PublicKey) {
			return retirementReport{}, retirementRefusal
		}
	}
	rows := append(slices.Clone(o.Rows), o.Unattributed)
	named, unknown, err := validateRetirementEngineProjection(f, o.Checkpoint, rows)
	if err != nil {
		return retirementReport{}, retirementRefusal
	}
	// The signed engine aggregate already verified every engine counter zero.
	// Independently require the exact count projection to be all zero, including
	// UnresolvedEngineJournal, which v1's engine aggregate does not include.
	for i, row := range named {
		if row != (retirementEngineCount{Symbol: report.Contracts[i]}) {
			return retirementReport{}, retirementRefusal
		}
	}
	if unknown != (retirementEngineCount{}) {
		return retirementReport{}, retirementRefusal
	}
	report.Status = "SIGNED_V1_ZERO_EXPORTS_AND_PINNED_ENGINE_COUNTS_CORRELATED_FOR_OPERATOR_REVIEW"
	return report, nil
}

func runV1RetirementPreflight(args []string, now time.Time, stdout, stderr io.Writer) int {
	usage := "Usage: matching-engine " + retirementPreflightCommand + " --pins FILE --pins-sha256 APPROVED_DIGEST --bundle FILE [--engine-evidence FILE --engine-fence-pins-sha256 APPROVED_DIGEST]"
	if len(args) == 1 && args[0] == "--help" {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	flags := make(map[string]string, 5)
	if len(args) == 6 || len(args) == 10 {
		for i := 0; i < len(args); i += 2 {
			k, v := args[i], args[i+1]
			if (k != "--pins" && k != "--pins-sha256" && k != "--bundle" &&
				k != "--engine-evidence" && k != "--engine-fence-pins-sha256") || flags[k] != "" || v == "" {
				break
			}
			flags[k] = v
		}
	}
	withEngine := len(args) == 10
	if len(flags)*2 != len(args) || flags["--pins"] == "" || flags["--bundle"] == "" ||
		!validStandardV2Digest(flags["--pins-sha256"]) ||
		(withEngine && (flags["--engine-evidence"] == "" || !validStandardV2Digest(flags["--engine-fence-pins-sha256"]))) ||
		(!withEngine && (len(flags) != 3 || flags["--engine-evidence"] != "" || flags["--engine-fence-pins-sha256"] != "")) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	pins, pErr := readStandardV2PreflightFile(flags["--pins"], 8192)
	bundle, bErr := readStandardV2PreflightFile(flags["--bundle"], 72<<10)
	if pErr == nil && bErr == nil {
		r, e := verifyV1RetirementExports(pins, flags["--pins-sha256"], bundle, now)
		if withEngine {
			var raw []byte
			raw, e = readStandardV2PreflightFile(flags["--engine-evidence"], 64<<10)
			if e == nil {
				r, e = verifyV1RetirementEngineEvidence(pins, flags["--pins-sha256"], bundle, raw, flags["--engine-fence-pins-sha256"], now)
			}
		}
		if e == nil {
			// The process has no DB, wallets, Redis/Kafka, network listeners or
			// effect API. A valid report never retires V1 or enables V2.
			if e = json.NewEncoder(stdout).Encode(r); e == nil {
				return 0
			}
		}
	}
	fmt.Fprintln(stderr, retirementRefusal.Error()+". V1 retirement and V2 activation not performed.")
	return 1
}
