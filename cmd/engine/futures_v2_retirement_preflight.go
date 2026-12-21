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
		if pin.Source != want.name || len(pin.PublicKey) != ed25519.PublicKeySize ||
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

func runV1RetirementPreflight(args []string, now time.Time, stdout, stderr io.Writer) int {
	usage := "Usage: matching-engine " + retirementPreflightCommand + " --pins FILE --pins-sha256 APPROVED_DIGEST --bundle FILE"
	if len(args) == 1 && args[0] == "--help" {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	flags := make(map[string]string, 3)
	if len(args) == 6 {
		for i := 0; i < 6; i += 2 {
			k, v := args[i], args[i+1]
			if (k != "--pins" && k != "--pins-sha256" && k != "--bundle") || flags[k] != "" || v == "" {
				break
			}
			flags[k] = v
		}
	}
	if len(flags) != 3 || !validStandardV2Digest(flags["--pins-sha256"]) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	pins, pErr := readStandardV2PreflightFile(flags["--pins"], 8192)
	bundle, bErr := readStandardV2PreflightFile(flags["--bundle"], 72<<10)
	if pErr == nil && bErr == nil {
		if r, e := verifyV1RetirementExports(pins, flags["--pins-sha256"], bundle, now); e == nil {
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
