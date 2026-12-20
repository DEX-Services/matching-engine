package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	"github.com/dex/matching-engine/internal/matching"
)

const standardV2PreflightCommand = "--futures-v2-preflight"

type standardV2PreflightPins struct {
	Version                                            int
	Topology, HostRef, HoldsDigest, CustodyApprovalRef string
	DryRun                                             standardV2DryRunPins
}
type standardV2PreflightHolds struct {
	Version                       int
	HostRef, Release, ApprovalRef string
	HeldSymbols                   []string
}
type standardV2PreflightCustody struct {
	Version                                                                                                         int
	Symbol, Release, Asset, WalletAuthorityRef, CustodyRef, CustodyApprovalRef, FundingReceiptRef, WalletCheckpoint string
	FundedRaw                                                                                                       int64
	Reconciled, SeparatelyHeld, NoCustomerFunds, SeparateFromBankruptcy                                             bool
}
type standardV2PreflightOutput struct {
	Symbol                           string `json:"symbol"`
	Release                          string `json:"release"`
	Stage                            string `json:"stage"`
	VerifiedHead                     string `json:"verifiedHead"`
	HostRef                          string `json:"reportedHostRef"`
	ReadOnly                         bool   `json:"readOnly"`
	V1HoldReleasePerformed           bool   `json:"v1HoldReleasePerformed"`
	V2ActivationPerformed            bool   `json:"v2ActivationPerformed"`
	DeploymentAuthorizedByPreflight  bool   `json:"deploymentAuthorizedByPreflight"`
	ReadyForHumanRollbackReview      bool   `json:"readyForHumanRollbackReview"`
	RequiresOperatorLiveVerification bool   `json:"requiresOperatorLiveVerification"`
}

func standardV2PreflightDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func standardV2PreflightDecode(raw []byte, out any) error {
	// JSON object keys must be unique even by case folding (the typed
	// decoder otherwise treats differently cased keys as the same field).
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	var read func(int) error
	read = func(depth int) error {
		if depth > 16 {
			return errV2DryRunProof
		}
		t, e := scan.Token()
		if e != nil {
			return e
		}
		d, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			keys := map[string]bool{}
			for scan.More() {
				t, e := scan.Token()
				key, ok := t.(string)
				if e != nil || !ok || keys[strings.ToLower(key)] {
					return errV2DryRunProof
				}
				keys[strings.ToLower(key)] = true
				if e := read(depth + 1); e != nil {
					return e
				}
			}
			t, e = scan.Token()
			if e != nil || t != json.Delim('}') {
				return errV2DryRunProof
			}
		case '[':
			for scan.More() {
				if e := read(depth + 1); e != nil {
					return e
				}
			}
			t, e = scan.Token()
			if e != nil || t != json.Delim(']') {
				return errV2DryRunProof
			}
		default:
			return errV2DryRunProof
		}
		return nil
	}
	if read(0) != nil {
		return errV2DryRunProof
	}
	if _, e := scan.Token(); e != io.EOF {
		return errV2DryRunProof
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return errV2DryRunProof
	}
	return nil
}

func runStandardV2Preflight(args []string, now time.Time, stdout, stderr io.Writer) int {
	// No env reads, .env loading, DSNs, TLS clients, listening ports, or
	// production service initialization from this path.
	fs := flag.NewFlagSet("matching-engine "+standardV2PreflightCommand, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var pinPath, pinSHA, evidencePath, holdsPath, custodyPath, release, symbol string
	flagNames := map[string]*string{
		"pins": &pinPath, "pins-sha256": &pinSHA, "evidence": &evidencePath, "holds": &holdsPath,
		"custody": &custodyPath, "release": &release, "symbol": &symbol,
	}
	for k, v := range flagNames {
		fs.StringVar(v, k, "", "required local preflight input")
	}
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: matching-engine %s --release REF --symbol CONTRACT --pins FILE --pins-sha256 APPROVED_DIGEST --holds FILE --custody FILE --evidence FILE\n", standardV2PreflightCommand)
	}
	if e := fs.Parse(args); errors.Is(e, flag.ErrHelp) {
		return 0
	} else if e != nil {
		return 2
	}
	if fs.NArg() != 0 || pinPath == "" || evidencePath == "" || holdsPath == "" || custodyPath == "" ||
		!validStandardV2Digest(pinSHA) || !v2DispatchID.MatchString(release) || !futuresv2scope.EligibleContract(symbol) {
		fs.Usage()
		return 2
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		k, _, eq := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if flagNames[k] == nil || seen[k] {
			fs.Usage()
			return 2
		}
		seen[k] = true
		if !eq {
			i++
		}
	}
	fail := func(why string) int {
		fmt.Fprintln(stderr, "V2 preflight refused: "+why+". No live action was taken.")
		return 1
	}
	pinRaw, e := readStandardV2PreflightFile(pinPath, 8192)
	var pins standardV2PreflightPins
	if e != nil || standardV2PreflightDigest(pinRaw) != pinSHA || standardV2PreflightDecode(pinRaw, &pins) != nil ||
		pins.Version != 1 || pins.Topology != "SINGLE_HOST_SINGLE_MATCHER" || !v2DispatchID.MatchString(pins.HostRef) ||
		!v2DispatchID.MatchString(pins.CustodyApprovalRef) || !validStandardV2Digest(pins.HoldsDigest) ||
		pins.DryRun.Symbol != symbol || pins.DryRun.Release != release {
		return fail("pinned release, exact contract or independent authority manifest is unavailable")
	}
	holdRaw, e := readStandardV2PreflightFile(holdsPath, 8192)
	if e != nil {
		return fail("approved V1 held-inventory export does not match")
	}
	held, e := verifyStandardV2HoldExport(holdRaw, pins)
	if e != nil {
		return fail("approved V1 held-inventory export does not match")
	}
	holdSet, e := matching.NewHeldFuturesContracts(held.HeldSymbols)
	if e != nil {
		return fail("invalid exact held-inventory export")
	}
	// A standalone shadow registry for verification, never connected to a
	// live service or retained after verification. No engine is started.
	shadow := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, holdSet)
	defer shadow.StopAll()
	evRaw, e := readStandardV2PreflightFile(evidencePath, 512*1024)
	var chain []standardV2DryRunEnvelope
	if e != nil || standardV2PreflightDecode(evRaw, &chain) != nil {
		return fail("signed cutover evidence is unavailable")
	}
	result, e := verifyStandardV2RolloutDryRun(pins.DryRun, now, shadow, chain)
	if e != nil {
		return fail("signed evidence, current head, V1 reconciliation or writer fence is unproved")
	}
	last := chain[len(chain)-1].State
	cashRaw, e := readStandardV2PreflightFile(custodyPath, 16*1024)
	if e != nil {
		return fail("approved custody export or separately funded ordinary clearing is unproved")
	}
	if _, e := verifyStandardV2CustodyExport(cashRaw, pins, last); e != nil {
		return fail("approved custody export or separately funded ordinary clearing is unproved")
	}
	out := standardV2PreflightOutput{Symbol: symbol, Release: release, Stage: result.Step, VerifiedHead: result.EvidenceDigest,
		HostRef: pins.HostRef, ReadOnly: true, ReadyForHumanRollbackReview: result.ReadyForHumanRollbackReview,
		RequiresOperatorLiveVerification: true}
	if json.NewEncoder(stdout).Encode(out) != nil {
		return fail("preflight output unavailable")
	}
	return 0
}

func verifyStandardV2CustodyExport(raw []byte, pins standardV2PreflightPins, last standardV2DryRunState) (standardV2PreflightCustody, error) {
	var c standardV2PreflightCustody
	if len(raw) == 0 || len(raw) > 16*1024 || standardV2PreflightDigest(raw) != last.CustodyDigest || standardV2PreflightDecode(raw, &c) != nil ||
		c.Version != 1 || c.Release != pins.DryRun.Release || c.Symbol != pins.DryRun.Symbol || c.WalletCheckpoint != last.WalletCheckpoint ||
		c.CustodyApprovalRef != pins.CustodyApprovalRef || c.Asset != "BI2XUSD" || c.FundedRaw <= 0 ||
		!c.Reconciled || !c.SeparatelyHeld || !c.NoCustomerFunds || !c.SeparateFromBankruptcy ||
		!v2DispatchID.MatchString(c.WalletAuthorityRef) || !v2DispatchID.MatchString(c.CustodyRef) || !v2DispatchID.MatchString(c.FundingReceiptRef) {
		return c, errV2DryRunProof
	}
	return c, nil
}

func verifyStandardV2HoldExport(raw []byte, pins standardV2PreflightPins) (standardV2PreflightHolds, error) {
	var held standardV2PreflightHolds
	if len(raw) == 0 || len(raw) > 8192 || standardV2PreflightDigest(raw) != pins.HoldsDigest || standardV2PreflightDecode(raw, &held) != nil ||
		held.Version != 1 || held.HostRef != pins.HostRef || held.Release != pins.DryRun.Release || held.ApprovalRef != pins.DryRun.ApprovalRef {
		return held, errV2DryRunProof
	}
	return held, nil
}
