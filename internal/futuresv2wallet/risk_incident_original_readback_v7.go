package futuresv2wallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
)

const RiskIncidentOriginalReadMaxV7 = 32 << 20
const RiskIncidentOriginalReadPathV7 = "/internal/v7/futures/risk/incident/original"

// One independently pre-admitted current scope and original whole incident.
// No caller-selected original effect and no new signature or economic authority.
type RiskIncidentCheckpointPinV7 struct {
	Symbol         string `json:"symbol"`
	CheckpointRef  string `json:"checkpointRef"`
	ManifestSHA256 string `json:"manifestSha256"`
}
type RiskIncidentOriginalReadScopeV7 struct {
	ApprovalRef               string                        `json:"approvalRef"`
	ApprovalSHA256            string                        `json:"approvalSha256"`
	ReleaseRef                string                        `json:"releaseRef"`
	ReleaseEpoch              int64                         `json:"releaseEpoch"`
	Lane                      string                        `json:"lane"`
	Symbol                    string                        `json:"symbol"`
	WriterID                  string                        `json:"writerId"`
	WriterGeneration          int64                         `json:"writerGeneration"`
	LeaseSHA256               string                        `json:"leaseSha256"`
	IncidentID                string                        `json:"incidentId"`
	StartSHA256               string                        `json:"startSha256"`
	ExpectedSequence          int64                         `json:"expectedSequence"`
	ExpectedLastReceiptSHA256 string                        `json:"expectedLastReceiptSha256"`
	CheckpointRoster          []RiskIncidentCheckpointPinV7 `json:"checkpointRoster"`
	ExpiresUnix               int64                         `json:"expiresUnix"`
}

func (s RiskIncidentOriginalReadScopeV7) Valid() bool {
	if !ownerModeIDsV3(s.ApprovalRef, s.ReleaseRef, s.WriterID, s.IncidentID) || !ownerModeDigestsV3(s.ApprovalSHA256, s.LeaseSHA256, s.StartSHA256) || s.ReleaseEpoch < 1 || s.WriterGeneration < 1 || s.ExpectedSequence < 0 || s.ExpectedSequence > 8192 || s.ExpiresUnix <= 0 || s.ExpiresUnix > 999999999999 || (s.ExpectedSequence == 0 && s.ExpectedLastReceiptSHA256 != "") || (s.ExpectedSequence > 0 && !ownerModeDigestsV3(s.ExpectedLastReceiptSHA256)) {
		return false
	}
	symbols := []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	if s.Lane == "BI2X_ONLY" && s.Symbol == "BI2X-BI2XUSD" {
		symbols = []string{s.Symbol}
	} else if s.Lane != "STOCK_NINE" || !ownerModeStockV3(s.Symbol) {
		return false
	}
	if len(s.CheckpointRoster) != len(symbols) {
		return false
	}
	refs, digests := map[string]bool{}, map[string]bool{}
	for k, c := range s.CheckpointRoster {
		if c.Symbol != symbols[k] || !ownerModeIDsV3(c.CheckpointRef) || !ownerModeDigestsV3(c.ManifestSHA256) || refs[c.CheckpointRef] || digests[c.ManifestSHA256] {
			return false
		}
		refs[c.CheckpointRef] = true
		digests[c.ManifestSHA256] = true
	}
	return true
}

// Own a bounded checkpoint roster before using any independently pinned fields.
func OwnRiskIncidentOriginalReadScopeV7(s RiskIncidentOriginalReadScopeV7) (RiskIncidentOriginalReadScopeV7, bool) {
	if len(s.CheckpointRoster) == 0 || len(s.CheckpointRoster) > 9 {
		return RiskIncidentOriginalReadScopeV7{}, false
	}
	s.CheckpointRoster = append([]RiskIncidentCheckpointPinV7{}, s.CheckpointRoster...)
	if !s.Valid() {
		return RiskIncidentOriginalReadScopeV7{}, false
	}
	return s, true
}

type RiskIncidentOriginalReadRequestV7 struct {
	Symbol     string `json:"symbol"`
	IncidentID string `json:"incidentId"`
}
type RiskIncidentOriginalLedgerHeadV7 struct {
	Sequence                int64  `json:"sequence"`
	RemainingQtyRaw         int64  `json:"remainingQtyRaw"`
	ActualTradingDeficitRaw string `json:"actualTradingDeficitRaw"`
	UnpaidFeeRaw            string `json:"unpaidFeeRaw"`
	CumulativeCoverageRaw   string `json:"cumulativeCoverageRaw"`
	CompletionSHA256        string `json:"completionSha256"`
	SourceSequence          int64  `json:"sourceSequence"`
	SourceSHA256            string `json:"sourceSha256"`
	BookSequence            int64  `json:"bookSequence"`
	BookSHA256              string `json:"bookSha256"`
	LastReceiptSHA256       string `json:"lastReceiptSha256"`
}
type RiskIncidentCurrentCheckpointReadV7 struct {
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	LeaseSHA256      string `json:"leaseSha256"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	DispatchNo       int64  `json:"dispatchNo"`
	CheckpointRef    string `json:"checkpointRef"`
	ManifestSHA256   string `json:"manifestSha256"`
	Manifest         []byte `json:"manifest"`
	SignerRef        string `json:"signerRef"`
	SignerKeyDigest  []byte `json:"signerKeyDigest"`
	Signature        []byte `json:"signature"`
}
type riskIncidentCheckpointManifestV7 struct {
	Version                         int
	NamespaceRef, Lane, ReleaseRef  string
	ReleaseEpoch                    int64
	Symbol, CheckpointRef, WriterID string
	Generation                      int64
	LeaseSHA256                     string
	SourceSequence                  int64
	SourceSHA256                    string
	BookSequence                    int64
	BookSHA256                      string
	IssuedMS, ExpiresMS             int64
	PriorCheckpointRef              string
}
type RiskNativeFundedReadV7 struct {
	OriginalBytes           []byte `json:"originalBytes"`
	FundedPlanBytes         []byte `json:"fundedPlanBytes"`
	FundedPlanSigner        string `json:"fundedPlanSigner"`
	FundedPlanKey           []byte `json:"fundedPlanKey"`
	FundedPlanSignature     []byte `json:"fundedPlanSignature"`
	WillingConsentBytes     []byte `json:"willingConsentBytes"`
	WillingConsentKey       []byte `json:"willingConsentKey"`
	WillingConsentSignature []byte `json:"willingConsentSignature"`
	TimingPostingBytes      []byte `json:"timingPostingBytes"`
	OriginalReceiptDigest   []byte `json:"originalReceiptDigest"`
	SourceWitnessDigest     []byte `json:"sourceWitnessDigest"`
}
type RiskNativeTerminalOriginalReadV7 struct {
	MarkerOriginal      []byte `json:"markerOriginal"`
	MarkerPlan          []byte `json:"markerPlan"`
	MarkerKey           []byte `json:"markerKey"`
	MarkerSignature     []byte `json:"markerSignature"`
	TerminalProof       []byte `json:"terminalProof"`
	TerminalSignerRef   string `json:"terminalSignerRef"`
	TerminalKey         []byte `json:"terminalKey"`
	TerminalSignature   []byte `json:"terminalSignature"`
	MatchingOriginal    []byte `json:"matchingOriginal"`
	AttemptRoster       []byte `json:"attemptRoster"`
	PriorRoster         []byte `json:"priorRoster"`
	ReceiptDigest       []byte `json:"receiptDigest"`
	SourceWitnessDigest []byte `json:"sourceWitnessDigest"`
}
type RiskNativePayableOriginalReadV7 struct {
	PayableRef              string `json:"payableRef"`
	OriginalBytes           []byte `json:"originalBytes"`
	PayablePlanBytes        []byte `json:"payablePlanBytes"`
	PayableKey              []byte `json:"payableKey"`
	PayableSignature        []byte `json:"payableSignature"`
	BeneficiaryConsentBytes []byte `json:"beneficiaryConsentBytes"`
	BeneficiaryKey          []byte `json:"beneficiaryKey"`
	BeneficiarySignature    []byte `json:"beneficiarySignature"`
	CurrentTotalRaw         string `json:"currentTotalRaw"`
	CurrentPaidRaw          string `json:"currentPaidRaw"`
	CurrentOutstandingRaw   string `json:"currentOutstandingRaw"`
	CurrentRevision         int64  `json:"currentRevision"`
	OriginalReceiptDigest   []byte `json:"originalReceiptDigest"`
	SourceWitnessDigest     []byte `json:"sourceWitnessDigest"`
}
type RiskNativePayableDisbursementReadV7 struct {
	AllocationOriginal         []byte `json:"allocationOriginal"`
	AllocationKey              []byte `json:"allocationKey"`
	AllocationSignature        []byte `json:"allocationSignature"`
	CoverageOriginal           []byte `json:"coverageOriginal"`
	SinkDebitOriginal          []byte `json:"sinkDebitOriginal"`
	BeneficiaryPostingOriginal []byte `json:"beneficiaryPostingOriginal"`
	ClearingCollectionOriginal []byte `json:"clearingCollectionOriginal"`
	ReceiptDigest              []byte `json:"receiptDigest"`
	SourceWitnessDigest        []byte `json:"sourceWitnessDigest"`
}

type RiskIncidentOperationReadV7 struct {
	PlanOriginal    []byte `json:"planOriginal"`
	PlanProofDigest []byte `json:"planProofDigest"`
	SignerRef       string `json:"signerRef"`
	KeyDigest       []byte `json:"keyDigest"`
	Signature       []byte `json:"signature"`
}
type RiskIncidentPairedReadV7 struct {
	ComponentOriginal []byte `json:"componentOriginal"`
	RiskIncidentOperationReadV7
}
type RiskIncidentCompositionReadV7 struct {
	ApprovalOriginal            []byte `json:"approvalOriginal"`
	SignerRef                   string `json:"signerRef"`
	KeyDigest                   []byte `json:"keyDigest"`
	Signature                   []byte `json:"signature"`
	CheckpointRosterOriginal    []byte `json:"checkpointRosterOriginal"`
	CheckpointRosterProofDigest []byte `json:"checkpointRosterProofDigest"`
}
type RiskIncidentCoverageReadV7 struct {
	PostingOriginal []byte `json:"postingOriginal"`
	PlanOriginal    []byte `json:"planOriginal"`
	SignerRef       string `json:"signerRef"`
	KeyDigest       []byte `json:"keyDigest"`
	Signature       []byte `json:"signature"`
}
type riskIncidentSameXIDWitnessV7 struct {
	EffectID                        string `json:"effectId"`
	OriginalReceiptSHA256           string `json:"originalReceiptSha256"`
	NativeFactsSHA256               string `json:"nativeFactsSha256"`
	ActualNativeSourceWitnessSHA256 string `json:"actualNativeSourceWitnessSha256"`
	TxID                            string `json:"txId"`
}
type RiskIncidentOriginalEntryV7 struct {
	Sequence             int64                                 `json:"sequence"`
	OriginalReceipt      []byte                                `json:"originalReceipt"`
	NativeFacts          []byte                                `json:"nativeFacts"`
	SameXIDWitness       []byte                                `json:"sameXIDWitness"`
	SourceWitness        []byte                                `json:"sourceWitness"`
	CurrentRank          []byte                                `json:"currentRank"`
	ApprovalOriginal     []byte                                `json:"approvalOriginal"`
	ApprovalSignerRef    string                                `json:"approvalSignerRef"`
	ApprovalKeyDigest    []byte                                `json:"approvalKeyDigest"`
	ApprovalSignature    []byte                                `json:"approvalSignature"`
	EffectID             string                                `json:"effectId"`
	Kind                 string                                `json:"kind"`
	NativeTxID           string                                `json:"nativeTxID"`
	PreSource            []byte                                `json:"preSource"`
	PreBook              []byte                                `json:"preBook"`
	PostSource           []byte                                `json:"postSource"`
	PostBook             []byte                                `json:"postBook"`
	Outbox               []byte                                `json:"outbox"`
	Funded               *RiskNativeFundedReadV7               `json:"funded"`
	Marker               *RiskNativeTerminalOriginalReadV7     `json:"marker"`
	Paired               *RiskIncidentPairedReadV7             `json:"paired"`
	Operation            *RiskIncidentOperationReadV7          `json:"operation"`
	Composition          RiskIncidentCompositionReadV7         `json:"composition"`
	Coverage             *RiskIncidentCoverageReadV7           `json:"coverage"`
	DeferredTimingSHA256 *string                               `json:"deferredTimingSha256"`
	Disbursements        []RiskNativePayableDisbursementReadV7 `json:"disbursements"`
}

// Exact original claim shape retained by the actual native V7 row.
type riskIncidentPayableOriginalV7 struct {
	Version                                                                                                                                                                                       int
	PayableRef, EffectID, IncidentID, Lane, ReleaseRef                                                                                                                                            string
	ReleaseEpoch                                                                                                                                                                                  int64
	Symbol, Asset, RecipientKind, RecipientOwner, SourceLotID, CustodyRef, FundingRef, FundingSHA256, PlanSHA256, InitialCashPostingSHA256, GrossClaimRaw, ImmediateCreditRaw, DeferredPayableRaw string
	Nonspendable                                                                                                                                                                                  bool
	NativeTxID                                                                                                                                                                                    string
}
type RiskIncidentOriginalReadbackV7 struct {
	Version          int                                   `json:"version"`
	Lane             string                                `json:"lane"`
	ReleaseRef       string                                `json:"releaseRef"`
	ReleaseEpoch     int64                                 `json:"releaseEpoch"`
	Symbol           string                                `json:"symbol"`
	IncidentID       string                                `json:"incidentId"`
	WriterID         string                                `json:"writerId"`
	WriterGeneration int64                                 `json:"writerGeneration"`
	LeaseSHA256      string                                `json:"leaseSha256"`
	ReadExpiresUnix  int64                                 `json:"readExpiresUnix"`
	StartOriginal    []byte                                `json:"startOriginal"`
	StartSignerRef   string                                `json:"startSignerRef"`
	StartKeyDigest   []byte                                `json:"startKeyDigest"`
	StartSignature   []byte                                `json:"startSignature"`
	LedgerHead       RiskIncidentOriginalLedgerHeadV7      `json:"ledgerHead"`
	CurrentHeads     []RiskIncidentCurrentCheckpointReadV7 `json:"currentHeads"`
	CurrentSource    []byte                                `json:"currentSource"`
	CurrentBook      []byte                                `json:"currentBook"`
	Originals        []RiskIncidentOriginalEntryV7         `json:"originals"`
	Payables         []RiskNativePayableOriginalReadV7     `json:"payables"`
}

func riskIncidentBytesV7(b []byte, max int) bool { return len(b) > 0 && len(b) <= max }
func riskIncidentKeyDigestV7(b []byte) bool      { return len(b) == 32 && !bytes.Equal(b, make([]byte, 32)) }
func riskIncidentSignerV7(ref string, key, sig []byte) bool {
	return ownerModeIDsV3(ref) && riskIncidentKeyDigestV7(key) && len(sig) == 64
}
func riskIncidentOriginalRefsV7(rec, wit []byte, e RiskIncidentOriginalEntryV7) bool {
	return len(rec) == 32 && len(wit) == 32 && bytes.Equal(rec, sha256RawRiskIncidentV7(e.OriginalReceipt)) && bytes.Equal(wit, sha256RawRiskIncidentV7(e.SourceWitness))
}
func sha256RawRiskIncidentV7(raw []byte) []byte { h := sha256.Sum256(raw); return h[:] }
func riskIncidentReadCurrentV7(v RiskIncidentOriginalReadbackV7, s RiskIncidentOriginalReadScopeV7) bool {
	if len(v.CurrentHeads) != len(s.CheckpointRoster) || !riskIncidentBytesV7(v.CurrentSource, 2097152) || !riskIncidentBytesV7(v.CurrentBook, 524288) {
		return false
	}
	target := false
	namespace, signerRef := "", ""
	var signerKey []byte
	for k, h := range v.CurrentHeads {
		pin := s.CheckpointRoster[k]
		var m riskIncidentCheckpointManifestV7
		if !riskIncidentBytesV7(h.Manifest, 8192) || !riskIncidentSignerV7(h.SignerRef, h.SignerKeyDigest, h.Signature) || h.Symbol != pin.Symbol || h.CheckpointRef != pin.CheckpointRef || h.ManifestSHA256 != pin.ManifestSHA256 || ownerModeDigestV3(h.Manifest) != pin.ManifestSHA256 || !rnDecodeV1(h.Manifest, &m, 8192) || m.Version != 7 || m.Lane != s.Lane || m.ReleaseRef != s.ReleaseRef || m.ReleaseEpoch != s.ReleaseEpoch || m.Symbol != h.Symbol || m.CheckpointRef != h.CheckpointRef || m.WriterID != h.WriterID || m.Generation != h.WriterGeneration || m.LeaseSHA256 != h.LeaseSHA256 || m.SourceSequence != h.SourceSequence || m.BookSequence != h.BookSequence || m.SourceSHA256 != h.SourceSHA256 || m.BookSHA256 != h.BookSHA256 || h.SourceSequence <= 0 || h.BookSequence <= 0 || h.DispatchNo < 0 || h.WriterGeneration <= 0 || m.IssuedMS <= 0 || m.ExpiresMS <= m.IssuedMS || m.ExpiresMS < s.ExpiresUnix*1000 || !ownerModeIDsV3(m.NamespaceRef, h.WriterID) || !ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256) {
			return false
		}
		if k == 0 {
			namespace, signerRef, signerKey = m.NamespaceRef, h.SignerRef, h.SignerKeyDigest
		} else if namespace != m.NamespaceRef || signerRef != h.SignerRef || !bytes.Equal(signerKey, h.SignerKeyDigest) {
			return false
		}
		if h.Symbol == s.Symbol {
			if target || h.WriterID != s.WriterID || h.WriterGeneration != s.WriterGeneration || h.LeaseSHA256 != s.LeaseSHA256 || h.SourceSHA256 != ownerModeDigestV3(v.CurrentSource) || h.BookSHA256 != ownerModeDigestV3(v.CurrentBook) {
				return false
			}
			target = true
		}
	}
	return target
}
func riskIncidentOriginalEntryV7(e RiskIncidentOriginalEntryV7, s RiskIncidentOriginalReadScopeV7, scope RiskNativeScopeV1, seq int64) bool {
	for _, a := range []struct {
		b   []byte
		max int
	}{{e.OriginalReceipt, 32768}, {e.NativeFacts, 65536}, {e.SameXIDWitness, 8192}, {e.SourceWitness, 65536}, {e.ApprovalOriginal, 16384}, {e.PreSource, 2097152}, {e.PreBook, 524288}, {e.PostSource, 2097152}, {e.PostBook, 524288}, {e.Outbox, 16384}, {e.Composition.ApprovalOriginal, 32768}, {e.Composition.CheckpointRosterOriginal, 65536}} {
		if !riskIncidentBytesV7(a.b, a.max) {
			return false
		}
	}
	if e.CurrentRank != nil && !riskIncidentBytesV7(e.CurrentRank, 4194304) {
		return false
	}
	if e.Sequence != seq || !ownerModeIDsV3(e.EffectID) || !riskIncidentSignerV7(e.ApprovalSignerRef, e.ApprovalKeyDigest, e.ApprovalSignature) || !riskIncidentSignerV7(e.Composition.SignerRef, e.Composition.KeyDigest, e.Composition.Signature) || !riskIncidentKeyDigestV7(e.Composition.CheckpointRosterProofDigest) || e.Disbursements == nil || len(e.Disbursements) > 8192 {
		return false
	}
	if e.Kind != "LIQUIDATION" && e.Kind != "LIQUIDATION_COMPLETE" && e.Kind != "ADL" && e.Kind != "RESERVE" {
		return false
	}
	var r RiskNativeReceiptV1
	var f RiskNativeFactsV1
	var ev riskDeferredOriginalEventV7
	if !rnDecodeV1(e.OriginalReceipt, &r, 32768) || !rnDecodeV1(e.NativeFacts, &f, 65536) || !rnDecodeV1(e.Outbox, &ev, 16384) || r.Version != 1 || f.Version != 1 || r.Scope != scope || f.Scope != scope || r.Sequence != seq || r.Kind != e.Kind || f.Kind != e.Kind || r.EffectID != e.EffectID || f.EffectID != e.EffectID || f.NativeTxID != e.NativeTxID || r.NativeFactsSHA256 != ownerModeDigestV3(e.NativeFacts) || f.NativeSourceWitnessSHA256 != ownerModeDigestV3(e.SourceWitness) || f.IndependentSettlementApprovalSHA256 != ownerModeDigestV3(e.ApprovalOriginal) {
		return false
	}
	var xid riskIncidentSameXIDWitnessV7
	if !rnDecodeV1(e.SameXIDWitness, &xid, 8192) || xid.EffectID != e.EffectID || xid.OriginalReceiptSHA256 != ownerModeDigestV3(e.OriginalReceipt) || xid.NativeFactsSHA256 != ownerModeDigestV3(e.NativeFacts) || xid.ActualNativeSourceWitnessSHA256 != ownerModeDigestV3(e.SourceWitness) || xid.TxID != e.NativeTxID {
		return false
	}
	if (e.CurrentRank == nil && r.RankSHA256 != "") || (e.CurrentRank != nil && r.RankSHA256 != ownerModeDigestV3(e.CurrentRank)) {
		return false
	}
	if f.BeforeHead.SourceSHA256 != ownerModeDigestV3(e.PreSource) || f.BeforeHead.BookSHA256 != ownerModeDigestV3(e.PreBook) || f.AfterHead.SourceSHA256 != ownerModeDigestV3(e.PostSource) || f.AfterHead.BookSHA256 != ownerModeDigestV3(e.PostBook) {
		return false
	}
	tx, ok := rnAmount(e.NativeTxID)
	if !ok || tx.Sign() <= 0 || ev.Version != 7 || ev.EffectID != e.EffectID || ev.IncidentID != s.IncidentID || ev.Lane != s.Lane || ev.ReleaseRef != s.ReleaseRef || ev.ReleaseEpoch != s.ReleaseEpoch || ev.Symbol != s.Symbol || ev.Kind != e.Kind || ev.NativeTxID != e.NativeTxID || ev.DispatchNo <= 0 || ev.GrantGeneration <= 0 || !ownerModeIDsV3(ev.GrantRef) || ev.OriginalReceiptSHA256 != ownerModeDigestV3(e.OriginalReceipt) || ev.ActualSourceWitnessSHA256 != ownerModeDigestV3(e.SourceWitness) || ev.ActualPostSourceSHA256 != ownerModeDigestV3(e.PostSource) || ev.ActualPostBookSHA256 != ownerModeDigestV3(e.PostBook) || ev.OriginalCompositionSHA256 != ownerModeDigestV3(e.Composition.ApprovalOriginal) || !ownerModeDigestsV3(ev.OriginalPlanSHA256) {
		return false
	}
	covered, ok := rnAmount(r.TradingCoveredRaw)
	added, aok := rnAmount(r.TradingDeficitAddedRaw)
	if !ok || !aok || (covered.Sign() > 0) != (e.Coverage != nil) ||
		(e.Kind == "LIQUIDATION" && (e.Funded == nil || e.Operation == nil || (added.Sign() > 0) != (e.DeferredTimingSHA256 != nil))) ||
		(e.Kind == "ADL" && ((e.Funded == nil) == (e.Paired == nil) || e.Operation == nil)) ||
		(e.Kind == "RESERVE" && (e.Coverage == nil || e.Paired != nil)) ||
		(e.Kind == "LIQUIDATION_COMPLETE" && (e.Paired != nil || e.Funded != nil || e.Coverage != nil)) ||
		(len(e.Disbursements) > 0 && e.Coverage == nil) {
		return false
	}
	if (e.Kind == "LIQUIDATION_COMPLETE") != (e.Marker != nil) {
		return false
	}
	if e.Operation != nil {
		o := e.Operation
		if !riskIncidentBytesV7(o.PlanOriginal, 32768) || !riskIncidentKeyDigestV7(o.PlanProofDigest) || !riskIncidentSignerV7(o.SignerRef, o.KeyDigest, o.Signature) || ev.OriginalPlanSHA256 != ownerModeDigestV3(o.PlanOriginal) {
			return false
		}
	}
	if e.Paired != nil {
		p := e.Paired
		if e.Funded != nil || e.Operation == nil || !riskIncidentBytesV7(p.ComponentOriginal, 65536) || !bytes.Equal(p.PlanOriginal, e.Operation.PlanOriginal) || !bytes.Equal(p.PlanProofDigest, e.Operation.PlanProofDigest) || p.SignerRef != e.Operation.SignerRef || !bytes.Equal(p.KeyDigest, e.Operation.KeyDigest) || !bytes.Equal(p.Signature, e.Operation.Signature) {
			return false
		}
	}
	if e.Funded != nil {
		v := e.Funded
		if !riskIncidentBytesV7(v.OriginalBytes, 65536) || !riskIncidentBytesV7(v.FundedPlanBytes, 32768) || !riskIncidentSignerV7(v.FundedPlanSigner, v.FundedPlanKey, v.FundedPlanSignature) || !riskIncidentOriginalRefsV7(v.OriginalReceiptDigest, v.SourceWitnessDigest, e) {
			return false
		}
		if e.Kind == "LIQUIDATION" {
			if !riskIncidentBytesV7(v.WillingConsentBytes, 16384) || !riskIncidentKeyDigestV7(v.WillingConsentKey) || len(v.WillingConsentSignature) != 64 {
				return false
			}
		} else if v.WillingConsentBytes != nil || v.WillingConsentKey != nil || v.WillingConsentSignature != nil {
			return false
		}
		if v.TimingPostingBytes != nil && !riskIncidentBytesV7(v.TimingPostingBytes, 16384) {
			return false
		}
	}
	if e.DeferredTimingSHA256 != nil && (e.Kind != "LIQUIDATION" || e.Funded == nil || e.Funded.TimingPostingBytes != nil || !ownerModeDigestsV3(*e.DeferredTimingSHA256)) {
		return false
	}
	if e.Marker != nil {
		v := e.Marker
		if !riskIncidentBytesV7(v.MarkerOriginal, 32768) || !riskIncidentBytesV7(v.MarkerPlan, 32768) || !riskIncidentKeyDigestV7(v.MarkerKey) || len(v.MarkerSignature) != 64 || !riskIncidentBytesV7(v.TerminalProof, 32768) || !riskIncidentSignerV7(v.TerminalSignerRef, v.TerminalKey, v.TerminalSignature) || !riskIncidentBytesV7(v.MatchingOriginal, 4194304) || !riskIncidentBytesV7(v.AttemptRoster, 4194304) || !riskIncidentBytesV7(v.PriorRoster, 4194304) || !riskIncidentOriginalRefsV7(v.ReceiptDigest, v.SourceWitnessDigest, e) || ev.OriginalPlanSHA256 != ownerModeDigestV3(v.MarkerPlan) {
			return false
		}
	}
	if e.Coverage != nil {
		v := e.Coverage
		if !riskIncidentBytesV7(v.PostingOriginal, 16384) || !riskIncidentBytesV7(v.PlanOriginal, 16384) || !riskIncidentSignerV7(v.SignerRef, v.KeyDigest, v.Signature) || (e.Kind == "RESERVE" && ev.OriginalPlanSHA256 != ownerModeDigestV3(v.PlanOriginal)) {
			return false
		}
	}
	for _, v := range e.Disbursements {
		if !riskIncidentBytesV7(v.AllocationOriginal, 4194304) || !riskIncidentKeyDigestV7(v.AllocationKey) || len(v.AllocationSignature) != 64 || !riskIncidentBytesV7(v.CoverageOriginal, 16384) || !riskIncidentBytesV7(v.SinkDebitOriginal, 16384) || !riskIncidentBytesV7(v.BeneficiaryPostingOriginal, 16384) || (v.ClearingCollectionOriginal != nil && !riskIncidentBytesV7(v.ClearingCollectionOriginal, 16384)) || !riskIncidentOriginalRefsV7(v.ReceiptDigest, v.SourceWitnessDigest, e) {
			return false
		}
	}
	return true
}

// Raw native scoped complete incident envelope only. Original signed
// evidence is retained byte for byte. No current authorization, verified
// financial result, inferred zero, or private Book adoption is returned.
func DecodeRiskIncidentOriginalReadbackV7(raw []byte, s RiskIncidentOriginalReadScopeV7) (RiskIncidentOriginalReadbackV7, error) {
	var z RiskIncidentOriginalReadbackV7
	fail := ErrRiskNativeIncidentV1
	var ok bool
	s, ok = OwnRiskIncidentOriginalReadScopeV7(s)
	if !ok || len(raw) == 0 || len(raw) > RiskIncidentOriginalReadMaxV7 {
		return z, fail
	}
	raw = bytes.Clone(raw)
	var v RiskIncidentOriginalReadbackV7
	if !rnDecodeV1(raw, &v, RiskIncidentOriginalReadMaxV7) || v.Version != 7 || v.Lane != s.Lane || v.ReleaseRef != s.ReleaseRef || v.ReleaseEpoch != s.ReleaseEpoch || v.Symbol != s.Symbol || v.IncidentID != s.IncidentID || v.WriterID != s.WriterID || v.WriterGeneration != s.WriterGeneration || v.LeaseSHA256 != s.LeaseSHA256 || v.ReadExpiresUnix != s.ExpiresUnix || !riskIncidentBytesV7(v.StartOriginal, 4194304) || ownerModeDigestV3(v.StartOriginal) != s.StartSHA256 || !riskIncidentSignerV7(v.StartSignerRef, v.StartKeyDigest, v.StartSignature) || !riskIncidentReadCurrentV7(v, s) || v.Originals == nil || v.Payables == nil || len(v.Payables) > 8192 {
		return z, fail
	}
	var start RiskNativeStartV1
	if !rnDecodeV1(v.StartOriginal, &start, 4194304) || start.Version != 1 || !rnScope(start.Scope) || start.Scope.IncidentID != s.IncidentID || start.Scope.ReleaseRef != s.ReleaseRef || start.Scope.ReleaseEpoch != s.ReleaseEpoch || start.Scope.Lane != s.Lane || start.Scope.Symbol != s.Symbol || start.Scope.Mode != "ISOLATED" {
		return z, fail
	}
	h := v.LedgerHead
	if h.Sequence != s.ExpectedSequence || h.LastReceiptSHA256 != s.ExpectedLastReceiptSHA256 || h.RemainingQtyRaw < 0 || h.SourceSequence < 1 || h.BookSequence < 1 || !ownerModeDigestsV3(h.SourceSHA256, h.BookSHA256) || int64(len(v.Originals)) != h.Sequence || (h.CompletionSHA256 != "" && !ownerModeDigestsV3(h.CompletionSHA256)) {
		return z, fail
	}
	for _, x := range []string{h.ActualTradingDeficitRaw, h.UnpaidFeeRaw, h.CumulativeCoverageRaw} {
		if _, ok := rnAmount(x); !ok {
			return z, fail
		}
	}
	if h.Sequence == 0 && h.CompletionSHA256 != "" {
		return z, fail
	}
	seen, txs := map[string]bool{}, map[string]bool{}
	receiptMap := map[string]RiskIncidentOriginalEntryV7{}
	requiredClaims := map[string]int{}
	requiredDeficit, actualClaims := map[string]*big.Int{}, map[string]*big.Int{}
	seenClaimKind := map[string]bool{}
	completion := ""
	for k, e := range v.Originals {
		if !riskIncidentOriginalEntryV7(e, s, start.Scope, int64(k+1)) || seen[e.EffectID] || txs[e.NativeTxID] {
			return z, fail
		}
		seen[e.EffectID] = true
		txs[e.NativeTxID] = true
		digest := ownerModeDigestV3(e.OriginalReceipt)
		receiptMap[digest] = e
		if e.DeferredTimingSHA256 != nil {
			requiredClaims[e.EffectID] = 0
			var r RiskNativeReceiptV1
			if !rnDecodeV1(e.OriginalReceipt, &r, 32768) {
				return z, fail
			}
			d, ok := rnAmount(r.TradingDeficitAddedRaw)
			if !ok || d.Sign() <= 0 {
				return z, fail
			}
			requiredDeficit[e.EffectID] = d
			actualClaims[e.EffectID] = new(big.Int)
		}
		if e.Kind == "LIQUIDATION_COMPLETE" {
			if completion != "" {
				return z, fail
			}
			completion = digest
		}
		if (e.Kind == "ADL" || e.Kind == "RESERVE") && completion == "" {
			return z, fail
		}
		if e.Kind == "LIQUIDATION" && completion != "" {
			return z, fail
		}
	}
	if h.CompletionSHA256 != completion {
		return z, fail
	}
	if h.Sequence > 0 {
		last := v.Originals[len(v.Originals)-1]
		if ownerModeDigestV3(last.OriginalReceipt) != h.LastReceiptSHA256 || ownerModeDigestV3(last.PostSource) != h.SourceSHA256 || ownerModeDigestV3(last.PostBook) != h.BookSHA256 {
			return z, fail
		}
	}
	lastPay := ""
	for _, p := range v.Payables {
		if !ownerModeIDsV3(p.PayableRef) || p.PayableRef <= lastPay || !riskIncidentBytesV7(p.OriginalBytes, 16384) || !riskIncidentBytesV7(p.PayablePlanBytes, 16384) || !riskIncidentKeyDigestV7(p.PayableKey) || len(p.PayableSignature) != 64 || !riskIncidentBytesV7(p.BeneficiaryConsentBytes, 16384) || !riskIncidentKeyDigestV7(p.BeneficiaryKey) || len(p.BeneficiarySignature) != 64 || p.CurrentRevision <= 0 {
			return z, fail
		}
		e, ok := receiptMap[hex.EncodeToString(p.OriginalReceiptDigest)]
		if !ok || e.DeferredTimingSHA256 == nil || !riskIncidentOriginalRefsV7(p.OriginalReceiptDigest, p.SourceWitnessDigest, e) {
			return z, fail
		}
		var claim riskIncidentPayableOriginalV7
		if !rnDecodeV1(p.OriginalBytes, &claim, 16384) || claim.Version != 2 || claim.PayableRef != p.PayableRef || claim.EffectID != e.EffectID || claim.IncidentID != s.IncidentID || claim.ReleaseRef != s.ReleaseRef || claim.ReleaseEpoch != s.ReleaseEpoch || claim.Lane != s.Lane || claim.Symbol != s.Symbol || claim.Asset != "BI2XUSD" || !claim.Nonspendable || claim.NativeTxID != e.NativeTxID || (claim.RecipientKind != "BENEFICIARY" && claim.RecipientKind != "CLEARING") || claim.PlanSHA256 != ownerModeDigestV3(p.PayablePlanBytes) || !ownerModeIDsV3(claim.RecipientOwner, claim.SourceLotID, claim.CustodyRef, claim.FundingRef) || !ownerModeDigestsV3(claim.FundingSHA256, claim.InitialCashPostingSHA256) || seenClaimKind[e.EffectID+"\x00"+claim.RecipientKind] {
			return z, fail
		}
		seenClaimKind[e.EffectID+"\x00"+claim.RecipientKind] = true
		requiredClaims[e.EffectID]++
		if claim.DeferredPayableRaw != p.CurrentTotalRaw {
			return z, fail
		}
		total, t := rnAmount(p.CurrentTotalRaw)
		paid, pd := rnAmount(p.CurrentPaidRaw)
		out, o := rnAmount(p.CurrentOutstandingRaw)
		if !t || !pd || !o || total.Sign() <= 0 || rnAdd(paid, out).Cmp(total) != 0 {
			return z, fail
		}
		gross, gok := rnAmount(claim.GrossClaimRaw)
		cash, cok := rnAmount(claim.ImmediateCreditRaw)
		if !gok || !cok || rnAdd(cash, total).Cmp(gross) != 0 || actualClaims[e.EffectID] == nil {
			return z, fail
		}
		actualClaims[e.EffectID].Add(actualClaims[e.EffectID], total)
		lastPay = p.PayableRef
	}
	for effect, ct := range requiredClaims {
		if ct < 1 || ct > 2 || actualClaims[effect].Cmp(requiredDeficit[effect]) != 0 {
			return z, fail
		}
	}
	return v, nil
}
