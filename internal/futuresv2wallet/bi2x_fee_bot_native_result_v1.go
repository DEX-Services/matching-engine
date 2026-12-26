package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

const (
	bi2xFeeBotNativeResultMaxV1 = 9 << 20
	bi2xFeeBotTerminalMaxV1     = 4 << 20
)

type BI2XFeeBotNativeTerminalLotV1 struct {
	LotID             string `json:"lotId"`
	EffectID          string `json:"effectId"`
	QtyRaw            int64  `json:"qtyRaw"`
	LotSHA256         string `json:"lotSha256"`
	FillReceiptSHA256 string `json:"fillReceiptSha256"`
}

// BI2XFeeBotNativeTerminalV1 is the exact separate same-XID receipt shape.
// It is not the earlier actor-blind V8 owner opening outcome.
type BI2XFeeBotNativeTerminalV1 struct {
	Version                 int                             `json:"version"`
	Kind                    string                          `json:"kind"`
	Lane                    string                          `json:"lane"`
	CustodyLane             string                          `json:"custodyLane"`
	PlanRef                 string                          `json:"planRef"`
	OuterPlanSHA256         string                          `json:"outerPlanSha256"`
	InnerPlanSHA256         string                          `json:"innerPlanSha256"`
	NativeProofSHA256       string                          `json:"nativeProofSha256"`
	ReleaseRef              string                          `json:"releaseRef"`
	ReleaseEpoch            int64                           `json:"releaseEpoch"`
	Symbol                  string                          `json:"symbol"`
	WriterID                string                          `json:"writerId"`
	WriterGeneration        int64                           `json:"writerGeneration"`
	RootRef                 string                          `json:"rootRef"`
	RootSHA256              string                          `json:"rootSha256"`
	DurableRootSHA256       string                          `json:"durableRootSha256"`
	BotID                   string                          `json:"botId"`
	OwnerID                 string                          `json:"ownerId"`
	Strategy                string                          `json:"strategy"`
	GrantRef                string                          `json:"grantRef"`
	GrantSHA256             string                          `json:"grantSha256"`
	RegistryWindowRef       string                          `json:"registryWindowRef"`
	RegistryWindowSHA256    string                          `json:"registryWindowSha256"`
	DurableChildClaimSHA256 string                          `json:"durableChildClaimSha256"`
	ChildPlanSHA256         string                          `json:"childPlanSha256"`
	CycleBindingSHA256      string                          `json:"cycleBindingSha256"`
	Slot                    int64                           `json:"slot"`
	WorkerID                string                          `json:"workerId"`
	WorkerGeneration        int64                           `json:"workerGeneration"`
	WorkerLeaseSHA256       string                          `json:"workerLeaseSha256"`
	ClientID                string                          `json:"clientId"`
	OrderID                 string                          `json:"orderId"`
	TransactionID           string                          `json:"transactionId"`
	DecisionUnix            int64                           `json:"decisionUnix"`
	TerminalDisposition     string                          `json:"terminalDisposition"`
	RequestedQtyRaw         int64                           `json:"requestedQtyRaw"`
	FilledQtyRaw            int64                           `json:"filledQtyRaw"`
	CanceledQtyRaw          int64                           `json:"canceledQtyRaw"`
	ActualTakerFeeRaw       int64                           `json:"actualTakerFeeRaw"`
	CustodyBeforeSHA256     string                          `json:"custodyBeforeSha256"`
	CustodyAfterSHA256      string                          `json:"custodyAfterSha256"`
	CustodyVersionBefore    int64                           `json:"custodyVersionBefore"`
	CustodyVersionAfter     int64                           `json:"custodyVersionAfter"`
	PreSourceSHA256         string                          `json:"preSourceSha256"`
	PreBookSHA256           string                          `json:"preBookSha256"`
	PostSourceSHA256        string                          `json:"postSourceSha256"`
	PostBookSHA256          string                          `json:"postBookSha256"`
	DispatchNo              int64                           `json:"dispatchNo"`
	NativeOutcomeSHA256     string                          `json:"nativeOutcomeSha256"`
	NativeEventSHA256       string                          `json:"nativeEventSha256"`
	Lots                    []BI2XFeeBotNativeTerminalLotV1 `json:"lots"`
}

type bi2xFeeBotNativeReturnV1 struct {
	Version                    int    `json:"version"`
	Kind                       string `json:"kind"`
	TerminalOriginalBytes      []byte `json:"terminalOriginalBytes"`
	NativeOutcomeOriginalBytes []byte `json:"nativeOutcomeOriginalBytes"`
	NativeEventOriginalBytes   []byte `json:"nativeEventOriginalBytes"`
	ArchiveSHA256              string `json:"archiveSha256"`
	ArchiveObservedMillis      int64  `json:"archiveObservedMillis"`
}

type bi2xFeeBotNativeEventV1 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	Kind             string `json:"kind"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	DispatchNo       int64  `json:"dispatchNo"`
	OuterPlanSHA256  string `json:"outerPlanSha256"`
	OutcomeSHA256    string `json:"outcomeSha256"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
}

type BI2XFeeBotNativeMatchedResultV1 struct {
	Terminal                   BI2XFeeBotNativeTerminalV1
	TerminalOriginalBytes      []byte
	NativeOutcomeOriginalBytes []byte
	NativeEventOriginalBytes   []byte
	ArchiveSHA256              string
	ArchiveObservedMillis      int64
}

func (v BI2XFeeBotVerifiedRetainedOpenV1) DeadlineMillis() (int64, bool) {
	x := v.candidate.originals
	o, err := DecodeBI2XFeeOpeningPlanV1(x.Outer)
	if err != nil || len(v.archive) == 0 {
		return 0, false
	}
	inner, err := DecodeBI2XAtomicPlanV1(o.InnerPlan)
	var grant BI2XFeeBotOpenGrantV1
	current, currentOK := v.current.ExpiryUnix()
	if err != nil || !currentOK || !ownerModeDecodeV3(x.Grant, &grant, bi2xFeeBotMaxDocumentV1) {
		return 0, false
	}
	d := min(min(grant.ExpiresUnix*1000, current*1000), inner.Mark.ExpiresMillis)
	return d, bi2xMillisV1(d)
}

// MatchNativeReturn is a typed parity check for one result obtained from the
// fixed private native transaction. It cannot prove that a transaction
// committed. A caller must not report success until that same transaction
// definitively commits, or independently reads its protected original.
func (v BI2XFeeBotVerifiedRetainedOpenV1) MatchNativeReturn(raw []byte) (BI2XFeeBotNativeMatchedResultV1, error) {
	fail := func() (BI2XFeeBotNativeMatchedResultV1, error) {
		return BI2XFeeBotNativeMatchedResultV1{}, ErrOwnerModeInvalidV3
	}
	if len(raw) == 0 || len(raw) > bi2xFeeBotNativeResultMaxV1 {
		return fail()
	}
	raw = bytes.Clone(raw)
	var ret bi2xFeeBotNativeReturnV1
	var t BI2XFeeBotNativeTerminalV1
	var event bi2xFeeBotNativeEventV1
	deadline, live := v.DeadlineMillis()
	if !live || !rnDecodeV1(raw, &ret, bi2xFeeBotNativeResultMaxV1) ||
		!feeReadOutcomeObjectV1(raw, &ret, strings.Fields("version kind terminalOriginalBytes nativeOutcomeOriginalBytes nativeEventOriginalBytes archiveSha256 archiveObservedMillis"), nil) ||
		ret.Version != 1 || ret.Kind != "BI2X_V8_BOT_OPEN_RETURN" || ret.ArchiveSHA256 != ownerModeDigestV3(v.archive) ||
		!bi2xMillisV1(ret.ArchiveObservedMillis) || ret.ArchiveObservedMillis >= deadline ||
		!rnDecodeV1(ret.TerminalOriginalBytes, &t, bi2xFeeBotTerminalMaxV1) ||
		!feeReadOutcomeObjectV1(ret.TerminalOriginalBytes, &t, strings.Fields("version kind lane custodyLane planRef outerPlanSha256 innerPlanSha256 nativeProofSha256 releaseRef releaseEpoch symbol writerId writerGeneration rootRef rootSha256 durableRootSha256 botId ownerId strategy grantRef grantSha256 registryWindowRef registryWindowSha256 durableChildClaimSha256 childPlanSha256 cycleBindingSha256 slot workerId workerGeneration workerLeaseSha256 clientId orderId transactionId decisionUnix terminalDisposition requestedQtyRaw filledQtyRaw canceledQtyRaw actualTakerFeeRaw custodyBeforeSha256 custodyAfterSha256 custodyVersionBefore custodyVersionAfter preSourceSha256 preBookSha256 postSourceSha256 postBookSha256 dispatchNo nativeOutcomeSha256 nativeEventSha256 lots"), nil) ||
		!bi2xFeeBotDocumentV1(t.Version, t.Kind, t.Lane, t.CustodyLane, "BI2X_V8_BOT_OPEN_ORIGINAL") ||
		t.NativeOutcomeSHA256 != ownerModeDigestV3(ret.NativeOutcomeOriginalBytes) || t.NativeEventSHA256 != ownerModeDigestV3(ret.NativeEventOriginalBytes) ||
		!rnDecodeV1(ret.NativeEventOriginalBytes, &event, 8192) ||
		!feeReadOutcomeObjectV1(ret.NativeEventOriginalBytes, &event, strings.Fields("version lane kind releaseRef releaseEpoch symbol dispatchNo outerPlanSha256 outcomeSha256 writerId writerGeneration"), nil) ||
		event.Version != 8 || event.Lane != BI2XFeeLaneV1 || event.Kind != "OPEN" {
		return fail()
	}
	x := v.candidate.originals
	var g BI2XFeeBotOpenGrantV1
	var r BI2XFeeBotRootV1
	if !ownerModeDecodeV3(x.Grant, &g, bi2xFeeBotMaxDocumentV1) || !ownerModeDecodeV3(x.Root, &r, bi2xFeeBotMaxDocumentV1) {
		return fail()
	}
	native, err := DecodeBI2XFeeNativeOutcomeWithRecipientsV8(ret.NativeOutcomeOriginalBytes, x.Outer, "OPEN", v.current)
	tx, xidErr := strconv.ParseUint(t.TransactionID, 10, 64)
	o, openingErr := DecodeBI2XFeeOpeningPlanV1(x.Outer)
	inner, innerErr := DecodeBI2XAtomicPlanV1(o.InnerPlan)
	if err != nil || xidErr != nil || openingErr != nil || innerErr != nil || tx < 3 || strconv.FormatUint(tx, 10) != t.TransactionID ||
		t.PlanRef != g.PlanRef || t.OuterPlanSHA256 != g.OuterPlanSHA256 || t.InnerPlanSHA256 != g.InnerPlanSHA256 || t.NativeProofSHA256 != g.NativeProofSHA256 ||
		t.ReleaseRef != g.ReleaseRef || t.ReleaseEpoch != g.ReleaseEpoch || t.Symbol != g.Symbol || t.WriterID != g.WriterID || t.WriterGeneration != g.WriterGeneration ||
		t.RootRef != g.RootRef || t.RootSHA256 != g.RootSHA256 || t.DurableRootSHA256 != g.DurableRootSHA256 || t.Strategy != r.Strategy ||
		t.BotID != g.BotID || t.OwnerID != g.OwnerID || t.GrantRef != g.GrantRef || t.GrantSHA256 != ownerModeDigestV3(x.Grant) ||
		t.RegistryWindowRef != g.RegistryWindowRef || t.RegistryWindowSHA256 != g.RegistryWindowSHA256 ||
		t.DurableChildClaimSHA256 != g.DurableChildClaimSHA256 || t.ChildPlanSHA256 != g.ChildPlanSHA256 || t.CycleBindingSHA256 != g.CycleBindingSHA256 || t.Slot != g.Slot ||
		t.WorkerID != g.WorkerID || t.WorkerGeneration != g.WorkerGeneration || t.WorkerLeaseSHA256 != g.WorkerLeaseSHA256 ||
		t.ClientID != g.ClientID || t.OrderID != g.OrderID || t.CustodyBeforeSHA256 != g.CustodySHA256 || t.CustodyVersionBefore != g.CustodyVersion ||
		t.PreSourceSHA256 != g.SourceSHA256 || t.PreBookSHA256 != g.BookSHA256 || !ownerModeDigestsV3(t.PostSourceSHA256, t.PostBookSHA256, t.CustodyAfterSHA256) ||
		t.PreSourceSHA256 == t.PostSourceSHA256 || t.PreBookSHA256 == t.PostBookSHA256 ||
		t.DispatchNo <= 0 || t.DispatchNo != event.DispatchNo || t.OuterPlanSHA256 != event.OuterPlanSHA256 || t.NativeOutcomeSHA256 != event.OutcomeSHA256 ||
		t.ReleaseRef != event.ReleaseRef || t.ReleaseEpoch != event.ReleaseEpoch || t.Symbol != event.Symbol || t.WriterID != event.WriterID || t.WriterGeneration != event.WriterGeneration ||
		ret.ArchiveObservedMillis < inner.Mark.ReadAtMillis || ret.ArchiveObservedMillis/1000 < g.IssuedUnix ||
		native.Disposition != "COMMITTED" || native.RefusalReason != "" || native.RestingQtyRaw != 0 ||
		t.RequestedQtyRaw != g.RequestedQtyRaw || t.RequestedQtyRaw != native.RequestedQtyRaw ||
		t.FilledQtyRaw != native.FilledQtyRaw || t.CanceledQtyRaw != native.CanceledQtyRaw || t.DecisionUnix != native.DecisionUnix ||
		t.DecisionUnix < ret.ArchiveObservedMillis/1000 || t.DecisionUnix >= g.ExpiresUnix ||
		t.Lots == nil || len(t.Lots) != len(inner.Plan.Fills) ||
		(t.FilledQtyRaw == 0 && (t.TerminalDisposition != "TERMINAL_ZERO_FILL" || t.ActualTakerFeeRaw != 0 || len(native.Postings) != 0)) ||
		(t.FilledQtyRaw > 0 && t.TerminalDisposition != "TERMINAL_WITH_FILL") ||
		!bi2xFeeBotMatchLotFactsV1(t, native) {
		return fail()
	}
	return BI2XFeeBotNativeMatchedResultV1{t, bytes.Clone(ret.TerminalOriginalBytes), bytes.Clone(ret.NativeOutcomeOriginalBytes), bytes.Clone(ret.NativeEventOriginalBytes), ret.ArchiveSHA256, ret.ArchiveObservedMillis}, nil
}

func bi2xFeeBotMatchLotFactsV1(t BI2XFeeBotNativeTerminalV1, native BI2XFeeNativeOutcomeV8) bool {
	type leg struct {
		Kind                string          `json:"kind"`
		OwnerID             string          `json:"ownerId"`
		OrderID             string          `json:"orderId"`
		Lot                 json.RawMessage `json:"lot"`
		CustodyVersionAfter int64           `json:"custodyVersionAfter"`
		CustodyAfterSHA256  string          `json:"custodySha256After"`
		FeeRaw              int64           `json:"feeRaw"`
	}
	expected := make(map[string]BI2XFeeBotNativeTerminalLotV1, len(t.Lots))
	var paid, highest int64
	var last string
	for _, x := range native.Receipts {
		if x.Role != "OWNER" && x.Role != "TAKER" {
			continue
		}
		var p leg // native decoder has already checked the complete raw receipt.
		if json.Unmarshal(x.OriginalBytes, &p) != nil || p.OwnerID != t.OwnerID || p.OrderID != t.OrderID || p.FeeRaw < 0 || paid > math.MaxInt64-p.FeeRaw {
			return false
		}
		paid += p.FeeRaw
		if p.CustodyVersionAfter > highest {
			highest, last = p.CustodyVersionAfter, p.CustodyAfterSHA256
		}
		if x.Role == "TAKER" && p.Kind == "OPEN_FILL" {
			var lot v8NativeLot
			if len(p.Lot) == 0 || json.Unmarshal(p.Lot, &lot) != nil || lot.ID == "" || expected[lot.ID].LotID != "" {
				return false
			}
			expected[lot.ID] = BI2XFeeBotNativeTerminalLotV1{lot.ID, x.EffectID, lot.Qty, ownerModeDigestV3(p.Lot), x.OriginalSHA256}
		}
	}
	if paid != t.ActualTakerFeeRaw || highest != t.CustodyVersionAfter || last != t.CustodyAfterSHA256 || len(expected) != len(t.Lots) {
		return false
	}
	prev := ""
	for _, l := range t.Lots {
		if l.LotID <= prev || l != expected[l.LotID] {
			return false
		}
		prev = l.LotID
	}
	return true
}
