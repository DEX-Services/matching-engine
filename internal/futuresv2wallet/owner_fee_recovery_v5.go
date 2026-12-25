package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"math/big"
	"strings"
)

const ownerFeeRecoveryReadMaxV5 = 10 << 20
const ownerFeeRecoverySourceMaxV5 = 2 << 20
const ownerFeeRecoveryConservationMaxV5 = 2 << 20

// Exact separately protected fee-aware current scope; stock zero-fee and
// BI2X verifiers cannot accept this lane or original witness. Distinct
// custody and signing authority must be established independently.
type OwnerFeeRecoveryPinV5 struct {
	OwnerModeRecoveryPinV3
	Lane string
}
type OwnerFeeRecoveryManifestV5 struct {
	Version               int    `json:"version"`
	Lane                  string `json:"lane"`
	SignerRef             string `json:"signerRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	OrderID               string `json:"orderId"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	InnerPlanSHA256       string `json:"innerPlanSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	ConservationSHA256    string `json:"conservationSha256"`
	ReaderSHA256          string `json:"readerSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ObservedUnix          int64  `json:"observedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}
type ownerFeeRecoveryReadV5 struct {
	Version               int    `json:"version"`
	Lane                  string `json:"lane"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	OutcomeBytes          string `json:"outcomeBytes"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	PostSourceBytes       string `json:"postSourceBytes"`
	PostBookBytes         string `json:"postBookBytes"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ConservationBytes     string `json:"conservationBytes"`
	ConservationSHA256    string `json:"conservationSha256"`
}

// Explicit fee Book row. No narrowing, omission or reinterpretation of its
// third held component as a zero-fee order. Matcher uses only actual order
// projection after this complete native fee image has verified.
type OwnerFeeRecoveryBookRowV5 struct {
	OwnerModeRecoveryBookRowV3
	HeldOpeningFeeRaw     int64  `json:"heldOpeningFeeRaw"`
	OpeningFeeTermsSHA256 string `json:"openingFeeTermsSha256"`
}
type ownerFeeRecoveryBookV5 struct {
	Version      int               `json:"version"`
	Lane         string            `json:"lane"`
	ReleaseRef   string            `json:"releaseRef"`
	ReleaseEpoch int64             `json:"releaseEpoch"`
	Symbol       string            `json:"symbol"`
	BookSequence int64             `json:"bookSequence"`
	Orders       []json.RawMessage `json:"orders"`
}
type ownerFeeRecoverySourceV5 struct {
	Version          int               `json:"version"`
	Lane             string            `json:"lane"`
	ReleaseRef       string            `json:"releaseRef"`
	ReleaseEpoch     int64             `json:"releaseEpoch"`
	Symbol           string            `json:"symbol"`
	WriterID         string            `json:"writerId"`
	WriterGeneration int64             `json:"writerGeneration"`
	SourceSequence   int64             `json:"sourceSequence"`
	BookSequence     int64             `json:"bookSequence"`
	BookSHA256       string            `json:"bookSha256"`
	Custody          []json.RawMessage `json:"custody"`
	Positions        []json.RawMessage `json:"positions"`
	FeeRecipients    []json.RawMessage `json:"feeRecipients"`
	Effects          []json.RawMessage `json:"effects"`
	FeePostings      []json.RawMessage `json:"feePostings"`
	Outcomes         []json.RawMessage `json:"outcomes"`
	Outbox           []json.RawMessage `json:"outbox"`
}
type ownerFeeImageRecipientV5 struct {
	Symbol         string `json:"symbol"`
	RecipientID    string `json:"recipientId"`
	CustodyRef     string `json:"custodyRef"`
	ApprovalRef    string `json:"approvalRef"`
	ApprovalSHA256 string `json:"approvalSha256"`
	CreditedRaw    string `json:"creditedRaw"`
	Version        int64  `json:"version"`
	CustodySHA256  string `json:"custodySha256"`
}

func (r ownerFeeImageRecipientV5) head() OwnerFeeRecipientHeadV1 {
	return OwnerFeeRecipientHeadV1{OwnerFeeRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, CustodyVersion: r.Version, CustodySHA256: r.CustodySHA256, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256}, r.CreditedRaw}
}

type ownerFeeImageEffectV5 struct {
	EffectID        string `json:"effectId"`
	Kind            string `json:"kind"`
	Role            string `json:"role"`
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	ReceiptSHA256   string `json:"receiptSha256"`
}

func (r ownerFeeImageEffectV5) key() string { return r.EffectID + "\x00" + r.Kind + "\x00" + r.Role }

type ownerFeeImagePostingV5 struct {
	EffectID        string `json:"effectId"`
	Role            string `json:"role"`
	Kind            string `json:"kind"`
	RecipientID     string `json:"recipientId"`
	CustodyRef      string `json:"custodyRef"`
	CreditRaw       int64  `json:"creditRaw"`
	VersionAfter    int64  `json:"versionAfter"`
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	PostingSHA256   string `json:"postingSha256"`
}

func (r ownerFeeImagePostingV5) key() string { return r.EffectID + "\x00" + r.Role + "\x00" + r.Kind }

type ownerFeeImageOutcomeV5 struct {
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	OutcomeSHA256   string `json:"outcomeSha256"`
}
type ownerFeeImageEventV5 struct {
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	EventSHA256     string `json:"eventSha256"`
}
type ownerFeeImagesV5 struct {
	book                      []OwnerFeeRecoveryBookRowV5
	orders                    map[string]OwnerFeeRecoveryBookRowV5
	custody                   map[string]ownerModeRecoveryCustodyV3
	lots                      map[string]ownerModeRecoveryLotV3
	recipients                map[string]ownerFeeImageRecipientV5
	effects                   map[string]ownerFeeImageEffectV5
	postings                  map[string]ownerFeeImagePostingV5
	events                    map[string]bool
	effectCount, postingCount int
}

func readOwnerFeeImagesV5(p OwnerModePlanV3, r ownerFeeRecoveryReadV5, bookRaw, srcRaw []byte) (*ownerFeeImagesV5, bool) {
	return readOwnerFeeNativeImagesV5(p, r, bookRaw, srcRaw, true)
}

func readOwnerFeeNativeImagesV5(p OwnerModePlanV3, r ownerFeeRecoveryReadV5, bookRaw, srcRaw []byte, requireOriginal bool) (*ownerFeeImagesV5, bool) {
	return readOwnerFeeNativeImagesModeV5(p, r, bookRaw, srcRaw, requireOriginal, false)
}

// Only explicit fee-exit current recovery accepts the cumulative exit source.
func readOwnerFeeNativeImagesModeV5(p OwnerModePlanV3, r ownerFeeRecoveryReadV5, bookRaw, srcRaw []byte, requireOriginal, allowExit bool) (*ownerFeeImagesV5, bool) {
	var b ownerFeeRecoveryBookV5
	var s ownerFeeRecoverySourceV5
	i := p.Intent
	if !ownerModeReadObjectV3(bookRaw, &b, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "bookSequence", "orders") || !ownerModeReadObjectV3(srcRaw, &s, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "feeRecipients", "effects", "feePostings", "outcomes", "outbox") || b.Version != 5 || s.Version != 5 || b.Lane != OwnerFeeLaneV1 || s.Lane != OwnerFeeLaneV1 || b.ReleaseRef != i.ReleaseRef || s.ReleaseRef != i.ReleaseRef || b.ReleaseEpoch != i.ReleaseEpoch || s.ReleaseEpoch != i.ReleaseEpoch || b.Symbol != i.Symbol || s.Symbol != i.Symbol || s.WriterID != p.WriterID || s.WriterGeneration != p.WriterGeneration || b.BookSequence != r.PostBookSequence || s.BookSequence != r.PostBookSequence || s.SourceSequence != r.PostSourceSequence || s.BookSHA256 != r.PostBookSHA256 || b.Orders == nil || len(b.Orders) > 512 || s.Custody == nil || len(s.Custody) > 4096 || s.Positions == nil || len(s.Positions) > 1024 || s.FeeRecipients == nil || len(s.FeeRecipients) > 4096 || s.Effects == nil || len(s.Effects) > 4096 || s.FeePostings == nil || len(s.FeePostings) > 4096 || s.Outcomes == nil || len(s.Outcomes) > 2048 || s.Outbox == nil || len(s.Outbox) > 2048 {
		return nil, false
	}
	v := &ownerFeeImagesV5{book: make([]OwnerFeeRecoveryBookRowV5, 0, len(b.Orders)), orders: map[string]OwnerFeeRecoveryBookRowV5{}, custody: map[string]ownerModeRecoveryCustodyV3{}, lots: map[string]ownerModeRecoveryLotV3{}, recipients: map[string]ownerFeeImageRecipientV5{}, effects: map[string]ownerFeeImageEffectV5{}, postings: map[string]ownerFeeImagePostingV5{}, events: map[string]bool{}}
	refs := map[string]bool{}
	for _, raw := range s.Custody {
		var c ownerModeRecoveryCustodyV3
		if !ownerModeReadObjectV3(raw, &c, "ownerId", "custodyRef", "version", "custodySha256") || !atomicV3ExitID(c.OwnerID) || !atomicV3ExitID(c.CustodyRef) || c.Version < 1 || !ownerModeDigestsV3(c.CustodySHA256) || v.custody[c.OwnerID].OwnerID != "" || refs[c.CustodyRef] {
			return nil, false
		}
		v.custody[c.OwnerID] = c
		refs[c.CustodyRef] = true
	}
	var last, bid, ask int64
	var prior string
	for _, raw := range b.Orders {
		var o OwnerFeeRecoveryBookRowV5
		if !ownerModeReadObjectV3(raw, &o, "id", "account", "clientId", "side", "priceRaw", "maxPriceRaw", "qtyRaw", "filledRaw", "remainingRaw", "leverage", "heldRaw", "heldRiskRaw", "heldFeeRaw", "heldOpeningFeeRaw", "openingFeeTermsSha256", "createdNS", "version", "policyRef", "policySha256", "custodyRef", "custodyVersion", "custodySha256") || !ownerModeIDsV3(o.ID, o.Account, o.PolicyRef, o.CustodyRef) || !ownerModeClientV3.MatchString(o.ClientID) || o.ID != OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, o.Account, o.ClientID) || v.orders[o.ID].ID != "" || !ownerModeSideV3(o.Side) || o.PriceRaw <= 0 || o.MaxPriceRaw < o.PriceRaw || (o.Side == "LONG" && o.MaxPriceRaw != o.PriceRaw) || o.QtyRaw < 1 || o.FilledRaw < 0 || o.FilledRaw >= o.QtyRaw || o.RemainingRaw != o.QtyRaw-o.FilledRaw || o.Leverage < 1 || o.Leverage > 100 || o.HeldRiskRaw <= 0 || o.HeldFeeRaw < 0 || o.HeldOpeningFeeRaw < 0 || o.CreatedNS <= 0 || o.CreatedNS < last || (o.CreatedNS == last && o.ID <= prior) || o.Version < 1 || !ownerModeDigestsV3(o.PolicySHA256, o.CustodySHA256, o.OpeningFeeTermsSHA256) {
			return nil, false
		}
		h, ok := ownerModeRecoveryIntegerV3(o.HeldRaw)
		if !ok || h.Cmp(feeSumV1(o.HeldRiskRaw, o.HeldFeeRaw, o.HeldOpeningFeeRaw)) != 0 {
			return nil, false
		}
		c, ok := v.custody[o.Account]
		if !ok || c.CustodyRef != o.CustodyRef || c.Version != o.CustodyVersion || c.CustodySHA256 != o.CustodySHA256 {
			return nil, false
		}
		if o.Side == "LONG" {
			bid = max(bid, o.PriceRaw)
		} else if ask == 0 || o.PriceRaw < ask {
			ask = o.PriceRaw
		}
		last, prior = o.CreatedNS, o.ID
		v.orders[o.ID] = o
		v.book = append(v.book, o)
	}
	if ask > 0 && bid >= ask {
		return nil, false
	}
	for _, raw := range s.Positions {
		var l ownerModeRecoveryLotV3
		if !ownerModeReadObjectV3(raw, &l, "id", "account", "side", "qtyRaw", "entryPriceRaw", "entryNotionalRaw", "riskRaw", "feeRaw", "version", "originOrderId") || !ownerModeIDsV3(l.Account, l.OriginOrderID) || v.lots[l.ID].ID != "" || v.custody[l.Account].OwnerID == "" || !ownerModeSideV3(l.Side) || !strings.HasSuffix(l.ID, ":"+l.Side) || !ownerModeIDsV3(strings.TrimSuffix(l.ID, ":"+l.Side)) || l.QtyRaw <= 0 || l.EntryPriceRaw <= 0 || l.RiskRaw <= 0 || l.FeeRaw < 0 || l.Version <= 0 {
			return nil, false
		}
		n, ok := ownerModeRecoveryIntegerV3(l.EntryNotionalRaw)
		if !ok || n.Sign() <= 0 {
			return nil, false
		}
		v.lots[l.ID] = l
	}
	for _, raw := range s.FeeRecipients {
		var x ownerFeeImageRecipientV5
		if !ownerModeReadObjectV3(raw, &x, "symbol", "recipientId", "custodyRef", "approvalRef", "approvalSha256", "creditedRaw", "version", "custodySha256") || !ownerModeStockV3(x.Symbol) || !feeHeadValidV1(x.head()) || refs[x.CustodyRef] || v.recipients[x.Symbol+"\x00"+x.RecipientID].RecipientID != "" {
			return nil, false
		}
		v.recipients[x.Symbol+"\x00"+x.RecipientID] = x
		refs[x.CustodyRef] = true
	}
	outcomes := map[string]string{}
	for _, raw := range s.Outcomes {
		var x ownerFeeImageOutcomeV5
		if !ownerModeReadObjectV3(raw, &x, "outerPlanSha256", "outcomeSha256") || !ownerModeDigestsV3(x.OuterPlanSHA256, x.OutcomeSHA256) || outcomes[x.OuterPlanSHA256] != "" {
			return nil, false
		}
		outcomes[x.OuterPlanSHA256] = x.OutcomeSHA256
	}
	if requireOriginal && (!ownerModeDigestsV3(r.OuterPlanSHA256, r.OutcomeSHA256) || outcomes[r.OuterPlanSHA256] != r.OutcomeSHA256) {
		return nil, false
	}
	effectPlan := map[string]string{}
	exitEffects := map[string]bool{}
	originals := map[string]bool{}
	for _, raw := range s.Effects {
		var x ownerFeeImageEffectV5
		if !ownerModeReadObjectV3(raw, &x, "effectId", "kind", "role", "outerPlanSha256", "receiptSha256") || (!ownerModeIDsV3(x.EffectID) && !(allowExit && (x.Kind == "exit-cancel" || x.Kind == "exit-close") && atomicV3ExitID(x.EffectID))) || !ownerModeDigestsV3(x.OuterPlanSHA256, x.ReceiptSHA256) || outcomes[x.OuterPlanSHA256] == "" || v.effects[x.key()].EffectID != "" || originals[x.ReceiptSHA256] || ((x.Kind == "reserve" || x.Kind == "cancel") && x.Role != "") || (x.Kind == "execute" && x.Role != "MAKER" && x.Role != "TAKER") || (x.Kind != "execute" && x.Kind != "reserve" && x.Kind != "cancel" && !(allowExit && (x.Kind == "exit-cancel" || x.Kind == "exit-close") && x.Role == "")) {
			return nil, false
		}
		isExit := x.Kind == "exit-cancel" || x.Kind == "exit-close"
		if old := effectPlan[x.EffectID]; old != "" && (old != x.OuterPlanSHA256 || isExit || exitEffects[x.EffectID]) {
			return nil, false
		}
		effectPlan[x.EffectID] = x.OuterPlanSHA256
		exitEffects[x.EffectID] = isExit
		originals[x.ReceiptSHA256] = true
		v.effects[x.key()] = x
		if x.OuterPlanSHA256 == r.OuterPlanSHA256 {
			v.effectCount++
		}
	}
	for _, raw := range s.FeePostings {
		var x ownerFeeImagePostingV5
		if !ownerModeReadObjectV3(raw, &x, "effectId", "role", "kind", "recipientId", "custodyRef", "creditRaw", "versionAfter", "outerPlanSha256", "postingSha256") || (!ownerModeIDsV3(x.EffectID) && !(allowExit && atomicV3ExitID(x.EffectID) && exitEffects[x.EffectID])) || !ownerModeIDsV3(x.RecipientID, x.CustodyRef) || !ownerModeDigestsV3(x.OuterPlanSHA256, x.PostingSHA256) || outcomes[x.OuterPlanSHA256] == "" || (x.Role != "MAKER" && x.Role != "TAKER") || (x.Kind != "REFERRAL" && x.Kind != "TREASURY") || x.CreditRaw < 0 || x.VersionAfter < 1 || v.postings[x.key()].EffectID != "" || originals[x.PostingSHA256] || (v.effects[(ownerFeeImageEffectV5{EffectID: x.EffectID, Kind: "execute", Role: x.Role}).key()].OuterPlanSHA256 != x.OuterPlanSHA256 && !(allowExit && v.effects[(ownerFeeImageEffectV5{EffectID: x.EffectID, Kind: "exit-close"}).key()].OuterPlanSHA256 == x.OuterPlanSHA256)) {
			return nil, false
		}
		recipient, ok := v.recipients[i.Symbol+"\x00"+x.RecipientID]
		if !ok || recipient.CustodyRef != x.CustodyRef || recipient.Version < x.VersionAfter {
			return nil, false
		}
		v.postings[x.key()] = x
		originals[x.PostingSHA256] = true
		if x.OuterPlanSHA256 == r.OuterPlanSHA256 {
			v.postingCount++
		}
	}
	for _, raw := range s.Outbox {
		var x ownerFeeImageEventV5
		if !ownerModeReadObjectV3(raw, &x, "outerPlanSha256", "eventSha256") || !ownerModeDigestsV3(x.OuterPlanSHA256, x.EventSHA256) || outcomes[x.OuterPlanSHA256] == "" || v.events[x.OuterPlanSHA256] {
			return nil, false
		}
		v.events[x.OuterPlanSHA256] = true
	}
	return v, true
}

// Native conservation proof is a separate original same-XID witness, not
// reconstructed from the original receipt claims. Exact JSONB object keys
// and nested state shapes are checked before converting to pure proof types.
type ownerFeeConservationV5 struct {
	Version         int               `json:"version"`
	Lane            string            `json:"lane"`
	OuterPlanSHA256 string            `json:"outerPlanSha256"`
	OutcomeSHA256   string            `json:"outcomeSha256"`
	OrderEffects    []json.RawMessage `json:"orderEffects"`
	Legs            []json.RawMessage `json:"legs"`
	Postings        []json.RawMessage `json:"postings"`
	RecipientHeads  []json.RawMessage `json:"recipientHeads"`
	RecipientTails  []json.RawMessage `json:"recipientTails"`
}
type ownerFeeOrderFactV5 struct {
	OriginalSHA256 string
	Kind           string
	Policy         OwnerFeeLegPolicyV1
	Before, After  OwnerFeeLegStateV1
}

func feeRecoveryFactV5(raw []byte, order bool) (ownerFeeOrderFactV5, OwnerFeeNativeLegProofV1, bool) {
	var o ownerFeeOrderFactV5
	var l OwnerFeeNativeLegProofV1
	var f struct {
		OriginalSHA256      string          `json:"originalSha256"`
		Kind                string          `json:"kind"`
		Policy              json.RawMessage `json:"policy"`
		Before              json.RawMessage `json:"before"`
		After               json.RawMessage `json:"after"`
		LotID               string          `json:"lotId"`
		LotVersionAfter     int64           `json:"lotVersionAfter"`
		LotEntryNotionalRaw int64           `json:"lotEntryNotionalRaw"`
		LotRiskRaw          int64           `json:"lotRiskRaw"`
		LotFeeRaw           int64           `json:"lotFeeRaw"`
	}
	keys := []string{"originalSha256", "policy", "before", "after"}
	if order {
		keys = append(keys, "kind")
	} else {
		keys = append(keys, "lotId", "lotVersionAfter", "lotEntryNotionalRaw", "lotRiskRaw", "lotFeeRaw")
	}
	if !ownerModeReadObjectV3(raw, &f, keys...) || !ownerModeDigestsV3(f.OriginalSHA256) {
		return o, l, false
	}
	var p OwnerFeeLegPolicyV1
	var b, a OwnerFeeLegStateV1
	sk := []string{"orderVersion", "custodyVersion", "custodySha256", "totalRaw", "heldRaw", "remainingRaw", "riskRaw", "positionFeeRaw", "openingRaw"}
	if !ownerModeReadObjectV3(f.Policy, &p, "orderId", "ownerId", "custodyRef", "side", "policyRef", "policySha256", "termsSha256", "limitPriceRaw", "ceilingRaw", "leverage", "positionReserveRateRaw8") || !feeReadOutcomeObjectV1(f.Before, &b, sk, nil) || !feeReadOutcomeObjectV1(f.After, &a, sk, nil) {
		return o, l, false
	}
	return ownerFeeOrderFactV5{f.OriginalSHA256, f.Kind, p, b, a}, OwnerFeeNativeLegProofV1{OriginalSHA256: f.OriginalSHA256, Policy: p, Before: b, After: a, LotID: f.LotID, LotVersionAfter: f.LotVersionAfter, LotEntryNotionalRaw: f.LotEntryNotionalRaw, LotRiskRaw: f.LotRiskRaw, LotFeeRaw: f.LotFeeRaw}, true
}
func feeRecoveryHeadsV5(raw []json.RawMessage) ([]OwnerFeeRecipientHeadV1, bool) {
	out := make([]OwnerFeeRecipientHeadV1, 0, len(raw))
	for _, b := range raw {
		var f struct {
			Recipient   json.RawMessage `json:"recipient"`
			CreditedRaw string          `json:"creditedRaw"`
		}
		var r OwnerFeeRecipientV1
		if !ownerModeReadObjectV3(b, &f, "recipient", "creditedRaw") || !ownerModeReadObjectV3(f.Recipient, &r, "recipientId", "custodyRef", "custodyVersion", "custodySha256", "approvalRef", "approvalSha256") {
			return nil, false
		}
		h := OwnerFeeRecipientHeadV1{r, f.CreditedRaw}
		if !feeHeadValidV1(h) {
			return nil, false
		}
		out = append(out, h)
	}
	return out, true
}
func (v *ownerFeeImagesV5) matchEffect(id, kind, role, outer, digest string) bool {
	e := v.effects[(ownerFeeImageEffectV5{EffectID: id, Kind: kind, Role: role}).key()]
	return e.EffectID == id && e.Kind == kind && e.Role == role && e.OuterPlanSHA256 == outer && e.ReceiptSHA256 == digest
}
func verifyOwnerFeeConservationV5(planRaw []byte, p OwnerFeePlanV1, i OwnerModePlanV3, o OwnerFeeOutcomeV1, r ownerFeeRecoveryReadV5, raw []byte, v *ownerFeeImagesV5) bool {
	var w ownerFeeConservationV5
	if !ownerModeReadObjectV3(raw, &w, "version", "lane", "outerPlanSha256", "outcomeSha256", "orderEffects", "legs", "postings", "recipientHeads", "recipientTails") {
		return false
	}
	return verifyOwnerFeeConservationFactsV5(planRaw, p, i, o, r, w, v, nil)
}
func verifyOwnerFeeConservationFactsV5(planRaw []byte, p OwnerFeePlanV1, i OwnerModePlanV3, o OwnerFeeOutcomeV1, r ownerFeeRecoveryReadV5, w ownerFeeConservationV5, v *ownerFeeImagesV5, current *VerifiedOwnerFeeCurrentRecipientsV1) bool {
	if w.Version != 5 || w.Lane != OwnerFeeLaneV1 || w.OuterPlanSHA256 != r.OuterPlanSHA256 || w.OutcomeSHA256 != r.OutcomeSHA256 || w.OrderEffects == nil || len(w.OrderEffects) > 2 || w.Legs == nil || len(w.Legs) != 2*len(o.Fills) || w.Postings == nil || len(w.Postings) > 4*len(o.Fills) || w.RecipientHeads == nil || len(w.RecipientHeads) > 130 || w.RecipientTails == nil || len(w.RecipientTails) > 130 {
		return false
	}
	heads, ok := feeRecoveryHeadsV5(w.RecipientHeads)
	if !ok {
		return false
	}
	tails, ok := feeRecoveryHeadsV5(w.RecipientTails)
	if !ok {
		return false
	}
	for _, h := range tails {
		x, ok := v.recipients[i.Intent.Symbol+"\x00"+h.Recipient.RecipientID]
		if !ok || x.head() != h {
			return false
		}
	}
	terms, e := DecodeOwnerFeeTermsV1(p.TakerTerms)
	if e != nil {
		return false
	}
	last := map[string]OwnerFeeNativeLegProofV1{}
	lastCust := map[string]ownerModeRecoveryCustodyV3{}
	expectedEffects, expectedPostings := 0, 0
	remember := func(pr OwnerFeeNativeLegProofV1) {
		last[pr.Policy.OrderID] = pr
		lastCust[pr.Policy.OwnerID] = ownerModeRecoveryCustodyV3{pr.Policy.OwnerID, pr.Policy.CustodyRef, pr.After.CustodyVersion, pr.After.CustodySHA256}
	}
	orderFact := func(original *OwnerFeeOriginalV1, kind string, qty int64, idx int) (OwnerFeeNativeLegProofV1, bool) {
		var zero OwnerFeeNativeLegProofV1
		var receipt OwnerFeeLegReceiptV1
		if original == nil || idx >= len(w.OrderEffects) {
			return zero, false
		}
		f, proof, ok := feeRecoveryFactV5(w.OrderEffects[idx], true)
		if !ok || f.Kind != kind || f.OriginalSHA256 != original.OriginalSHA256 || json.Unmarshal(original.OriginalBytes, &receipt) != nil || !feeReceiptStatesMatchV1(receipt, f.Before, f.After) || f.Policy.OrderID != i.Intent.OrderID || f.Policy.OwnerID != i.Intent.OwnerID || f.Policy.CustodyRef != i.Intent.CustodyRef || f.Policy.Side != i.Intent.Side || f.Policy.PolicyRef != i.Intent.PolicyRef || f.Policy.PolicySHA256 != i.Intent.PolicySHA256 || f.Policy.TermsSHA256 != p.TakerTermsSHA256 || f.Policy.LimitPriceRaw != i.Intent.LimitPriceRaw || f.Policy.CeilingRaw != i.Intent.MaxPriceRaw || f.Policy.Leverage != i.Intent.Leverage || receipt.CeilingRaw != f.Policy.CeilingRaw || receipt.Leverage != f.Policy.Leverage || receipt.PositionReserveRateRaw8 != f.Policy.PositionReserveRateRaw8 || !CheckOwnerFeeOrderOnlyV1(kind, qty, terms, f.Policy, f.Before, f.After, receipt.FeeRaw, receipt.ReferralRaw, receipt.TreasuryRaw) || !v.matchEffect(receipt.EffectID, kind, "", r.OuterPlanSHA256, original.OriginalSHA256) {
			return zero, false
		}
		expectedEffects++
		return proof, true
	}
	if o.Outcome == "REFUSED" {
		c, ok := v.custody[i.Intent.OwnerID]
		if len(w.OrderEffects) != 0 || len(w.Legs) != 0 || len(w.Postings) != 0 || v.effectCount != 0 || v.postingCount != 0 || v.events[r.OuterPlanSHA256] || v.orders[i.Intent.OrderID].ID != "" || !ok || c.CustodyRef != i.Intent.CustodyRef || c.Version != i.Intent.CustodyVersion || c.CustodySHA256 != i.Intent.CustodySHA256 {
			return false
		}
		if current != nil {
			return current.VerifyConservation(nil, nil, nil, nil, heads, tails)
		}
		return VerifyOwnerFeeFillReceiptConservationV1(planRaw, nil, nil, nil, nil, heads, tails)
	}
	reserve, ok := orderFact(o.Reserve, "reserve", i.Intent.QtyRaw, 0)
	if !ok || reserve.Before.CustodyVersion != i.Intent.CustodyVersion || reserve.Before.CustodySHA256 != i.Intent.CustodySHA256 || reserve.After.OpeningRaw != p.OpeningFeeReserveRaw {
		return false
	}
	remember(reserve)
	orderCount := 1
	legOriginals := make([][]byte, 0, len(w.Legs))
	proofs := make([]OwnerFeeNativeLegProofV1, 0, len(w.Legs))
	postingOriginals := make([][]byte, 0, len(w.Postings))
	postingHashes := make([]string, 0, len(w.Postings))
	pk := 0
	for j, wrapped := range o.Fills {
		var e OwnerFeeEffectReceiptV1
		if json.Unmarshal(wrapped.OriginalBytes, &e) != nil {
			return false
		}
		for k, leg := range []struct {
			orig OwnerFeeOriginalV1
			role string
		}{{e.Maker, "MAKER"}, {e.Taker, "TAKER"}} {
			_, proof, ok := feeRecoveryFactV5(w.Legs[2*j+k], false)
			if !ok || proof.OriginalSHA256 != leg.orig.OriginalSHA256 || !v.matchEffect(e.EffectID, "execute", leg.role, r.OuterPlanSHA256, proof.OriginalSHA256) {
				return false
			}
			if leg.role == "TAKER" {
				prev := last[proof.Policy.OrderID]
				if prev.After != proof.Before || prev.Policy != proof.Policy {
					return false
				}
			}
			l, ok := v.lots[proof.LotID]
			n, nOK := ownerModeRecoveryIntegerV3(l.EntryNotionalRaw)
			if !ok || !nOK || n.Cmp(big.NewInt(proof.LotEntryNotionalRaw)) != 0 || l.Account != proof.Policy.OwnerID || l.Side != proof.Policy.Side || l.OriginOrderID != proof.Policy.OrderID || l.QtyRaw != i.Fills[j].QtyRaw || l.EntryPriceRaw != i.Fills[j].PriceRaw || l.Version != proof.LotVersionAfter || l.RiskRaw != proof.LotRiskRaw || l.FeeRaw != proof.LotFeeRaw {
				return false
			}
			remember(proof)
			legOriginals = append(legOriginals, leg.orig.OriginalBytes)
			proofs = append(proofs, proof)
			expectedEffects++
		}
		for _, po := range e.Postings {
			if pk >= len(w.Postings) {
				return false
			}
			var f struct {
				OriginalSHA256 string `json:"originalSha256"`
			}
			var original OwnerFeeRecipientPostingV1
			if !ownerModeReadObjectV3(w.Postings[pk], &f, "originalSha256") || f.OriginalSHA256 != po.OriginalSHA256 || json.Unmarshal(po.OriginalBytes, &original) != nil {
				return false
			}
			x, ok := v.postings[(ownerFeeImagePostingV5{EffectID: original.EffectID, Role: original.Role, Kind: original.Kind}).key()]
			if !ok || x.OuterPlanSHA256 != r.OuterPlanSHA256 || x.PostingSHA256 != f.OriginalSHA256 || x.RecipientID != original.RecipientID || x.CustodyRef != original.CustodyRef || x.CreditRaw != original.CreditRaw || x.VersionAfter != original.CustodyVersionAfter {
				return false
			}
			postingOriginals = append(postingOriginals, po.OriginalBytes)
			postingHashes = append(postingHashes, f.OriginalSHA256)
			pk++
			expectedPostings++
		}
	}
	if pk != len(w.Postings) {
		return false
	}
	if current != nil {
		if !current.VerifyConservation(legOriginals, proofs, postingOriginals, postingHashes, heads, tails) {
			return false
		}
	} else if !VerifyOwnerFeeFillReceiptConservationV1(planRaw, legOriginals, proofs, postingOriginals, postingHashes, heads, tails) {
		return false
	}
	if o.Remainder != nil {
		q, ok := orderFact(o.Remainder, "cancel", o.CanceledRaw, 1)
		prev := last[i.Intent.OrderID]
		if !ok || q.Before != prev.After || q.Policy != prev.Policy {
			return false
		}
		remember(q)
		orderCount++
	}
	if orderCount != len(w.OrderEffects) || expectedEffects != v.effectCount || expectedPostings != v.postingCount || !v.events[r.OuterPlanSHA256] {
		return false
	}
	for id, q := range last {
		row, exists := v.orders[id]
		a, p := q.After, q.Policy
		if a.RemainingRaw == 0 {
			if exists {
				return false
			}
			continue
		}
		c := lastCust[p.OwnerID]
		if !exists || row.Account != p.OwnerID || row.Side != p.Side || row.PriceRaw != p.LimitPriceRaw || row.MaxPriceRaw != p.CeilingRaw || row.RemainingRaw != a.RemainingRaw || row.Leverage != p.Leverage || row.Version != a.OrderVersion || row.HeldRiskRaw != a.RiskRaw || row.HeldFeeRaw != a.PositionFeeRaw || row.HeldOpeningFeeRaw != a.OpeningRaw || row.OpeningFeeTermsSHA256 != p.TermsSHA256 || row.PolicyRef != p.PolicyRef || row.PolicySHA256 != p.PolicySHA256 || row.CustodyRef != c.CustodyRef || row.CustodyVersion != c.Version || row.CustodySHA256 != c.CustodySHA256 {
			return false
		}
		if id == i.Intent.OrderID && (row.ClientID != i.Intent.ClientID || row.QtyRaw != i.Intent.QtyRaw || row.FilledRaw != o.FilledRaw) {
			return false
		}
	}
	for id, c := range lastCust {
		if v.custody[id] != c {
			return false
		}
	}
	return true
}

type OwnerFeeVerifiedRecoveryV5 struct {
	manifest  OwnerFeeRecoveryManifestV5
	original  []byte
	book      []OwnerFeeRecoveryBookRowV5
	immediate bool
}

func (v OwnerFeeVerifiedRecoveryV5) OriginalOutcome() ([]byte, bool) {
	if len(v.original) == 0 {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v OwnerFeeVerifiedRecoveryV5) ObservationExpiresUnix() (int64, bool) {
	if len(v.original) == 0 {
		return 0, false
	}
	return v.manifest.ExpiresUnix, true
}
func (v OwnerFeeVerifiedRecoveryV5) CurrentBook() (OwnerFeeRecoveryManifestV5, []OwnerFeeRecoveryBookRowV5, bool) {
	if !v.immediate || len(v.original) == 0 {
		return OwnerFeeRecoveryManifestV5{}, nil, false
	}
	return v.manifest, append([]OwnerFeeRecoveryBookRowV5{}, v.book...), true
}

// Separate V5 exact independent current signature, original native fee
// witness and byte conservation verification. No native signer, custody,
// policy or startup admission is supplied by this parser.
func VerifyOwnerFeeRecoveryV5(pin OwnerFeeRecoveryPinV5, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (OwnerFeeVerifiedRecoveryV5, error) {
	return verifyOwnerFeeRecoveryRecipientModeV5(pin, nil, planRaw, readerRaw, manifestRaw, signature, nowUnix, false)
}
func verifyOwnerFeeRecoveryRecipientModeV5(pin OwnerFeeRecoveryPinV5, current *OwnerFeeCurrentRecipientRecoveryPinV5, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64, cumulative bool) (OwnerFeeVerifiedRecoveryV5, error) {
	var zero OwnerFeeVerifiedRecoveryV5
	deny := ErrOwnerModeInvalidV3
	if pin.Lane != OwnerFeeLaneV1 || len(pin.RecoverySigner) != ed25519.PublicKeySize || nowUnix < 1 || nowUnix >= pin.ExpiresUnix || len(planRaw) == 0 || len(planRaw) > feeMaxPlanBytesV1 || len(readerRaw) == 0 || len(readerRaw) > ownerFeeRecoveryReadMaxV5 || len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != ed25519.SignatureSize {
		return zero, deny
	}
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	p, e := decodeOwnerFeePlanRecipientModeV1(planRaw, current != nil)
	if e != nil || !ownerModeRecoveryPinValidV3(pin.OwnerModeRecoveryPinV3) {
		return zero, deny
	}
	i, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || i.Intent.ReduceOnly {
		return zero, deny
	}
	var m OwnerFeeRecoveryManifestV5
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) || !ed25519.Verify(pin.RecoverySigner, append([]byte(OwnerFeeRecoveryDomainV5), manifestRaw...), signature) || m.Version != 5 || m.Lane != pin.Lane || m.SignerRef != pin.RecoverySignerRef || m.CurrentCheckpointRef != pin.CurrentCheckpointRef || m.CurrentCheckpointRef == i.CheckpointRef || m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch || m.Symbol != pin.Symbol || m.WriterID != pin.WriterID || m.WriterGeneration != pin.WriterGeneration || m.OrderID != i.Intent.OrderID || m.OuterPlanSHA256 != ownerModeDigestV3(planRaw) || m.InnerPlanSHA256 != p.InnerPlanSHA256 || m.ReaderSHA256 != ownerModeDigestV3(readerRaw) || m.CurrentSourceSequence != pin.CurrentSourceSequence || m.CurrentBookSequence != pin.CurrentBookSequence || m.CurrentSourceSHA256 != pin.CurrentSourceSHA256 || m.CurrentBookSHA256 != pin.CurrentBookSHA256 || m.ObservedUnix < 1 || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > pin.ExpiresUnix || m.ObservedUnix >= m.ExpiresUnix || i.Intent.ReleaseRef != pin.ReleaseRef || i.Intent.ReleaseEpoch != pin.ReleaseEpoch || i.Intent.Symbol != pin.Symbol || i.WriterGeneration > m.WriterGeneration || (i.WriterGeneration == m.WriterGeneration && i.WriterID != m.WriterID) {
		return zero, deny
	}
	var r ownerFeeRecoveryReadV5
	if !ownerModeReadObjectV3(readerRaw, &r, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "outerPlanSha256", "outcomeSha256", "outcomeBytes", "preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256", "postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256", "conservationBytes", "conservationSha256") || r.Version != m.Version || r.Lane != m.Lane || r.ReleaseRef != m.ReleaseRef || r.ReleaseEpoch != m.ReleaseEpoch || r.Symbol != m.Symbol || r.WriterID != m.WriterID || r.WriterGeneration != m.WriterGeneration || r.OuterPlanSHA256 != m.OuterPlanSHA256 || r.OutcomeSHA256 != m.OutcomeSHA256 || r.ConservationSHA256 != m.ConservationSHA256 || r.PreSourceSequence != m.PreSourceSequence || r.PreBookSequence != m.PreBookSequence || r.PreSourceSHA256 != m.PreSourceSHA256 || r.PreBookSHA256 != m.PreBookSHA256 || r.PostSourceSequence != m.PostSourceSequence || r.PostBookSequence != m.PostBookSequence || r.PostSourceSHA256 != m.PostSourceSHA256 || r.PostBookSHA256 != m.PostBookSHA256 || r.CurrentSourceSequence != m.CurrentSourceSequence || r.CurrentBookSequence != m.CurrentBookSequence || r.CurrentSourceSHA256 != m.CurrentSourceSHA256 || r.CurrentBookSHA256 != m.CurrentBookSHA256 || r.PreSourceSequence != i.CheckpointSequence || r.PreBookSequence != i.BookSequence || r.PreSourceSHA256 != i.SourceHeadSHA256 || r.PreBookSHA256 != i.BookHeadSHA256 || r.PreSourceSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 || (r.PostBookSequence != r.PreBookSequence && (r.PreBookSequence == math.MaxInt64 || r.PostBookSequence != r.PreBookSequence+1)) || (r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) || r.PostSourceSHA256 == r.PreSourceSHA256 || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence || r.CurrentBookSequence-r.PostBookSequence > r.CurrentSourceSequence-r.PostSourceSequence || (r.CurrentSourceSequence == r.PostSourceSequence && r.WriterGeneration == i.WriterGeneration && r.CurrentSourceSHA256 != r.PostSourceSHA256) || (r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) || !ownerModeDigestsV3(r.OutcomeSHA256, r.PostBookSHA256, r.PostSourceSHA256, r.ConservationSHA256) {
		return zero, deny
	}
	outRaw, ok := ownerModeRecoveryB64V3(r.OutcomeBytes, ownerFeeOutcomeMaxV1)
	if !ok || ownerModeDigestV3(outRaw) != r.OutcomeSHA256 {
		return zero, deny
	}
	o, e := decodeOwnerFeeOutcomeRecipientModeV1(outRaw, planRaw, current != nil)
	if e != nil || o.DecisionUnix > m.ObservedUnix || (o.Outcome == "REFUSED" && r.PostBookSequence != r.PreBookSequence) {
		return zero, deny
	}
	b, ok := ownerModeRecoveryB64V3(r.PostBookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(b) != r.PostBookSHA256 {
		return zero, deny
	}
	s, ok := ownerModeRecoveryB64V3(r.PostSourceBytes, ownerFeeRecoverySourceMaxV5)
	if !ok || ownerModeDigestV3(s) != r.PostSourceSHA256 {
		return zero, deny
	}
	w, ok := ownerModeRecoveryB64V3(r.ConservationBytes, ownerFeeRecoveryConservationMaxV5)
	if !ok || ownerModeDigestV3(w) != r.ConservationSHA256 {
		return zero, deny
	}
	v, ok := readOwnerFeeNativeImagesModeV5(i, r, b, s, true, cumulative)
	if !ok {
		return zero, deny
	}
	if current != nil {
		if !verifyOwnerFeeCurrentConservationV5(*current, planRaw, outRaw, p, i, o, r, w, v) {
			return zero, deny
		}
	} else if !verifyOwnerFeeConservationV5(planRaw, p, i, o, r, w, v) {
		return zero, deny
	}
	immediate := r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentBookSequence == r.PostBookSequence && r.CurrentSourceSHA256 == r.PostSourceSHA256 && r.CurrentBookSHA256 == r.PostBookSHA256 && r.WriterID == i.WriterID && r.WriterGeneration == i.WriterGeneration && m.CurrentCheckpointRef != i.CheckpointRef
	if !immediate {
		v.book = nil
	}
	return OwnerFeeVerifiedRecoveryV5{m, outRaw, v.book, immediate}, nil
}
