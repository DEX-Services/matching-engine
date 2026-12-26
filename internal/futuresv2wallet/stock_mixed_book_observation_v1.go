package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

const (
	StockMixedBookObservationKindV1     = "STOCK_MIXED_V3_BOOK_OBSERVATION_V1"
	StockMixedCloseInstructionKindV1    = "STOCK_MIXED_V3_MANUAL_CLOSE_V1"
	StockMixedProtectionAbsenceKindV1   = "STOCK_MIXED_V3_PROTECTION_ABSENCE_V1"
	StockMixedProtectionInventoryKindV1 = "STOCK_MIXED_V3_PROTECTION_INVENTORY_V1"
	StockMixedCloseInstructionDomainV1  = "BITDX_FUTURES_STOCK_MIXED_V3_MANUAL_CLOSE_V1\n"
	StockMixedProtectionAbsenceDomainV1 = "BITDX_FUTURES_STOCK_MIXED_V3_PROTECTION_ABSENCE_V1\n"
)

// Bounded read-only stock V3 observation. Neither this wire nor a valid
// observation grants native execution, original settlement or publication.
type StockMixedBookObservationV1 struct {
	Version                 int                         `json:"version"`
	Kind                    string                      `json:"kind"`
	ActionRef               string                      `json:"actionRef"`
	EffectID                string                      `json:"effectId"`
	Head                    ConditionalProtectionHeadV1 `json:"head"`
	CloseInstructionSHA256  string                      `json:"closeInstructionSha256"`
	ProtectionAbsenceSHA256 string                      `json:"protectionAbsenceSha256"`
	CloseOrderRef           string                      `json:"closeOrderRef"`
	CloseOrderSide          string                      `json:"closeOrderSide"`
	OpenOrderSide           string                      `json:"openOrderSide"`
	Closer                  AtomicV3ExitLeg             `json:"closer"`
	Opener                  OwnerModeRecoveryBookRowV3  `json:"opener"`
	QtyRaw                  int64                       `json:"qtyRaw"`
	PriceRaw                int64                       `json:"priceRaw"`
	ObservedUnix            int64                       `json:"observedUnix"`
	ExpiresUnix             int64                       `json:"expiresUnix"`
}

type StockMixedCloseInstructionV1 struct {
	Version        int                         `json:"version"`
	Kind           string                      `json:"kind"`
	ActionRef      string                      `json:"actionRef"`
	EffectID       string                      `json:"effectId"`
	Head           ConditionalProtectionHeadV1 `json:"head"`
	SignerRef      string                      `json:"signerRef"`
	CloseOrderRef  string                      `json:"closeOrderRef"`
	CloseOrderSide string                      `json:"closeOrderSide"`
	OrderType      string                      `json:"orderType"`
	TimeInForce    string                      `json:"timeInForce"`
	ReduceOnly     bool                        `json:"reduceOnly"`
	Closer         AtomicV3ExitLeg             `json:"closer"`
	MinPriceRaw    int64                       `json:"minPriceRaw"`
	MaxPriceRaw    int64                       `json:"maxPriceRaw"`
	TickRaw        int64                       `json:"tickRaw"`
	ObservedUnix   int64                       `json:"observedUnix"`
	ExpiresUnix    int64                       `json:"expiresUnix"`
}

type StockMixedProtectionAbsenceV1 struct {
	Version                int                         `json:"version"`
	Kind                   string                      `json:"kind"`
	ActionRef              string                      `json:"actionRef"`
	EffectID               string                      `json:"effectId"`
	Head                   ConditionalProtectionHeadV1 `json:"head"`
	SignerRef              string                      `json:"signerRef"`
	CloseInstructionSHA256 string                      `json:"closeInstructionSha256"`
	CloserLotID            string                      `json:"closerLotId"`
	CloserLotVersion       int64                       `json:"closerLotVersion"`
	OpenerOrderID          string                      `json:"openerOrderId"`
	OpenerOrderVersion     int64                       `json:"openerOrderVersion"`
	InventoryRef           string                      `json:"inventoryRef"`
	InventorySHA256        string                      `json:"inventorySha256"`
	Complete               bool                        `json:"complete"`
	ConditionalAbsent      bool                        `json:"conditionalAbsent"`
	BotAbsent              bool                        `json:"botAbsent"`
	PairedAbsent           bool                        `json:"pairedAbsent"`
	ObservedUnix           int64                       `json:"observedUnix"`
	ExpiresUnix            int64                       `json:"expiresUnix"`
}

// Complete same-contract coverage, not only an assertion about the two
// chosen legs. Every potentially competing nonordinary source must be
// covered by the independently authorized reader for the same head. The
// native implementation must still recheck these sources under its lock.
type StockMixedProtectionInventoryV1 struct {
	Version            int                         `json:"version"`
	Kind               string                      `json:"kind"`
	Head               ConditionalProtectionHeadV1 `json:"head"`
	InventoryRef       string                      `json:"inventoryRef"`
	CloserLotID        string                      `json:"closerLotId"`
	CloserLotVersion   int64                       `json:"closerLotVersion"`
	OpenerOrderID      string                      `json:"openerOrderId"`
	OpenerOrderVersion int64                       `json:"openerOrderVersion"`
	CloserMarginMode   string                      `json:"closerMarginMode"`
	CloserPolicyRef    string                      `json:"closerPolicyRef"`
	CloserPolicySHA256 string                      `json:"closerPolicySha256"`
	OpenerMarginMode   string                      `json:"openerMarginMode"`
	OpenerOrderType    string                      `json:"openerOrderType"`
	OpenerTimeInForce  string                      `json:"openerTimeInForce"`
	ExecutionFeeClass  string                      `json:"executionFeeClass"`
	ProtectionBookRefs []string                    `json:"protectionBookRefs"`
	StopLossRefs       []string                    `json:"stopLossRefs"`
	TakeProfitRefs     []string                    `json:"takeProfitRefs"`
	DualProtectionRefs []string                    `json:"dualProtectionRefs"`
	BotRefs            []string                    `json:"botRefs"`
	PairedCloseRefs    []string                    `json:"pairedCloseRefs"`
}

// Pins only from separately configured verified sources, never from the
// arguments being decoded. Neither signer is inferred from supplied bytes.
type StockMixedBookPinsV1 struct {
	Head                                                                                         ConditionalProtectionHeadV1
	CloseOwnerID, CloseInstructionSHA256, ProtectionAbsenceSHA256, InventoryRef, InventorySHA256 string
	MinPriceRaw, MaxPriceRaw, TickRaw                                                            int64
	CloseOwner, ProtectionAbsenceSigner                                                          OwnerFeeSignerPinV1
}

// StockMixedEffectIDV1 is stable across independent observations and
// retries of the same manual close. Restricted ASCII identifiers give
// the exact same quoted JSON string bytes as PostgreSQL to_json.
func StockMixedEffectIDV1(h ConditionalProtectionHeadV1, owner, closeOrderRef string) string {
	if !ownerModeIDsV3(h.ReleaseRef, owner, closeOrderRef) || !atomicV3ExitSymbol(h.Symbol) || h.ReleaseEpoch <= 0 {
		return ""
	}
	const domain = "BITDX_FUTURES_STOCK_MIXED_EFFECT_V1\n"
	original := domain + strconv.Quote(h.ReleaseRef) + "\n" + strconv.FormatInt(h.ReleaseEpoch, 10) +
		"\n" + strconv.Quote(h.Symbol) + "\n" + strconv.Quote(owner) + "\n" + strconv.Quote(closeOrderRef)
	return "mixed-effect-" + ownerModeDigestV3([]byte(original))
}

func stockMixedWindowV1(observed, expires, now, deadline int64) bool {
	return observed > 0 && observed <= now && now < expires && expires <= deadline && expires <= 999999999999
}

func stockMixedBetterFirstV1(next, current OwnerModeRecoveryBookRowV3) bool {
	if current.ID == "" {
		return true
	}
	if next.PriceRaw != current.PriceRaw {
		if next.Side == "LONG" {
			return next.PriceRaw > current.PriceRaw
		}
		return next.PriceRaw < current.PriceRaw
	}
	if next.CreatedNS != current.CreatedNS {
		return next.CreatedNS < current.CreatedNS
	}
	return next.ID < current.ID
}

func stockMixedExplicitEmptyV1(inventory StockMixedProtectionInventoryV1) bool {
	for _, refs := range [][]string{inventory.ProtectionBookRefs, inventory.StopLossRefs, inventory.TakeProfitRefs,
		inventory.DualProtectionRefs, inventory.BotRefs, inventory.PairedCloseRefs} {
		if refs == nil || len(refs) != 0 {
			return false
		}
	}
	return true
}

// PrepareStockMixedBookObservationV1 reconstructs the exact first eligible
// candidate from an already verified complete V3 Book. It never bypasses an
// unsupported best order, guesses that another Book is empty, or spends
// ordinary clearing funds. The dedicated native transaction must separately
// verify and atomically apply fully funded custody/pool mutations, or refuse.
func PrepareStockMixedBookObservationV1(v NativePlanVerifiedPrestateV1, p StockMixedBookPinsV1, closeRaw, closeSig, absenceRaw, absenceSig, inventoryRaw []byte, now int64) ([]byte, error) {
	fail := ErrOwnerModeInvalidV3
	if !conditionalStockCurrentV1(v, now) || p.Head != conditionalHeadV1(v) ||
		!ownerModeIDsV3(p.CloseOwnerID, p.InventoryRef) || !ownerModeDigestsV3(p.CloseInstructionSHA256, p.ProtectionAbsenceSHA256, p.InventorySHA256) ||
		!feeSignerPinGoodV1(p.CloseOwner) || !feeSignerPinGoodV1(p.ProtectionAbsenceSigner) ||
		p.CloseOwner.Ref == p.Head.WriterID || p.ProtectionAbsenceSigner.Ref == p.Head.WriterID ||
		p.CloseOwner.Ref == p.ProtectionAbsenceSigner.Ref || p.CloseOwner.Ref == v.pin.CheckpointSignerRef || p.ProtectionAbsenceSigner.Ref == v.pin.CheckpointSignerRef ||
		bytes.Equal(p.CloseOwner.Key, p.ProtectionAbsenceSigner.Key) || bytes.Equal(p.CloseOwner.Key, v.pin.CheckpointSigner) || bytes.Equal(p.ProtectionAbsenceSigner.Key, v.pin.CheckpointSigner) ||
		len(closeRaw) == 0 || len(closeRaw) > 8192 || len(absenceRaw) == 0 || len(absenceRaw) > 8192 || len(inventoryRaw) == 0 || len(inventoryRaw) > 8192 ||
		len(closeSig) != 64 || len(absenceSig) != 64 {
		return nil, fail
	}
	closeRaw, closeSig, absenceRaw, absenceSig, inventoryRaw = bytes.Clone(closeRaw), bytes.Clone(closeSig), bytes.Clone(absenceRaw), bytes.Clone(absenceSig), bytes.Clone(inventoryRaw)
	p.CloseOwner.Key, p.ProtectionAbsenceSigner.Key = bytes.Clone(p.CloseOwner.Key), bytes.Clone(p.ProtectionAbsenceSigner.Key)
	var c StockMixedCloseInstructionV1
	var a StockMixedProtectionAbsenceV1
	var i StockMixedProtectionInventoryV1
	if ownerModeDigestV3(closeRaw) != p.CloseInstructionSHA256 || ownerModeDigestV3(absenceRaw) != p.ProtectionAbsenceSHA256 || ownerModeDigestV3(inventoryRaw) != p.InventorySHA256 ||
		!ownerModeDecodeV3(closeRaw, &c, 8192) || !ownerModeDecodeV3(absenceRaw, &a, 8192) || !ownerModeDecodeV3(inventoryRaw, &i, 8192) ||
		!feeVerifyV1(p.CloseOwner, StockMixedCloseInstructionDomainV1, closeRaw, closeSig) ||
		!feeVerifyV1(p.ProtectionAbsenceSigner, StockMixedProtectionAbsenceDomainV1, absenceRaw, absenceSig) {
		return nil, fail
	}
	deadline := min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix)
	l := c.Closer
	if c.Version != 1 || c.Kind != StockMixedCloseInstructionKindV1 || c.Head != p.Head || c.SignerRef != p.CloseOwner.Ref ||
		!ownerModeIDsV3(c.ActionRef, c.EffectID, c.CloseOrderRef, l.LotID) || len(c.ActionRef) <= len("mixed-") || !strings.HasPrefix(c.ActionRef, "mixed-") || c.EffectID != StockMixedEffectIDV1(p.Head, p.CloseOwnerID, c.CloseOrderRef) ||
		c.ActionRef == c.EffectID || c.CloseOrderRef != l.InstructionRef || c.CloseOrderRef == l.OrderID || v.effects[c.EffectID] || l.OwnerID != p.CloseOwnerID ||
		c.OrderType != "LIMIT" || c.TimeInForce != "IOC" || !c.ReduceOnly || !atomicV3ExitValidLeg(l) || !conditionalLotMatchesV1(v, l) || l.EntryNotionalRaw <= 0 ||
		c.ObservedUnix < v.checkpoint.ObservedUnix || c.MinPriceRaw != p.MinPriceRaw || c.MaxPriceRaw != p.MaxPriceRaw || c.TickRaw != p.TickRaw ||
		c.MinPriceRaw <= 0 || c.MaxPriceRaw < c.MinPriceRaw || c.TickRaw <= 0 || l.LimitRaw < c.MinPriceRaw || l.LimitRaw > c.MaxPriceRaw ||
		l.LimitRaw%c.TickRaw != 0 || !stockMixedWindowV1(c.ObservedUnix, c.ExpiresUnix, now, deadline) {
		return nil, fail
	}
	openSide, closeSide := "BUY", "SELL"
	if l.Side == "SHORT" {
		openSide, closeSide = "SELL", "BUY"
	}
	if c.CloseOrderSide != closeSide {
		return nil, fail
	}
	// Choose the actual first candidate before any support/ownership checks.
	// Invalid or under-sized at the front means HOLD, never skip to later.
	var m OwnerModeRecoveryBookRowV3
	for _, row := range v.currentRows {
		if row.ID == c.CloseOrderRef {
			return nil, fail
		}
		if row.Side == l.Side && stockMixedBetterFirstV1(row, m) {
			m = row
		}
	}
	mc, ok := v.custody[m.Account]
	if m.ID == "" || !ok || mc.OwnerID != m.Account || m.Account == l.OwnerID || m.CustodyRef == l.CustodyRef || m.ID == c.CloseOrderRef || m.ID == l.OrderID ||
		m.CustodyRef != mc.CustodyRef || m.CustodyVersion != mc.Version || m.CustodySHA256 != mc.CustodySHA256 ||
		m.RemainingRaw != l.QtyRaw || m.Version < 1 || m.Version == math.MaxInt64 || m.CustodyVersion < 1 || m.CustodyVersion == math.MaxInt64 ||
		m.PriceRaw < c.MinPriceRaw || m.PriceRaw > c.MaxPriceRaw || m.PriceRaw > m.MaxPriceRaw || m.PriceRaw%c.TickRaw != 0 ||
		(closeSide == "SELL" && m.PriceRaw < l.LimitRaw) || (closeSide == "BUY" && m.PriceRaw > l.LimitRaw) {
		return nil, fail
	}
	for _, other := range v.lots {
		if other.Account == m.Account && other.Side != m.Side {
			return nil, fail
		}
	}
	if a.Version != 1 || a.Kind != StockMixedProtectionAbsenceKindV1 || a.Head != p.Head || a.SignerRef != p.ProtectionAbsenceSigner.Ref ||
		a.ActionRef != c.ActionRef || a.EffectID != c.EffectID || a.CloseInstructionSHA256 != p.CloseInstructionSHA256 ||
		a.CloserLotID != l.LotID || a.CloserLotVersion != l.Version || a.OpenerOrderID != m.ID || a.OpenerOrderVersion != m.Version ||
		a.InventoryRef != p.InventoryRef || a.InventorySHA256 != p.InventorySHA256 ||
		!a.Complete || !a.ConditionalAbsent || !a.BotAbsent || !a.PairedAbsent || a.ObservedUnix < c.ObservedUnix ||
		!stockMixedWindowV1(a.ObservedUnix, a.ExpiresUnix, now, deadline) ||
		i.Version != 1 || i.Kind != StockMixedProtectionInventoryKindV1 || i.Head != p.Head || i.InventoryRef != p.InventoryRef ||
		i.CloserLotID != l.LotID || i.CloserLotVersion != l.Version || i.OpenerOrderID != m.ID || i.OpenerOrderVersion != m.Version ||
		i.CloserMarginMode != "ISOLATED" || i.CloserPolicyRef != l.PolicyRef || i.CloserPolicySHA256 != l.PolicySHA256 ||
		i.OpenerMarginMode != "ISOLATED" || i.OpenerOrderType != "LIMIT" || i.OpenerTimeInForce != "GTC" || i.ExecutionFeeClass != "EXACT_ZERO" || !stockMixedExplicitEmptyV1(i) {
		return nil, fail
	}
	raw, err := json.Marshal(StockMixedBookObservationV1{
		Version: 1, Kind: StockMixedBookObservationKindV1, ActionRef: c.ActionRef, EffectID: c.EffectID, Head: p.Head,
		CloseInstructionSHA256: p.CloseInstructionSHA256, ProtectionAbsenceSHA256: p.ProtectionAbsenceSHA256,
		CloseOrderRef: c.CloseOrderRef, CloseOrderSide: closeSide, OpenOrderSide: openSide, Closer: l, Opener: m,
		QtyRaw: l.QtyRaw, PriceRaw: m.PriceRaw, ObservedUnix: max(v.checkpoint.ObservedUnix, c.ObservedUnix, a.ObservedUnix),
		ExpiresUnix: min(deadline, c.ExpiresUnix, a.ExpiresUnix),
	})
	if err != nil || len(raw) > 16384 {
		return nil, fail
	}
	return raw, nil
}

// Verifies the peer's byte-for-byte observation, not its authority. An
// independently verified exact economic/native original is separate.
func VerifyStockMixedBookObservationV1(raw []byte, v NativePlanVerifiedPrestateV1, p StockMixedBookPinsV1, closeRaw, closeSig, absenceRaw, absenceSig, inventoryRaw []byte, now int64) (StockMixedBookObservationV1, error) {
	var z StockMixedBookObservationV1
	if len(raw) == 0 || len(raw) > 16384 {
		return z, ErrOwnerModeInvalidV3
	}
	raw = bytes.Clone(raw)
	expected, err := PrepareStockMixedBookObservationV1(v, p, closeRaw, closeSig, absenceRaw, absenceSig, inventoryRaw, now)
	if err != nil || !bytes.Equal(raw, expected) || !ownerModeDecodeV3(expected, &z, 16384) {
		return StockMixedBookObservationV1{}, ErrOwnerModeInvalidV3
	}
	return z, nil
}
