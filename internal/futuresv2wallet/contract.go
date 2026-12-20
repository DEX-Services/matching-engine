package futuresv2wallet

import (
	"errors"
	"regexp"
)

const Version = 2

var (
	ErrInvalid  = errors.New("invalid Futures V2 command")
	validID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	validSymbol = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,63}$`)
)

// Command field order and omitempty behavior are the canonical wallet ABI.
// Keep this shape in sync with Dex-Backend's futuresv2wire.Command.
// Raw wallet currency amounts use the standard wallet scale (six decimals).
// QtyRaw and price fields use engine fixed-point atoms (eight decimals).
type Command struct {
	Version         int    `json:"version"`
	Kind            string `json:"kind"`
	EffectID        string `json:"effectId"`
	Symbol          string `json:"symbol"`
	PolicyID        string `json:"policyId,omitempty"`
	OrderID         string `json:"orderId,omitempty"`
	UserID          string `json:"userId,omitempty"`
	LotID           string `json:"lotId,omitempty"`
	EvidenceID      string `json:"evidenceId,omitempty"`
	IncidentID      string `json:"incidentId,omitempty"`
	WindowID        string `json:"windowId,omitempty"`
	WindowVersion   int64  `json:"windowVersion,omitempty"`
	ExpectedVersion int64  `json:"expectedVersion,omitempty"`
	RiskRaw         int64  `json:"riskRaw,omitempty"`
	FeeRaw          int64  `json:"feeRaw,omitempty"`
	OpeningRaw      int64  `json:"openingRaw,omitempty"`
	QtyRaw          int64  `json:"qtyRaw,omitempty"`
	LimitPriceRaw   int64  `json:"limitPriceRaw,omitempty"`
	MaxPriceRaw     int64  `json:"maxPriceRaw,omitempty"`
	Leverage        int64  `json:"leverage,omitempty"`
	Side            string `json:"side,omitempty"`
	TimeInForce     string `json:"timeInForce,omitempty"`
}

// ValidateEnvelope validates transport identity and rejects monetary
// instructions attached to proof-based commands. It is not the wallet's
// validation of amounts, economics, authority, ownership, CAS or replay.
func (c Command) ValidateEnvelope() error {
	if c.Version != Version || !validID.MatchString(c.EffectID) || !validSymbol.MatchString(c.Symbol) {
		return ErrInvalid
	}
	for _, s := range []string{c.PolicyID, c.OrderID, c.UserID, c.LotID, c.EvidenceID, c.IncidentID, c.WindowID} {
		if s != "" && !validID.MatchString(s) {
			return ErrInvalid
		}
	}
	for _, n := range []int64{c.ExpectedVersion, c.WindowVersion, c.RiskRaw, c.FeeRaw, c.OpeningRaw, c.QtyRaw, c.LimitPriceRaw, c.MaxPriceRaw, c.Leverage} {
		if n < 0 {
			return ErrInvalid
		}
	}
	noMoney := c.RiskRaw == 0 && c.FeeRaw == 0 && c.OpeningRaw == 0 && c.QtyRaw == 0 && c.LimitPriceRaw == 0 && c.MaxPriceRaw == 0 && c.Leverage == 0 && c.Side == ""
	if c.LotID != "" {
		return ErrInvalid
	}
	switch c.Kind {
	case "cancel", "execute":
		if (c.WindowID != "") != (c.WindowVersion > 0) {
			return ErrInvalid
		}
	case "recover-window":
		if c.WindowVersion != 0 {
			return ErrInvalid
		}
	default:
		if c.WindowID != "" || c.WindowVersion != 0 {
			return ErrInvalid
		}
	}
	if c.TimeInForce != "" && (c.Kind != "reserve" || (c.TimeInForce != "GTC" && c.TimeInForce != "IOC")) {
		return ErrInvalid
	}
	switch c.Kind {
	case "reserve":
		if c.OrderID != "" && c.UserID != "" && c.PolicyID != "" && c.EvidenceID == "" && c.IncidentID == "" && c.ExpectedVersion == 0 &&
			c.QtyRaw > 0 && c.Leverage >= 1 && c.Leverage <= 100 && c.LimitPriceRaw > 0 && c.MaxPriceRaw >= c.LimitPriceRaw &&
			((c.Side == "LONG" && c.MaxPriceRaw == c.LimitPriceRaw) || c.Side == "SHORT") {
			return nil
		}
	case "cancel":
		if noMoney && c.OrderID != "" && c.UserID != "" && c.EvidenceID == "" && c.IncidentID == "" && c.PolicyID == "" && c.ExpectedVersion >= 1 {
			return nil
		}
	case "execute":
		if noMoney && c.EvidenceID != "" && c.ExpectedVersion == 0 && c.OrderID == "" && c.UserID == "" && c.PolicyID == "" {
			return nil
		}
	case "recover-window":
		if noMoney && c.WindowID != "" && c.IncidentID == "" && c.EvidenceID == "" && c.ExpectedVersion >= 1 && c.OrderID == "" && c.UserID == "" && c.PolicyID == "" {
			return nil
		}
	case "recover", "release-unused":
		if noMoney && c.IncidentID != "" && c.EvidenceID != "" && c.ExpectedVersion >= 1 && c.OrderID == "" && c.UserID == "" && c.PolicyID == "" {
			return nil
		}
	}
	return ErrInvalid
}

// Receipt represents a durably committed standard wallet effect. WriterEpoch
// is immutable original provenance, not the generation that read versus wrote
// an already committed receipt on exact replay.
type Receipt struct {
	EffectID           string `json:"effectId"`
	Kind               string `json:"kind"`
	Symbol             string `json:"symbol"`
	EvidenceID         string `json:"evidenceId,omitempty"`
	IncidentID         string `json:"incidentId,omitempty"`
	WindowID           string `json:"windowId,omitempty"`
	Version            int64  `json:"version"`
	Replayed           bool   `json:"replayed"`
	Status             string `json:"status"`
	RevenueRaw         int64  `json:"revenueRaw"`
	RecoveredProfitRaw int64  `json:"recoveredProfitRaw"`
	TreasuryRaw        int64  `json:"treasuryRaw"`
	UnfundedRaw        int64  `json:"unfundedRaw"`
	CommandDigest      string `json:"commandDigest"`
	WriterEpoch        int64  `json:"writerEpoch"`
}
