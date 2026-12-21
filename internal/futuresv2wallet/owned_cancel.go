package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const OwnedCancelResolvePath = "/internal/v2/futures/owned-cancel/resolve"
const OwnedCancelExecutePath = "/internal/v2/futures/owned-cancel/execute"

type OwnedCancelRequest struct {
	ReleaseRef    string  `json:"releaseRef"`
	ReleaseEpoch  int64   `json:"releaseEpoch"`
	IntentID      string  `json:"intentId"`
	ConsentDigest string  `json:"consentDigest"`
	Command       Command `json:"command"`
	CommandDigest string  `json:"commandDigest"`
}

func (c OwnedCancelRequest) Valid() bool {
	cm := c.Command
	if !recoveryID.MatchString(c.ReleaseRef) || c.ReleaseEpoch < 1 || !recoveryID.MatchString(c.IntentID) ||
		!validRecoveryDigest(c.ConsentDigest) || !validRecoveryDigest(c.CommandDigest) ||
		!ordinaryStandardCommand(cm) || cm.Kind != "cancel" || !strings.HasPrefix(cm.OrderID, "v2-") ||
		!validRecoveryDigest(strings.TrimPrefix(cm.OrderID, "v2-")) || cm.ExpectedVersion < 1 || cm.ExpectedVersion == math.MaxInt64 {
		return false
	}
	id, _ := json.Marshal([]any{"futures-v2-cancel-v1", c.ReleaseRef, c.ReleaseEpoch, cm.Symbol, cm.UserID, cm.OrderID, cm.ExpectedVersion, c.IntentID, c.ConsentDigest})
	cmd, _ := json.Marshal(cm)
	return "cancel-v2-"+ownedDigest(id) == cm.EffectID && c.CommandDigest == ownedDigest(cmd)
}

// OwnedCancelReceipt is the wallet business receipt. Generation and
// the digest are intentionally bound in the outer canonical audit envelope,
// not repeated inside this distinct response shape.
type OwnedCancelReceipt struct {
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
}

type OwnedCancelResult struct {
	ReleaseRef            string             `json:"releaseRef"`
	Account               string             `json:"account"`
	OrderID               string             `json:"orderId"`
	IntentID              string             `json:"intentId"`
	ConsentDigest         string             `json:"consentDigest"`
	CommandDigest         string             `json:"commandDigest"`
	ReleaseEpoch          int64              `json:"releaseEpoch"`
	WriterGeneration      int64              `json:"writerGeneration"`
	Receipt               OwnedCancelReceipt `json:"receipt"`
	QtyRaw                int64              `json:"qtyRaw"`
	FilledBeforeRaw       int64              `json:"filledBeforeRaw"`
	FilledAfterRaw        int64              `json:"filledAfterRaw"`
	OpenHoldBeforeRaw     int64              `json:"openHoldBeforeRaw"`
	OpenHoldAfterRaw      int64              `json:"openHoldAfterRaw"`
	ReleasedRaw           int64              `json:"releasedRaw"`
	PositionHoldBeforeRaw int64              `json:"positionHoldBeforeRaw"`
	PositionHoldAfterRaw  int64              `json:"positionHoldAfterRaw"`
	WalletTotalBeforeRaw  int64              `json:"walletTotalBeforeRaw"`
	WalletTotalAfterRaw   int64              `json:"walletTotalAfterRaw"`
}

func (v OwnedCancelResult) ValidFor(in OwnedCancelRequest, current int64) bool {
	c, r := in.Command, v.Receipt
	return in.Valid() && v.ReleaseRef == in.ReleaseRef && v.ReleaseEpoch == in.ReleaseEpoch &&
		v.Account == c.UserID && v.OrderID == c.OrderID && v.IntentID == in.IntentID && v.ConsentDigest == in.ConsentDigest && v.CommandDigest == in.CommandDigest &&
		v.WriterGeneration > 0 && v.WriterGeneration <= current && (r.Replayed || v.WriterGeneration == current) &&
		r.EffectID == c.EffectID && r.Symbol == c.Symbol && r.Kind == "cancel" && r.Version == c.ExpectedVersion+1 && r.Status == "applied" &&
		r.EvidenceID == "" && r.IncidentID == "" && r.WindowID == "" && r.RevenueRaw == 0 && r.RecoveredProfitRaw == 0 && r.TreasuryRaw == 0 && r.UnfundedRaw == 0 &&
		v.QtyRaw > 0 && v.FilledBeforeRaw >= 0 && v.FilledBeforeRaw < v.QtyRaw && v.FilledBeforeRaw == v.FilledAfterRaw &&
		v.OpenHoldBeforeRaw > 0 && v.OpenHoldAfterRaw == 0 && v.ReleasedRaw == v.OpenHoldBeforeRaw && v.PositionHoldBeforeRaw >= 0 &&
		v.PositionHoldBeforeRaw == v.PositionHoldAfterRaw && v.WalletTotalBeforeRaw == v.WalletTotalAfterRaw &&
		v.WalletTotalBeforeRaw >= v.OpenHoldBeforeRaw && v.WalletTotalBeforeRaw-v.OpenHoldBeforeRaw >= v.PositionHoldBeforeRaw
}

// ExecuteOwnedCancel sends the exact independently staged intent to the
// canonical owner. It never uses the generic wallet cancel command endpoint,
// and never changes intent or effect ID across an ambiguous result.
func (a *OwnedAuthorityClient) ExecuteOwnedCancel(ctx context.Context, lease Lease, in OwnedCancelRequest) (OwnedCancelResult, error) {
	var zero OwnedCancelResult
	raw, e := a.cancelRoundTrip(ctx, lease, in, OwnedCancelExecutePath)
	if e != nil {
		return zero, e
	}
	var got OwnedCancelResult
	if !strictRecoveryJSON(raw, &got) || !got.ValidFor(in, lease.epoch) {
		return zero, ErrUnknown
	}
	return got, nil
}

func (a *OwnedAuthorityClient) cancelRoundTrip(ctx context.Context, lease Lease, in OwnedCancelRequest, path string) ([]byte, error) {
	if a == nil || a.client == nil || ctx == nil || !in.Valid() || in.ReleaseRef != a.release || in.ReleaseEpoch != a.releaseEpoch ||
		!a.client.MatchesBinding(lease.symbol, lease.owner) || !lease.Matches(in.Command.Symbol, a.client.writer, lease.epoch) ||
		(path != OwnedCancelResolvePath && path != OwnedCancelExecutePath) {
		return nil, ErrAuthority
	}
	base, ok := strings.CutSuffix(a.client.url, SettlementPath)
	if !ok {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(in)
	if e != nil {
		return nil, ErrAuthority
	}
	ctx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, lease.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(lease.epoch, 10))
	req.Header.Set(WriterTokenHeader, lease.token)
	r, e := a.client.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusConflict || r.StatusCode == http.StatusForbidden || r.StatusCode == http.StatusBadRequest || r.StatusCode == http.StatusUnauthorized {
		return nil, &Rejected{Status: r.StatusCode}
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.StatusCode != http.StatusOK || e != nil || media != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, maxRuntimeEvidence+1))
	if e != nil || len(raw) > maxRuntimeEvidence || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	return raw, nil
}

func IsOwnedCancelDenied(e error) bool {
	var no *Rejected
	return errors.As(e, &no)
}

func (v OwnedCancelResult) ValidFresh(in OwnedCancelRequest, current int64) bool {
	return in.Valid() && v.ReleaseRef == in.ReleaseRef && v.ReleaseEpoch == in.ReleaseEpoch && v.Account == in.Command.UserID &&
		v.OrderID == in.Command.OrderID && v.IntentID == in.IntentID && v.ConsentDigest == in.ConsentDigest && v.CommandDigest == in.CommandDigest &&
		v.WriterGeneration == current && v.Receipt == (OwnedCancelReceipt{}) && v.QtyRaw > 0 && v.FilledBeforeRaw >= 0 && v.FilledBeforeRaw < v.QtyRaw &&
		v.FilledBeforeRaw == v.FilledAfterRaw && v.OpenHoldBeforeRaw > 0 && v.OpenHoldBeforeRaw == v.OpenHoldAfterRaw && v.ReleasedRaw == 0 &&
		v.PositionHoldBeforeRaw >= 0 && v.PositionHoldBeforeRaw == v.PositionHoldAfterRaw && v.WalletTotalBeforeRaw == v.WalletTotalAfterRaw &&
		v.WalletTotalBeforeRaw >= v.OpenHoldBeforeRaw && v.WalletTotalBeforeRaw-v.OpenHoldBeforeRaw >= v.PositionHoldBeforeRaw
}

func (a *OwnedAuthorityClient) ResolveOwnedCancel(ctx context.Context, lease Lease, in OwnedCancelRequest) (OwnedCancelResult, bool, error) {
	var got OwnedCancelResult
	raw, e := a.cancelRoundTrip(ctx, lease, in, OwnedCancelResolvePath)
	if e != nil {
		return got, false, e
	}
	if !strictRecoveryJSON(raw, &got) {
		return OwnedCancelResult{}, false, ErrUnknown
	}
	if got.ValidFresh(in, lease.epoch) {
		return got, false, nil
	}
	if got.Receipt.Replayed && got.ValidFor(in, lease.epoch) {
		return got, true, nil
	}
	return OwnedCancelResult{}, false, ErrUnknown
}
