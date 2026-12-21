package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const OwnedOrderResolvePath = "/internal/v2/futures/owned-order/resolve"

type OwnedOrderResolveRequest struct {
	Symbol        string `json:"symbol"`
	Account       string `json:"account"`
	ClientID      string `json:"clientId"`
	Side          string `json:"side"`
	LimitPriceRaw int64  `json:"limitPriceRaw"`
	QtyRaw        int64  `json:"qtyRaw"`
	Leverage      int64  `json:"leverage"`
}

type ownedOrderResolveReply struct {
	Symbol        string    `json:"symbol"`
	Account       string    `json:"account"`
	ClientID      string    `json:"clientId"`
	ReleaseRef    string    `json:"releaseRef"`
	ReleaseEpoch  int64     `json:"releaseEpoch"`
	ApprovalID    string    `json:"approvalId"`
	OrderID       string    `json:"orderId"`
	Command       []byte    `json:"command"`
	CommandDigest string    `json:"commandDigest"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

// ResolvedOwnedOrder gives only the canonical wallet's expected reservation.
// Actual admission checks the opaque ticket again in the write transaction.
type ResolvedOwnedOrder struct {
	ApprovalID string
	Command    Command
	ExpiresAt  time.Time
}

func (a *OwnedAuthorityClient) ResolveOpening(ctx context.Context, lease Lease, ticket OwnedGatewayTicket, in OwnedOrderResolveRequest) (ResolvedOwnedOrder, error) {
	var zero ResolvedOwnedOrder
	if a == nil || a.client == nil || ctx == nil || !a.client.MatchesBinding(lease.symbol, lease.owner) ||
		!lease.Matches(in.Symbol, a.client.writer, lease.epoch) || !leaseToken.MatchString(ticket.value) || len(ticket.value) != 43 ||
		!validOwnedActor(in.Account, in.ClientID) || in.LimitPriceRaw <= 0 || in.QtyRaw <= 0 ||
		in.Leverage < 1 || in.Leverage > 100 || (in.Side != "LONG" && in.Side != "SHORT") {
		return zero, ErrAuthority
	}
	base, ok := strings.CutSuffix(a.client.url, SettlementPath)
	if !ok {
		return zero, ErrAuthority
	}
	body, _ := json.Marshal(in)
	ctx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, base+OwnedOrderResolvePath, bytes.NewReader(body))
	if e != nil {
		return zero, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, lease.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(lease.epoch, 10))
	req.Header.Set(WriterTokenHeader, lease.token)
	req.Header.Set(GatewayTicketHeader, ticket.value)
	r, e := a.client.http.Do(req)
	if e != nil {
		return zero, ErrAuthority
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return zero, ErrAuthority
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		return zero, ErrAuthority
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, maxRuntimeEvidence+1))
	var result ownedOrderResolveReply
	if e != nil || len(raw) > maxRuntimeEvidence || !strictRecoveryJSON(raw, &result) {
		return zero, ErrAuthority
	}
	now := time.Now().UTC()
	id := ownedOrderID(in.Symbol, a.release, in.Account, in.ClientID)
	if result.Symbol != in.Symbol || result.Account != in.Account || result.ClientID != in.ClientID || result.ReleaseRef != a.release ||
		result.ReleaseEpoch != a.releaseEpoch || !recoveryID.MatchString(result.ApprovalID) || result.OrderID != id ||
		result.CommandDigest != ownedDigest(result.Command) || !result.ExpiresAt.After(now) || result.ExpiresAt.Sub(now) > 2*time.Minute {
		return zero, ErrAuthority
	}
	var cmd Command
	if !strictRecoveryJSON(result.Command, &cmd) || !ordinaryStandardCommand(cmd) ||
		cmd.Kind != "reserve" || cmd.Symbol != in.Symbol || cmd.UserID != in.Account || cmd.OrderID != id || cmd.EffectID != "reserve-"+id ||
		cmd.Side != in.Side || cmd.LimitPriceRaw != in.LimitPriceRaw || cmd.QtyRaw != in.QtyRaw || cmd.Leverage != in.Leverage ||
		cmd.TimeInForce != "GTC" || cmd.RiskRaw < 1 {
		return zero, ErrAuthority
	}
	canonical, e := json.Marshal(cmd)
	if e != nil || !bytes.Equal(canonical, result.Command) {
		return zero, ErrAuthority
	}
	return ResolvedOwnedOrder{result.ApprovalID, cmd, result.ExpiresAt}, nil
}
