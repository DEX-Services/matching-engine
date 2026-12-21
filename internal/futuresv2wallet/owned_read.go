package futuresv2wallet

import (
	"context"
	"strings"
)

type OwnedCurrent struct {
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	WriterGeneration int64  `json:"writerGeneration"`
}

type OwnedOrderView struct {
	CheckpointRef    string `json:"checkpointRef"`
	OrderID          string `json:"orderId"`
	Account          string `json:"account"`
	ClientID         string `json:"clientId"`
	Side             string `json:"side"`
	Status           string `json:"status"`
	PriceRaw         int64  `json:"priceRaw"`
	QtyRaw           int64  `json:"qtyRaw"`
	FilledRaw        int64  `json:"filledRaw"`
	HeldRaw          int64  `json:"heldRaw"`
	CreatedNS        int64  `json:"createdNS"`
	Leverage         int64  `json:"leverage"`
	Version          int64  `json:"version"`
	WriterGeneration int64  `json:"writerGeneration"`
	Present          bool   `json:"present"`
}

type OwnedPlacementView struct {
	CheckpointRef    string   `json:"checkpointRef"`
	OrderID          string   `json:"orderId"`
	Account          string   `json:"account"`
	ClientID         string   `json:"clientId"`
	Status           string   `json:"status"`
	QtyRaw           int64    `json:"qtyRaw"`
	FilledRaw        int64    `json:"filledRaw"`
	TradeIDs         []string `json:"tradeIds"`
	Version          int64    `json:"version"`
	WriterGeneration int64    `json:"writerGeneration"`
	Present          bool     `json:"present"`
}

func (a *OwnedAuthorityClient) AssertCurrent(ctx context.Context, lease Lease, checkpoint string) error {
	if a == nil || a.client == nil || !recoveryID.MatchString(checkpoint) {
		return ErrAuthority
	}
	in := ownedRequest{Operation: "assertCurrent", Symbol: a.client.symbol, CheckpointRef: checkpoint}
	_, e := runOwned(a, ctx, lease, in, "", func(r ownedReply) (OwnedCurrent, bool) {
		var q OwnedCurrent
		raw := r.Current
		valid := strictRecoveryJSON(raw, &q) && exactOwnedKeys(raw, "checkpointRef", "releaseRef", "releaseEpoch", "writerGeneration") &&
			q.CheckpointRef == checkpoint && q.ReleaseRef == a.release && q.ReleaseEpoch == a.releaseEpoch && q.WriterGeneration == lease.epoch
		return q, valid
	})
	return e
}

func (a *OwnedAuthorityClient) scopedOwnedRead(op, checkpoint, id, account, clientID string) (ownedRequest, error) {
	var zero ownedRequest
	if a == nil || a.client == nil || !recoveryID.MatchString(checkpoint) || !validOwnedActor(account, clientID) ||
		id != ownedOrderID(a.client.symbol, a.release, account, clientID) {
		return zero, ErrAuthority
	}
	return ownedRequest{Operation: op, Symbol: a.client.symbol, OrderID: id, Account: account, ClientID: clientID, CheckpointRef: checkpoint}, nil
}

func (a *OwnedAuthorityClient) ReadOwnedOrder(ctx context.Context, lease Lease, checkpoint, id, account, clientID string) (OwnedOrderView, error) {
	var zero OwnedOrderView
	in, e := a.scopedOwnedRead("readOwnedOrder", checkpoint, id, account, clientID)
	if e != nil {
		return zero, e
	}
	return runOwned(a, ctx, lease, in, "", func(r ownedReply) (OwnedOrderView, bool) {
		var q OwnedOrderView
		raw := r.OwnedOrder
		if !strictRecoveryJSON(raw, &q) ||
			!exactOwnedKeys(raw, "checkpointRef", "orderId", "account", "clientId", "side", "status", "priceRaw", "qtyRaw", "filledRaw",
				"heldRaw", "createdNS", "leverage", "version", "writerGeneration", "present") ||
			q.CheckpointRef != checkpoint || q.OrderID != id || q.Account != account || q.ClientID != clientID || q.WriterGeneration != lease.epoch {
			return zero, false
		}
		if !q.Present {
			return q, q.Side == "" && q.Status == "" && q.PriceRaw == 0 && q.QtyRaw == 0 && q.FilledRaw == 0 && q.HeldRaw == 0 && q.CreatedNS == 0 && q.Leverage == 0 && q.Version == 0
		}
		if (q.Side != "LONG" && q.Side != "SHORT") || q.PriceRaw <= 0 || q.QtyRaw <= 0 || q.FilledRaw < 0 || q.FilledRaw > q.QtyRaw || q.HeldRaw < 0 ||
			q.CreatedNS <= 0 || q.Leverage < 1 || q.Leverage > 100 || q.Version < 1 {
			return zero, false
		}
		switch q.Status {
		case "PENDING", "OPEN":
			return q, q.FilledRaw == 0 && q.HeldRaw > 0
		case "PARTIALLY_FILLED":
			return q, q.FilledRaw > 0 && q.FilledRaw < q.QtyRaw && q.HeldRaw > 0
		case "FILLED":
			return q, q.FilledRaw == q.QtyRaw && q.HeldRaw == 0
		case "CANCELLED":
			return q, q.FilledRaw < q.QtyRaw && q.HeldRaw == 0
		default:
			return zero, false
		}
	})
}

func (a *OwnedAuthorityClient) ReadPlacement(ctx context.Context, lease Lease, checkpoint, id, account, clientID string) (OwnedPlacementView, error) {
	var zero OwnedPlacementView
	in, e := a.scopedOwnedRead("readPlacement", checkpoint, id, account, clientID)
	if e != nil {
		return zero, e
	}
	return runOwned(a, ctx, lease, in, "", func(r ownedReply) (OwnedPlacementView, bool) {
		var q OwnedPlacementView
		raw := r.Placement
		if !strictRecoveryJSON(raw, &q) ||
			!exactOwnedKeys(raw, "checkpointRef", "orderId", "account", "clientId", "status", "qtyRaw", "filledRaw", "tradeIds", "version", "writerGeneration", "present") ||
			q.CheckpointRef != checkpoint || q.OrderID != id || q.Account != account || q.ClientID != clientID ||
			q.WriterGeneration != lease.epoch || q.TradeIDs == nil || len(q.TradeIDs) > 128 {
			return zero, false
		}
		if !q.Present {
			return q, q.Status == "" && q.QtyRaw == 0 && q.FilledRaw == 0 && len(q.TradeIDs) == 0 && q.Version == 0
		}
		if q.QtyRaw <= 0 || q.FilledRaw < 0 || q.FilledRaw > q.QtyRaw || q.Version < 1 {
			return zero, false
		}
		seen := map[string]bool{}
		for _, id := range q.TradeIDs {
			if !recoveryID.MatchString(id) || strings.HasPrefix(id, "book-") || seen[id] {
				return zero, false
			}
			seen[id] = true
		}
		switch q.Status {
		case "OPEN":
			return q, q.FilledRaw == 0 && len(q.TradeIDs) == 0
		case "PARTIALLY_FILLED":
			return q, q.FilledRaw > 0 && q.FilledRaw < q.QtyRaw && len(q.TradeIDs) > 0
		case "FILLED":
			return q, q.FilledRaw == q.QtyRaw && len(q.TradeIDs) > 0
		default:
			return zero, false
		}
	})
}
