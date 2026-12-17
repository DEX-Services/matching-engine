package orderbook

import (
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func (b *Book) addProtectiveLeg(o *models.Order) {
	if o.AttachedParentID == "" || o.GroupID == "" {
		return
	}
	if b.protectiveLegs == nil {
		b.protectiveLegs = make(map[string]map[string]*models.Order)
	}
	group := b.protectiveLegs[o.GroupID]
	if group == nil {
		group = make(map[string]*models.Order, 2)
		b.protectiveLegs[o.GroupID] = group
	}
	group[o.ID] = o
}

func (b *Book) removeProtectiveLeg(o *models.Order) {
	if o.AttachedParentID == "" || o.GroupID == "" {
		return
	}
	if group := b.protectiveLegs[o.GroupID]; group != nil {
		delete(group, o.ID)
		if len(group) == 0 {
			delete(b.protectiveLegs, o.GroupID)
		}
	}
}

// peerReductions previews how a successful fill shrinks the other leg.
// TP may rest; SL is a stop until it activates as a market order, so
// only the TP can ever be a FOK maker for this group.
func (b *Book) peerReductions(aggressor, maker *models.Order, qty fixedpoint.Fixed) []models.PeerReduction {
	var reductions []models.PeerReduction
	for _, filled := range []*models.Order{aggressor, maker} {
		if filled.AttachedParentID == "" {
			continue
		}
		for _, peer := range b.protectiveLegs[filled.GroupID] {
			if peer.ID == filled.ID || peer.AccountID != filled.AccountID || peer.GroupRole == filled.GroupRole ||
				peer.AttachedParentID != filled.AttachedParentID || peer.Side != filled.Side {
				continue
			}
			newQty := peer.Quantity.Sub(qty)
			if newQty.LessThan(peer.Filled) {
				newQty = peer.Filled
			}
			reductions = append(reductions, models.PeerReduction{Order: peer, Quantity: newQty})
		}
	}
	return reductions
}

func (b *Book) applyPeerReductions(reductions []models.PeerReduction) []*models.Order {
	var cancelled []*models.Order
	for _, adj := range reductions {
		o := adj.Order
		if !adj.Quantity.GreaterThan(o.Filled) {
			if stop := b.stopOrders[o.ID]; stop != nil {
				delete(b.stopOrders, o.ID)
				b.removeFromStopIndex(stop)
			} else {
				b.removeFromBook(o)
			}
			o.Status = models.StatusCancelled
			o.RejectReason = "cancelled: attached protection filled by sibling"
			cancelled = append(cancelled, o)
		} else {
			o.Quantity = adj.Quantity
			b.version++
			b.markDirty(o.ID)
		}
		o.UpdatedAt = time.Now()
	}
	return cancelled
}

func (b *Book) markLastProtectionRelease(o *models.Order) {
	if b.market == models.Spot && o.AttachedParentID != "" && o.GroupID != "" &&
		len(b.protectiveLegs[o.GroupID]) == 0 && o.RemainingQty().IsPositive() {
		o.SharedProtectionRelease = o.RemainingQty()
	}
}
