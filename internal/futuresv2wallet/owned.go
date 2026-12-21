package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const OwnedAuthorityPath = "/internal/v2/futures/owned-authority"
const GatewayTicketHeader = "X-BitDx-Gateway-Ticket"

// OwnedGatewayTicket is independently issued. The matcher transports it to
// the wallet; constructing the value does not approve an account or order.
type OwnedGatewayTicket struct{ value string }

func (OwnedGatewayTicket) String() string     { return "private Futures V2 gateway approval ticket" }
func (g OwnedGatewayTicket) GoString() string { return g.String() }

func NewOwnedGatewayTicket(raw string) (OwnedGatewayTicket, error) {
	if !leaseToken.MatchString(raw) {
		return OwnedGatewayTicket{}, ErrAuthority
	}
	return OwnedGatewayTicket{value: raw}, nil
}

// OwnedAuthorityClient is the internal wallet leg only. It does not provide
// a gateway issuer, write recovery snapshots, activate order-entry, or publish.
type OwnedAuthorityClient struct {
	client       *Client
	release      string
	releaseEpoch int64
}

func NewOwnedAuthorityClient(c *Client, release string, releaseEpoch int64) (*OwnedAuthorityClient, error) {
	if c == nil || !c.MatchesBinding(c.symbol, c.writer) || !recoveryID.MatchString(release) || releaseEpoch < 1 {
		return nil, ErrAuthority
	}
	return &OwnedAuthorityClient{client: c, release: release, releaseEpoch: releaseEpoch}, nil
}

type ownedRequest struct {
	Operation     string `json:"operation"`
	Symbol        string `json:"symbol"`
	ApprovalID    string `json:"approvalId,omitempty"`
	OrderID       string `json:"orderId,omitempty"`
	Account       string `json:"account,omitempty"`
	ClientID      string `json:"clientId,omitempty"`
	Version       int64  `json:"version,omitempty"`
	Payload       []byte `json:"payload,omitempty"`
	CheckpointRef string `json:"checkpointRef,omitempty"`
	EffectID      string `json:"effectId,omitempty"`
}
type ownedReply struct {
	Receipt             json.RawMessage `json:"receipt,omitempty"`
	Outcome             string          `json:"outcome,omitempty"`
	OrderID             string          `json:"orderId,omitempty"`
	Version             int64           `json:"version,omitempty"`
	Preparation         json.RawMessage `json:"preparation,omitempty"`
	OpeningConfirmation json.RawMessage `json:"openingConfirmation,omitempty"`
	Current             json.RawMessage `json:"current,omitempty"`
	OwnedOrder          json.RawMessage `json:"ownedOrder,omitempty"`
	Placement           json.RawMessage `json:"placement,omitempty"`
}
type OwnedSeal struct {
	OrderID, Outcome string
	Version          int64
}
type OwnedPreparation struct {
	EffectID, EvidenceID, CandidateDigest string
	Replayed                              bool
}

// This wire's Epoch is the independently approved *release epoch*.
// The unrelated current writer generation travels in the mTLS lease headers.
type OwnedCandidateScope struct {
	Symbol, Release, Writer, Checkpoint string
	ReleaseEpoch                        int64 `json:"Epoch"`
	DrainOnly                           bool
}
type OwnedCandidateLeg struct {
	ID, Account, ClientID, Side         string
	PriceRaw, QtyRaw, FillRaw, Leverage int64
}
type OwnedOpeningCandidate struct {
	Scope                      OwnedCandidateScope
	TradeID, Currency          string
	Buyer, Seller              OwnedCandidateLeg
	MakerOrderID, TakerOrderID string
	PriceRaw, QtyRaw           int64
	ExecutedAt                 string
}

func ownedOrderID(symbol, release, account, clientID string) string {
	b, _ := json.Marshal([4]string{symbol, release, account, clientID})
	return "v2-" + ownedDigest(b)
}
func ownedDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (c OwnedOpeningCandidate) effectID() string {
	k := struct {
		Version                                  int
		Release, Symbol, BuyerOrder, SellerOrder string
		BuyerFilled, SellerFilled                int64
	}{1, c.Scope.Release, c.Scope.Symbol, c.Buyer.ID, c.Seller.ID, c.Buyer.FillRaw, c.Seller.FillRaw}
	b, _ := json.Marshal(k)
	return "book-" + ownedDigest(b)
}

func validOwnedActor(account, clientID string) bool {
	return recoveryID.MatchString(account) && recoveryClientID.MatchString(clientID)
}

func (a *OwnedAuthorityClient) Admit(ctx context.Context, lease Lease, ticket OwnedGatewayTicket, approvalID, clientID string, reserve Command) (Receipt, error) {
	if a == nil || a.client == nil || !leaseToken.MatchString(ticket.value) {
		return Receipt{}, ErrAuthority
	}
	if reserve.Kind != "reserve" || !ordinaryStandardCommand(reserve) || reserve.Symbol != a.client.symbol ||
		!validOwnedActor(reserve.UserID, clientID) || !recoveryID.MatchString(approvalID) ||
		reserve.OrderID != ownedOrderID(reserve.Symbol, a.release, reserve.UserID, clientID) || reserve.EffectID != "reserve-"+reserve.OrderID {
		return Receipt{}, ErrInvalid
	}
	b, _ := json.Marshal(reserve)
	in := ownedRequest{Operation: "admit", Symbol: reserve.Symbol, ApprovalID: approvalID, OrderID: reserve.OrderID,
		Account: reserve.UserID, ClientID: clientID, Payload: b}
	r, e := runOwned(a, ctx, lease, in, ticket.value, func(out ownedReply) (Receipt, bool) {
		exact, ok := exactReceipt(out.Receipt, reserve, lease, ownedDigest(b))
		return exact, ok && exact.Version == 1 && exact.RevenueRaw == 0 && out.Version == 0 && out.OrderID == "" &&
			out.Outcome == "" && len(out.Preparation) == 0
	})
	return r, e
}

func (a *OwnedAuthorityClient) Seal(ctx context.Context, lease Lease, account, clientID string, version int64) (OwnedSeal, error) {
	if a == nil || a.client == nil {
		return OwnedSeal{}, ErrAuthority
	}
	if !validOwnedActor(account, clientID) || version < 1 {
		return OwnedSeal{}, ErrInvalid
	}
	in := ownedRequest{Operation: "seal", Symbol: a.client.symbol, Account: account, ClientID: clientID,
		OrderID: ownedOrderID(a.client.symbol, a.release, account, clientID), Version: version}
	return runOwned(a, ctx, lease, in, "", func(r ownedReply) (OwnedSeal, bool) {
		return OwnedSeal{OrderID: r.OrderID, Version: r.Version, Outcome: r.Outcome},
			r.OrderID == in.OrderID && r.Version == in.Version && (r.Outcome == "RESTING" || r.Outcome == "FILLED") &&
				len(r.Receipt) == 0 && len(r.Preparation) == 0
	})
}

func (a *OwnedAuthorityClient) PrepareOpening(ctx context.Context, lease Lease, c OwnedOpeningCandidate) (OwnedPreparation, error) {
	if a == nil || a.client == nil {
		return OwnedPreparation{}, ErrAuthority
	}
	if c.Scope.Symbol != a.client.symbol || c.Scope.Release != a.release || c.Scope.ReleaseEpoch != a.releaseEpoch ||
		c.Scope.Writer != a.client.writer || !recoveryID.MatchString(c.Scope.Checkpoint) || c.Scope.DrainOnly ||
		c.Currency != "BI2XUSD" || !recoveryID.MatchString(c.TradeID) || c.PriceRaw <= 0 || c.QtyRaw <= 0 ||
		c.Buyer.ID == c.Seller.ID || c.Buyer.Account == c.Seller.Account {
		return OwnedPreparation{}, ErrInvalid
	}
	for _, fields := range []struct {
		leg  OwnedCandidateLeg
		side string
	}{{c.Buyer, "BUY"}, {c.Seller, "SELL"}} {
		o := fields.leg
		if !validOwnedActor(o.Account, o.ClientID) || o.ID != ownedOrderID(c.Scope.Symbol, c.Scope.Release, o.Account, o.ClientID) ||
			o.Side != fields.side || o.PriceRaw <= 0 || o.QtyRaw <= 0 || o.FillRaw < 0 || o.FillRaw >= o.QtyRaw ||
			o.Leverage < 1 || o.Leverage > 100 {
			return OwnedPreparation{}, ErrInvalid
		}
	}
	if c.QtyRaw != min(c.Buyer.QtyRaw-c.Buyer.FillRaw, c.Seller.QtyRaw-c.Seller.FillRaw) ||
		c.PriceRaw > c.Buyer.PriceRaw || c.PriceRaw < c.Seller.PriceRaw ||
		!((c.MakerOrderID == c.Buyer.ID && c.TakerOrderID == c.Seller.ID && c.PriceRaw == c.Buyer.PriceRaw) ||
			(c.MakerOrderID == c.Seller.ID && c.TakerOrderID == c.Buyer.ID && c.PriceRaw == c.Seller.PriceRaw)) {
		return OwnedPreparation{}, ErrInvalid
	}
	executed, err := time.Parse(time.RFC3339Nano, c.ExecutedAt)
	if err != nil || executed.IsZero() || c.ExecutedAt != executed.UTC().Format(time.RFC3339Nano) {
		return OwnedPreparation{}, ErrInvalid
	}
	raw, _ := json.Marshal(c)
	digest := ownedDigest(raw)
	in := ownedRequest{Operation: "prepare", Symbol: c.Scope.Symbol, Payload: raw}
	return runOwned(a, ctx, lease, in, "", func(r ownedReply) (OwnedPreparation, bool) {
		var p struct {
			EffectID        string `json:"effectId"`
			EvidenceID      string `json:"evidenceId"`
			CandidateDigest string `json:"candidateDigest"`
			Replayed        *bool  `json:"replayed"`
		}
		if len(r.Receipt) != 0 || r.Outcome != "" || r.OrderID != "" || r.Version != 0 ||
			!strictRecoveryJSON(r.Preparation, &p) || !exactOwnedKeys(r.Preparation, "effectId", "evidenceId", "candidateDigest", "replayed") || p.Replayed == nil || p.CandidateDigest != digest ||
			p.EvidenceID != "own-fill-"+digest || p.EffectID != c.effectID() {
			return OwnedPreparation{}, false
		}
		return OwnedPreparation{p.EffectID, p.EvidenceID, p.CandidateDigest, *p.Replayed}, true
	})
}

// A second attempt can use only the same validated bytes, identity and
// capability. Once ambiguous, a later rejection cannot disprove commitment.
func runOwned[T any](a *OwnedAuthorityClient, ctx context.Context, lease Lease, in ownedRequest, ticket string, decode func(ownedReply) (T, bool)) (T, error) {
	var zero T
	c := a.client
	if ctx == nil || !c.MatchesBinding(lease.symbol, lease.owner) || !lease.Matches(c.symbol, c.writer, lease.epoch) {
		return zero, ErrAuthority
	}
	base, ok := strings.CutSuffix(c.url, SettlementPath)
	if !ok {
		return zero, ErrAuthority
	}
	b, _ := json.Marshal(in)
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+OwnedAuthorityPath, bytes.NewReader(b))
		if err != nil {
			return zero, ErrAuthority
		}
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(WriterOwnerHeader, lease.owner)
		req.Header.Set(WriterEpochHeader, strconv.FormatInt(lease.epoch, 10))
		req.Header.Set(WriterTokenHeader, lease.token)
		if ticket != "" {
			req.Header.Set(GatewayTicketHeader, ticket)
		}
		res, err := c.http.Do(req)
		if err != nil {
			continue
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			switch res.StatusCode {
			case http.StatusBadRequest, http.StatusConflict, http.StatusUnprocessableEntity:
				if attempt == 0 {
					return zero, &Rejected{Status: res.StatusCode}
				}
				return zero, ErrUnknown
			case http.StatusUnauthorized, http.StatusForbidden:
				if attempt == 0 {
					return zero, ErrAuthority
				}
				return zero, ErrUnknown
			default:
				if res.StatusCode >= 500 || res.StatusCode == http.StatusRequestTimeout {
					continue
				}
				return zero, ErrUnknown
			}
		}
		raw, e := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		_ = res.Body.Close()
		media, _, mimeErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
		var reply ownedReply
		if e == nil && len(raw) <= maxResponse && mimeErr == nil && media == "application/json" &&
			len(res.Header.Values("Content-Type")) == 1 && len(res.Header.Values("Content-Encoding")) == 0 &&
			strictRecoveryJSON(raw, &reply) && exactOwnedReplyShape(raw, in.Operation) {
			if result, exact := decode(reply); exact {
				return result, nil
			}
		}
	}
	return zero, ErrUnknown
}

func exactOwnedReplyShape(raw []byte, operation string) bool {
	switch operation {
	case "admit":
		return exactOwnedKeys(raw, "receipt")
	case "seal":
		return exactOwnedKeys(raw, "outcome", "orderId", "version")
	case "prepare":
		return exactOwnedKeys(raw, "preparation")
	case "confirmOpening":
		return exactOwnedKeys(raw, "openingConfirmation")
	case "assertCurrent":
		return exactOwnedKeys(raw, "current")
	case "readOwnedOrder":
		return exactOwnedKeys(raw, "ownedOrder")
	case "readPlacement":
		return exactOwnedKeys(raw, "placement")
	default:
		return false
	}
}

func exactOwnedKeys(raw []byte, keys ...string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(keys) != len(m) {
		return false
	}
	for _, k := range keys {
		if len(m[k]) == 0 {
			return false
		}
	}
	return true
}

// OwnedOpeningConfirmation refers to already committed custody and outbox.
// This read can never prove that an uncertain current fill did not commit.
type OwnedOpeningConfirmation struct {
	CheckpointRef    string `json:"checkpointRef"`
	EffectID         string `json:"effectId"`
	EvidenceID       string `json:"evidenceId"`
	CandidateDigest  string `json:"candidateDigest"`
	TradeID          string `json:"tradeId"`
	WriterGeneration int64  `json:"writerGeneration"`
}

func (a *OwnedAuthorityClient) ConfirmOpening(ctx context.Context, lease Lease, checkpoint, effect string) (OwnedOpeningConfirmation, error) {
	var zero OwnedOpeningConfirmation
	d, ok := strings.CutPrefix(effect, "book-")
	if a == nil || a.client == nil || !recoveryID.MatchString(checkpoint) || !ok || !validRecoveryDigest(d) {
		return zero, ErrAuthority
	}
	in := ownedRequest{Operation: "confirmOpening", Symbol: a.client.symbol, CheckpointRef: checkpoint, EffectID: effect}
	return runOwned(a, ctx, lease, in, "", func(r ownedReply) (OwnedOpeningConfirmation, bool) {
		var q OwnedOpeningConfirmation
		raw := r.OpeningConfirmation
		if !strictRecoveryJSON(raw, &q) || !exactOwnedKeys(raw, "checkpointRef", "effectId", "evidenceId", "candidateDigest", "tradeId", "writerGeneration") ||
			q.CheckpointRef != checkpoint || q.EffectID != effect || q.WriterGeneration != lease.epoch || !validRecoveryDigest(q.CandidateDigest) ||
			q.EvidenceID != "own-fill-"+q.CandidateDigest || !recoveryID.MatchString(q.TradeID) {
			return zero, false
		}
		return q, true
	})
}
