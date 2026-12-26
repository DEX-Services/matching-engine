package futuresv2wallet

import "encoding/json"

// Exact prospective root identity vocabulary from the native stock BOT
// prior-candidate source. This subset carries no prior read capability.
// A prospective root is not proof of birth, historical attribution or worker fencing.
type BotNativePriorRootIdentityV1 struct {
	BotID        string `json:"botId"`
	OwnerID      string `json:"ownerId"`
	Symbol       string `json:"symbol"`
	SpecSHA256   string `json:"specSha256"`
	ReleaseRef   string `json:"releaseRef"`
	ReleaseEpoch int64  `json:"releaseEpoch"`
	RootSHA256   string `json:"rootSha256"`
}

func (r BotNativePriorRootIdentityV1) Valid() bool {
	if !ownerModeIDsV3(r.BotID, r.OwnerID, r.ReleaseRef) || !ownerModeStockV3(r.Symbol) || !ownerModeDigestsV3(r.SpecSHA256, r.RootSHA256) || r.ReleaseEpoch < 1 {
		return false
	}
	b, e := json.Marshal([]any{"bitdx-futures-bot-dynamic-root-v1", r.BotID, r.OwnerID, r.Symbol, r.SpecSHA256, r.ReleaseRef, r.ReleaseEpoch})
	return e == nil && ownerModeDigestV3(b) == r.RootSHA256
}
