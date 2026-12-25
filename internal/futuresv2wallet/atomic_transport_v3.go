package futuresv2wallet

// Fixed private V3-only HTTP request/response byte contracts. No public
// gateway tickets, implicit fallback, or signer creation.
const (
	AtomicV3OpenPath                  = "/internal/v3/futures/atomic/open"
	AtomicV3ExitPath                  = "/internal/v3/futures/atomic/exit"
	AtomicV3OpenOriginalPath          = "/internal/v3/futures/atomic/open/original"
	AtomicV3ExitOriginalPath          = "/internal/v3/futures/atomic/exit/original"
	AtomicV3OpenObservationPath       = "/internal/v3/futures/atomic/open/observation"
	AtomicV3ExitObservationPath       = "/internal/v3/futures/atomic/exit/observation"
	AtomicV3BotOpenPath               = "/internal/v3/futures/atomic/bot/open"
	AtomicV3BotCancelPath             = "/internal/v3/futures/atomic/bot/cancel"
	AtomicV3IndependentOpenSignerPath = "/internal/v3/futures/recovery/open/sign"
	AtomicV3IndependentExitSignerPath = "/internal/v3/futures/recovery/exit/sign"
)

type AtomicV3MakerSignature struct {
	EffectID  string `json:"effectId"`
	Signature []byte `json:"signature"`
}
type AtomicV3OpenRequest struct {
	Symbol              string                   `json:"symbol"`
	Plan                []byte                   `json:"plan"`
	OwnerSignature      []byte                   `json:"ownerSignature"`
	PolicySignature     []byte                   `json:"policySignature"`
	CheckpointManifest  []byte                   `json:"checkpointManifest"`
	CheckpointSignature []byte                   `json:"checkpointSignature"`
	Makers              []AtomicV3MakerSignature `json:"makers"`
}
type AtomicV3ExitRequest struct {
	Symbol              string `json:"symbol"`
	Plan                []byte `json:"plan"`
	FirstSignature      []byte `json:"firstSignature"`
	SecondSignature     []byte `json:"secondSignature"`
	PolicySignature     []byte `json:"policySignature"`
	ClearingSignature   []byte `json:"clearingSignature"`
	MatchSignature      []byte `json:"matchSignature"`
	CheckpointManifest  []byte `json:"checkpointManifest"`
	CheckpointSignature []byte `json:"checkpointSignature"`
}
type AtomicV3OriginalRequest struct {
	Symbol     string `json:"symbol"`
	PlanSHA256 string `json:"planSha256"`
}
type AtomicV3ObservationRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
}

// Signer receives exact independently admitted current checkpoint and raw
// native reader materials, never the writer's secret lease token.
type AtomicV3IndependentSignRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	Reader                     []byte `json:"reader"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
	WriterLeaseSHA256          string `json:"writerLeaseSha256"`
}
type AtomicV3IndependentSignReply struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicV3SignedObservationReply struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicV3BotOpenRequest struct {
	AtomicV3OpenRequest
	Grant          []byte `json:"grant"`
	GrantSignature []byte `json:"grantSignature"`
}
type AtomicV3BotCancelRequest struct {
	AtomicV3ExitRequest
	Grant          []byte `json:"grant"`
	GrantSignature []byte `json:"grantSignature"`
}
