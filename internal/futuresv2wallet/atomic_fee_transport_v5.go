package futuresv2wallet

// Explicit fee-aware current-recipient V5 private opening transport. The
// underlying exact economic plan remains V1; this mode never enters stock
// zero-fee or historical strict V1 execution.
const (
	AtomicFeeV5CurrentOpenPath           = "/internal/v5/futures/fee/atomic/open"
	AtomicFeeV5OpenOriginalPath          = "/internal/v5/futures/fee/atomic/open/original"
	AtomicFeeV5OpenObservationPath       = "/internal/v5/futures/fee/atomic/open/observation"
	AtomicFeeV5IndependentOpenSignerPath = "/internal/v5/futures/fee/recovery/open/sign"
)

type AtomicFeeV5CurrentOpenRequest struct {
	Symbol                    string                   `json:"symbol"`
	Plan                      []byte                   `json:"plan"`
	InnerOwnerSignature       []byte                   `json:"innerOwnerSignature"`
	InnerPolicySignature      []byte                   `json:"innerPolicySignature"`
	CheckpointManifest        []byte                   `json:"checkpointManifest"`
	CheckpointSignature       []byte                   `json:"checkpointSignature"`
	InnerMakers               []AtomicV3MakerSignature `json:"innerMakers"`
	OuterOwnerSignature       []byte                   `json:"outerOwnerSignature"`
	OuterPolicySignature      []byte                   `json:"outerPolicySignature"`
	TakerTermsSignature       []byte                   `json:"takerTermsSignature"`
	FeeMakers                 []OwnerFeeMakerProofV1   `json:"feeMakers"`
	CurrentRecipientProof     []byte                   `json:"currentRecipientProof"`
	CurrentRecipientSignature []byte                   `json:"currentRecipientSignature"`
}
type AtomicFeeV5OriginalRequest struct {
	Symbol     string `json:"symbol"`
	PlanSHA256 string `json:"planSha256"`
}
type AtomicFeeV5ObservationRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
}
type AtomicFeeV5IndependentOpenSignRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	Reader                     []byte `json:"reader"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
	WriterLeaseSHA256          string `json:"writerLeaseSha256"`
	OriginalLeaseSHA256        string `json:"originalLeaseSha256"`
}
type AtomicFeeV5IndependentOpenSignReply struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicFeeV5SignedObservationReply struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
