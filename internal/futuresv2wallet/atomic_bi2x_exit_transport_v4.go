package futuresv2wallet

// Separate fixed protected BI2X-only exit paths and wire byte contracts.
// The current safety CANCEL uses no mark or reader lease; a price-sensitive
// paired close carries the original already admitted standing reader lease.
const (
	AtomicBI2XV4ExitPath                  = "/internal/v4/futures/bi2x/atomic/exit"
	AtomicBI2XV4ExitOriginalPath          = "/internal/v4/futures/bi2x/atomic/exit/original"
	AtomicBI2XV4ExitObservationPath       = "/internal/v4/futures/bi2x/atomic/exit/observation"
	AtomicBI2XV4IndependentExitSignerPath = "/internal/v4/futures/bi2x/recovery/exit/sign"
)

type AtomicBI2XV4ExitRequest struct {
	Symbol              string `json:"symbol"`
	Plan                []byte `json:"plan"`
	FirstSignature      []byte `json:"firstSignature"`
	SecondSignature     []byte `json:"secondSignature"`
	PolicySignature     []byte `json:"policySignature"`
	ClearingSignature   []byte `json:"clearingSignature"`
	MatchSignature      []byte `json:"matchSignature"`
	CheckpointManifest  []byte `json:"checkpointManifest"`
	CheckpointSignature []byte `json:"checkpointSignature"`
	ReaderLeaseBytes    []byte `json:"readerLeaseBytes"`
}
type AtomicBI2XV4ExitOriginalRequest struct {
	Symbol     string `json:"symbol"`
	PlanSHA256 string `json:"planSha256"`
}
type AtomicBI2XV4ExitObservationRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
}
type AtomicBI2XV4IndependentExitSignRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	Reader                     []byte `json:"reader"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
	WriterLeaseSHA256          string `json:"writerLeaseSha256"`
}
type AtomicBI2XV4IndependentExitSignReply struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicBI2XV4SignedExitObservationReply struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
