package futuresv2wallet

// Separate fixed private BI2X-only V4 opening, native original recovery and
// independent signed observation byte contracts. No stock or exit fallback.
const (
	AtomicBI2XV4OpenPath                  = "/internal/v4/futures/bi2x/atomic/open"
	AtomicBI2XV4OpenOriginalPath          = "/internal/v4/futures/bi2x/atomic/open/original"
	AtomicBI2XV4OpenObservationPath       = "/internal/v4/futures/bi2x/atomic/open/observation"
	AtomicBI2XV4IndependentOpenSignerPath = "/internal/v4/futures/bi2x/recovery/open/sign"
)

type AtomicBI2XV4MakerSignature struct {
	EffectID  string `json:"effectId"`
	Signature []byte `json:"signature"`
}
type AtomicBI2XV4OpenRequest struct {
	Symbol              string                       `json:"symbol"`
	Plan                []byte                       `json:"plan"`
	OwnerSignature      []byte                       `json:"ownerSignature"`
	PolicySignature     []byte                       `json:"policySignature"`
	CheckpointManifest  []byte                       `json:"checkpointManifest"`
	CheckpointSignature []byte                       `json:"checkpointSignature"`
	Makers              []AtomicBI2XV4MakerSignature `json:"makers"`
	ReaderLeaseBytes    []byte                       `json:"readerLeaseBytes"`
}
type AtomicBI2XV4OriginalRequest struct {
	Symbol     string `json:"symbol"`
	PlanSHA256 string `json:"planSha256"`
}
type AtomicBI2XV4ObservationRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
}
type AtomicBI2XV4IndependentSignRequest struct {
	Symbol                     string `json:"symbol"`
	Plan                       []byte `json:"plan"`
	Reader                     []byte `json:"reader"`
	CurrentCheckpointManifest  []byte `json:"currentCheckpointManifest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
	WriterLeaseSHA256          string `json:"writerLeaseSha256"`
}
type AtomicBI2XV4IndependentSignReply struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type AtomicBI2XV4SignedObservationReply struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

// Exact canonical independently signed native V4 checkpoint manifest;
// field order matches existing repo.BI2XAtomicCheckpointManifestV4.
type AtomicBI2XV4TransportCheckpoint struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane"`
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	ObservedUnix     int64  `json:"observedUnix"`
	ExpiresUnix      int64  `json:"expiresUnix"`
}
