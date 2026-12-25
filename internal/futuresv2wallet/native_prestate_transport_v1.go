package futuresv2wallet

// Dedicated read-only current snapshot endpoints, distinct from previous
// original-outcome readers and from all mutation/signing endpoints.
const (
	NativeStockPrestatePathV1 = "/internal/v3/futures/atomic/prestate"
	NativeBI2XPrestatePathV1  = "/internal/v4/futures/bi2x/atomic/prestate"
	NativeFeePrestatePathV1   = "/internal/v5/futures/fee/atomic/prestate"
)

type NativePrestateRequestV1 struct {
	Symbol string `json:"symbol"`
}
