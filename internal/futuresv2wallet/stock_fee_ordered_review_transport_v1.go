package futuresv2wallet

// Fixed private V5 ordered original review only. Current observed grant
// digest does not prove original historical grant digest or authorize send.
const StockFeeOrderedReviewPathV1 = "/internal/v5/futures/fee/atomic/publication/review"

type StockFeeOrderedReviewRequestV1 struct {
	Symbol string `json:"symbol"`
}
