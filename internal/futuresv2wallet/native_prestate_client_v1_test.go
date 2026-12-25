package futuresv2wallet

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNativePrestateClientFixedRoleReadOnlyPaths(t *testing.T) {
	for _, version := range []int{3, 4, 5} {
		t.Run(map[int]string{3: "stock", 4: "BI2X", 5: "fee"}[version], func(t *testing.T) {
			symbol, path := "BTC-BI2XUSD", NativeStockPrestatePathV1
			if version == 4 {
				symbol, path = bi2xAtomicSymbol, NativeBI2XPrestatePathV1
			}
			if version == 5 {
				path = NativeFeePrestatePathV1
			}
			token, writer := strings.Repeat("a", 43), "fixture-writer"
			raw := []byte(`{"version":3}`)
			calls := 0
			c := &nativePrestateHTTPV1{target: "https://fixture.invalid" + path, symbol: symbol, writer: writer, release: "fixture-release", epoch: 2, version: version, http: &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
				calls++
				body, e := io.ReadAll(r.Body)
				if e != nil || r.Method != "POST" || r.URL.EscapedPath() != path || r.URL.RawQuery != "" || r.GetBody != nil || r.Header.Get(WriterOwnerHeader) != writer || r.Header.Get(WriterEpochHeader) != "7" || r.Header.Get(WriterTokenHeader) != token || r.Header.Get("Content-Type") != "application/json" || !bytes.Equal(body, []byte("{\"symbol\":\""+symbol+"\"}")) {
					t.Fatal("wrong fixed prestate role request")
				}
				return atomicV3TestResponse(200, raw), nil
			})}}
			var got []byte
			var e error
			switch version {
			case 3:
				l, _ := NewLease(symbol, writer, 7, token)
				x := &NativeStockPrestateClientV1{c}
				got, e = x.ReadStockNativePrestate(t.Context(), l)
				if _, e2 := x.ReadStockNativePrestate(t.Context(), Lease{}); e2 == nil {
					t.Fatal("wrong lease")
				}
			case 4:
				l, _ := NewBI2XAtomicRecoveryLeaseV1(symbol, writer, 7, token)
				x := &NativeBI2XPrestateClientV1{c}
				got, e = x.ReadBI2XNativePrestate(t.Context(), l)
				if _, e2 := x.ReadBI2XNativePrestate(t.Context(), BI2XAtomicRecoveryLeaseV1{}); e2 == nil {
					t.Fatal("wrong lease")
				}
			case 5:
				l, _ := NewOwnerFeeRecoveryLeaseV5(symbol, writer, 7, token)
				x := &NativeFeePrestateClientV1{c}
				got, e = x.ReadFeeNativePrestate(t.Context(), l)
				if _, e2 := x.ReadFeeNativePrestate(t.Context(), OwnerFeeRecoveryLeaseV5{}); e2 == nil {
					t.Fatal("wrong lease")
				}
			}
			if e != nil || calls != 1 || !bytes.Equal(got, raw) {
				t.Fatal("exact raw current response only", e, calls)
			}
		})
	}
}
