package futuresv2wallet

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRuntimeEvidencePrivateTLSExactBindingAndNoRedirect(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	var mode, sends atomic.Int64
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		sends.Add(1)
		var body struct {
			Symbol, Nonce string
			Request       json.RawMessage
		}
		if r.Method != "POST" || r.URL.Path != RuntimeEvidencePath || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			r.Header.Get(WriterOwnerHeader) != fixtureWriter || r.Header.Get(WriterEpochHeader) != "6" ||
			r.Header.Get(WriterTokenHeader) != strings.Repeat("aB_-", 10) || r.Header.Get("Idempotency-Key") != "" ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body.Symbol != ordinarySymbol || body.Nonce != nonce || string(body.Request) != `{"scope":"fixture"}` {
			w.WriteHeader(403)
			return
		}
		if mode.Load() == 1 {
			http.Redirect(w, r, SettlementPath, http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if mode.Load() == 2 {
			w.Write([]byte(`"` + strings.Repeat("x", maxRuntimeEvidence+1) + `"`))
			return
		}
		w.Write([]byte(`{"opaque":"signature verification is matcher responsibility"}`))
	})
	c, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	lease := fixtureLease(t, 6)
	read := func() ([]byte, error) {
		return c.ReadRuntimeEvidence(t.Context(), lease, nonce, []byte(`{"scope":"fixture"}`))
	}
	if b, e := read(); e != nil || len(b) == 0 || sends.Load() != 1 {
		t.Fatal("real private TLS challenge failed", e)
	}
	mode.Store(1)
	if b, e := read(); b != nil || !errors.Is(e, ErrAuthority) || sends.Load() != 2 {
		t.Fatal("redirect followed", e)
	}
	mode.Store(2)
	if b, e := read(); b != nil || !errors.Is(e, ErrAuthority) || sends.Load() != 3 {
		t.Fatal("oversize evidence accepted", e)
	}
	if b, e := c.ReadRuntimeEvidence(t.Context(), lease, "not-a-nonce", nil); b != nil || !errors.Is(e, ErrAuthority) || sends.Load() != 3 {
		t.Fatal("invalid request reached server", e)
	}
}
