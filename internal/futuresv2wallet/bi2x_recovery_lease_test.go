package futuresv2wallet

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBI2XAtomicRecoveryLeaseRemainsSeparate(t *testing.T) {
	token := strings.Repeat("a", 43)
	if _, e := NewLease(bi2xAtomicSymbol, "fixture-writer", 1, token); e == nil {
		t.Fatal("stock lease widened")
	}
	if _, e := NewBI2XAtomicRecoveryLeaseV1("BTC-BI2XUSD", "fixture-writer", 1, token); e == nil {
		t.Fatal("BI2X lease widened to stock")
	}
	l, e := NewBI2XAtomicRecoveryLeaseV1(bi2xAtomicSymbol, "fixture-writer", 1, token)
	if e != nil || !l.Matches(bi2xAtomicSymbol, "fixture-writer", 1) || !l.MatchesCommitment(ownerModeDigestV3([]byte(token))) || l.Matches(bi2xAtomicSymbol, "fixture-writer", 2) || l.MatchesCommitment(modeFixtureHashV3("b")) {
		t.Fatal("wrong exact lease binding", e)
	}
	if _, e := json.Marshal(l); e == nil {
		t.Fatal("lease serialized")
	}
}
