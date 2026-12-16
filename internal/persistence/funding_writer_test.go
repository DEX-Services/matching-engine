package persistence

import (
	"github.com/dex/matching-engine/internal/models"
	"testing"
)

func TestFundingJournalDoesNotDuplicateHistory(t *testing.T) {
	for id, n := range map[string]int{"funding:x": 1, "": 2} {
		stmts, err := eventStmts(&models.Event{Type: models.EventFunding, Funding: &models.Funding{SettlementID: id}})
		if err != nil || len(stmts) != n {
			t.Fatalf("id=%s: %d statements: %v", id, len(stmts), err)
		}
	}
}
