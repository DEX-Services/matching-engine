package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func fixture(effects *[]effect) snapshot {
	return snapshot{
		Schema: snapshotSchema, Source: "synthetic", Complete: true,
		Cutoff:         "2026-01-05T12:30:00Z",
		EngineRevision: strings.Repeat("a", 40),
		WalletRevision: strings.Repeat("b", 40), Effects: effects,
	}
}

func input(t *testing.T, s snapshot) *bytes.Reader {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

func TestCountsOnlyUnresolvedSpotFOKAndKeepsProofCategoriesSeparate(t *testing.T) {
	rows := []effect{
		{"refA", spotFOKRejection, "pending", "exact", "absent"},
		{"refB", spotFOKRejection, "pending", "absent", "matching"},
		{"refC", spotFOKRejection, "pending", "exact", "matching"},
		{"refD", spotFOKRejection, "pending", "", "absent"},
		{"refE", spotFOKRejection, "blocked", "mismatch", "absent"},
		{"refF", spotFOKRejection, "blocked", "absent", "matching"},
		{"refG", spotFOKRejection, "blocked", "exact", "unknown"},
		{"refH", spotFOKRejection, "blocked", "absent", "mismatch"},
		{"refI", spotFOKRejection, "blocked", "absent", "absent"},
		{"refJ", spotFOKRejection, "applied", "exact", "absent"},
		{"refK", spotFOKRejection, "aborted", "absent", "matching"},
		{"refL", "other", "pending", "exact", "absent"},
	}
	s := fixture(&rows)
	var b bytes.Buffer
	if err := run(input(t, s), &b); err != nil {
		t.Fatal(err)
	}
	var got report
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Pending != (counts{Total: 4, Owned: 1, LegacyOnly: 1, Conflict: 1, Unknown: 1}) ||
		got.Blocked != (counts{Total: 5, LegacyOnly: 1, Conflict: 2, Unknown: 2}) {
		t.Fatalf("unexpected aggregate: %+v", got)
	}
	if got.Cutoff != s.Cutoff || got.EngineRevision != s.EngineRevision || got.WalletRevision != s.WalletRevision || got.Source != s.Source {
		t.Fatalf("missing snapshot provenance: %+v", got)
	}
	if strings.Contains(b.String(), "refA") || strings.Contains(b.String(), "snapshot_ref") ||
		strings.Contains(b.String(), "amount") || strings.Contains(b.String(), "account") {
		t.Fatal("record detail appeared in output")
	}
}

func TestMissingAndPartialSnapshotsCannotReportZero(t *testing.T) {
	empty := []effect{}
	partial := fixture(&empty)
	partial.Complete = false
	for _, s := range []snapshot{fixture(nil), partial} {
		var b bytes.Buffer
		if err := run(input(t, s), &b); !errors.Is(err, errIncomplete) || b.Len() != 0 {
			t.Fatalf("incomplete input reported totals: %v", err)
		}
	}
	var b bytes.Buffer
	if err := run(input(t, fixture(&empty)), &b); err != nil {
		t.Fatal(err)
	}
	var got report
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || got.Pending.Total != 0 || got.Blocked.Total != 0 {
		t.Fatalf("explicit complete empty snapshot must report zero: %v", err)
	}
}

func TestInvalidSnapshotsReturnNoOutputOrRecordDetails(t *testing.T) {
	for _, rows := range [][]effect{
		{{"fixtureDup", spotFOKRejection, "pending", "exact", "absent"}, {"fixtureDup", spotFOKRejection, "applied", "exact", "absent"}},
		{{"fixtureField", spotFOKRejection, "blocked", "asserted-without-proof", "absent"}},
		{{"fixtureState", spotFOKRejection, "not-a-state", "exact", "absent"}},
	} {
		var b bytes.Buffer
		if err := run(input(t, fixture(&rows)), &b); !errors.Is(err, errInput) || b.Len() != 0 || strings.Contains(err.Error(), "fixture") {
			t.Fatalf("invalid input leaked details or counts: %v", err)
		}
	}
	bad := `{"schema":"spot-release-inventory/v1","sensitive-fixture-field":"value"}`
	var b bytes.Buffer
	if err := run(strings.NewReader(bad), &b); !errors.Is(err, errInput) || b.Len() != 0 || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("invalid input exposed an input property: %v", err)
	}
}

func TestStrictSnapshotKeysRejectDuplicatesAndCaseAliases(t *testing.T) {
	rows := []effect{{"syntheticRef", spotFOKRejection, "pending", "exact", "absent"}}
	canonical, err := json.Marshal(fixture(&rows))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"identical root", `"complete":true`, `"complete":true,"complete":true`},
		{"different root", `"complete":true`, `"complete":false,"complete":true`},
		{"root case alias", `"complete":true`, `"Complete":true,"complete":true`},
		{"root case only", `"complete":true`, `"Complete":true`},
		{"effects alias", `"effects":[`, `"Effects":[`},
		{"duplicate effects", `"effects":[`, `"effects":[],"effects":[`},
		{"identical nested", `"state":"pending"`, `"state":"pending","state":"pending"`},
		{"different nested", `"state":"pending"`, `"state":"pending","state":"blocked"`},
		{"nested case alias", `"state":"pending"`, `"state":"pending","State":"blocked"`},
		{"nested case only", `"state":"pending"`, `"STATE":"pending"`},
		{"escaped duplicate", `"state":"pending"`, `"state":"pending","st\u0061te":"pending"`},
		{"invalid nested value", `"state":"pending"`, `"state":{"synthetic":"pending","synthetic":"blocked"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := strings.Replace(string(canonical), tc.old, tc.replacement, 1)
			if malformed == string(canonical) {
				t.Fatal("fixture was not changed")
			}
			var out bytes.Buffer
			if err := run(strings.NewReader(malformed), &out); !errors.Is(err, errInput) ||
				out.Len() != 0 || err.Error() != "invalid inventory snapshot" {
				t.Fatal("invalid keys must produce a generic error and no report")
			}
		})
	}
}
