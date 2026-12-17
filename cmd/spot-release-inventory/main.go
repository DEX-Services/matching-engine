// Command spot-release-inventory aggregates a redacted offline snapshot.
// It makes no database, wallet, filesystem, or network calls.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	snapshotSchema   = "spot-release-inventory/v1"
	maxSnapshotBytes = 8 << 20
	spotFOKRejection = "spot_fok_rejection"
)

var (
	errInput        = errors.New("invalid inventory snapshot")
	errIncomplete   = errors.New("inventory unavailable: a complete snapshot was not supplied")
	revisionPattern = regexp.MustCompile("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
	refPattern      = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
)

type snapshot struct {
	Schema         string    `json:"schema"`
	Source         string    `json:"source"`
	Complete       bool      `json:"complete"`
	Cutoff         string    `json:"cutoff_utc"`
	EngineRevision string    `json:"engine_revision"`
	WalletRevision string    `json:"wallet_revision"`
	Effects        *[]effect `json:"effects"`
}

type effect struct {
	Ref    string `json:"snapshot_ref"`
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Owned  string `json:"owned_proof,omitempty"`
	Legacy string `json:"legacy_receipt,omitempty"`
}

type counts struct {
	Total      int `json:"total"`
	Owned      int `json:"exact_owned"`
	LegacyOnly int `json:"legacy_receipt_only"`
	Conflict   int `json:"conflicting"`
	Unknown    int `json:"unknown"`
}

type report struct {
	Schema         string `json:"schema"`
	Source         string `json:"source"`
	Cutoff         string `json:"cutoff_utc"`
	EngineRevision string `json:"engine_revision"`
	WalletRevision string `json:"wallet_revision"`
	Pending        counts `json:"pending"`
	Blocked        counts `json:"blocked"`
}

func decode(r io.Reader) (snapshot, error) {
	var s snapshot
	b, err := io.ReadAll(io.LimitReader(r, maxSnapshotBytes+1))
	if err != nil || len(b) > maxSnapshotBytes {
		return s, errInput
	}
	keys := json.NewDecoder(bytes.NewReader(b))
	keys.UseNumber()
	if err := scanSchemaObject(keys, false); err != nil {
		return s, errInput
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || dec.Decode(new(any)) != io.EOF {
		return s, errInput
	}
	return s, nil
}

// scanSchemaObject verifies exact field spellings and rejects repeated keys
// before the typed decoder, which otherwise accepts aliases and overwrites
// earlier values. The schema has only two object levels.
func scanSchemaObject(dec *json.Decoder, effectRow bool) error {
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return errInput
	}
	seen := map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		if err != nil || !ok || !schemaKeyAllowed(name, effectRow) || seen[name] {
			return errInput
		}
		seen[name] = true
		if name == "effects" {
			if err := scanEffectArray(dec); err != nil {
				return errInput
			}
			continue
		}
		value, err := dec.Token()
		if _, composite := value.(json.Delim); err != nil || composite {
			return errInput
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return errInput
	}
	return nil
}

func schemaKeyAllowed(name string, effectRow bool) bool {
	if effectRow {
		switch name {
		case "snapshot_ref", "kind", "state", "owned_proof", "legacy_receipt":
			return true
		}
		return false
	}
	switch name {
	case "schema", "source", "complete", "cutoff_utc", "engine_revision", "wallet_revision", "effects":
		return true
	}
	return false
}

func scanEffectArray(dec *json.Decoder) error {
	start, err := dec.Token()
	if err != nil {
		return errInput
	}
	if start == nil {
		// Retain the typed decoder's incomplete-snapshot result for null.
		return nil
	}
	if start != json.Delim('[') {
		return errInput
	}
	for dec.More() {
		if err := scanSchemaObject(dec, true); err != nil {
			return errInput
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim(']') {
		return errInput
	}
	return nil
}

func validProof(value, positive string) bool {
	switch value {
	case "", "unknown", "absent", "mismatch", positive:
		return true
	default:
		return false
	}
}

func (c *counts) add(e effect) {
	c.Total++
	switch {
	case e.Owned == "mismatch", e.Legacy == "mismatch", e.Owned == "exact" && e.Legacy == "matching":
		c.Conflict++
	case e.Owned == "exact" && e.Legacy == "absent":
		c.Owned++
	case e.Owned == "absent" && e.Legacy == "matching":
		c.LegacyOnly++
	default:
		c.Unknown++
	}
}

func summarize(s snapshot) (report, error) {
	var out report
	if s.Schema != snapshotSchema || (s.Source != "synthetic" && s.Source != "authorized-offline") ||
		!revisionPattern.MatchString(s.EngineRevision) || !revisionPattern.MatchString(s.WalletRevision) {
		return out, errInput
	}
	at, err := time.Parse(time.RFC3339Nano, s.Cutoff)
	if err != nil || at.IsZero() || !strings.HasSuffix(s.Cutoff, "Z") {
		return out, errInput
	}
	// An explicit empty list from a complete snapshot can mean zero. A
	// missing/null list, or a partial snapshot, cannot establish any totals.
	if !s.Complete || s.Effects == nil {
		return out, errIncomplete
	}
	out = report{
		Schema: snapshotSchema, Source: s.Source, Cutoff: at.UTC().Format(time.RFC3339Nano),
		EngineRevision: s.EngineRevision, WalletRevision: s.WalletRevision,
	}
	seen := make(map[string]struct{})
	for _, e := range *s.Effects {
		if e.Kind == "" {
			return report{}, errInput
		}
		if e.Kind != spotFOKRejection {
			continue
		}
		if !refPattern.MatchString(e.Ref) {
			return report{}, errInput
		}
		if _, exists := seen[e.Ref]; exists {
			return report{}, errInput
		}
		seen[e.Ref] = struct{}{}
		switch e.State {
		case "applied", "aborted":
			continue
		case "pending", "blocked":
			if !validProof(e.Owned, "exact") || !validProof(e.Legacy, "matching") {
				return report{}, errInput
			}
		default:
			return report{}, errInput
		}
		if e.State == "pending" {
			out.Pending.add(e)
		} else {
			out.Blocked.add(e)
		}
	}
	return out, nil
}

func run(r io.Reader, w io.Writer) error {
	s, err := decode(r)
	if err != nil {
		return err
	}
	out, err := summarize(s)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		return errors.New("could not write inventory")
	}
	return nil
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "provide one redacted offline snapshot on stdin")
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
