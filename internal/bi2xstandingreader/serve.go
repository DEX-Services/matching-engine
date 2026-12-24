//go:build linux || darwin

package bi2xstandingreader

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const pollEvery = 500 * time.Millisecond

type evidence struct {
	State                 string `json:"state"`
	SourceTimestampUnixMS int64  `json:"sourceTimestampUnixMs,omitempty"`
	LeaseGeneration       uint64 `json:"leaseGeneration,omitempty"`
}

// Only a redacted source timestamp/generation is emitted. No raw mark or
// credentials, listener, Redis command pass-through or legacy fallback.
func (r *reader) step(ctx context.Context) (evidence, error) {
	obs, e := r.Observe(ctx)
	if e != nil || obs == nil {
		return evidence{}, e
	}
	return evidence{State: "MARK_VERIFIED", SourceTimestampUnixMS: obs.SourceTimestampMillis, LeaseGeneration: obs.ReaderLeaseGeneration}, nil
}
func (r *Reader) ServeRedacted(ctx context.Context, out io.Writer) error {
	if r == nil || r.core == nil || ctx == nil || out == nil {
		return errReaderScope
	}
	return r.core.serve(ctx, pollEvery, out)
}
func (r *reader) serve(ctx context.Context, interval time.Duration, out io.Writer) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	w := json.NewEncoder(out)
	wasHeld := false
	for {
		o, e := r.step(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(e, errReadWithheld):
			if !wasHeld {
				if w.Encode(evidence{State: "MARK_WITHHELD"}) != nil {
					return errReaderScope
				}
			}
			wasHeld = true
		case e != nil:
			return e
		case o.State != "":
			if w.Encode(o) != nil {
				return errReaderScope
			}
			wasHeld = false
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
