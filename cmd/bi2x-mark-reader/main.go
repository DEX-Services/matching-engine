//go:build linux || darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const configDir = "/etc/bitdx/bi2x-mark-reader"
const stateDir = "/var/lib/bitdx/bi2x-mark-reader"
const pollEvery = 500 * time.Millisecond

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stdout, "BI2X standing mark reader off")
		return
	}
	if len(args) == 1 && args[0] == "--help" {
		fmt.Fprintln(os.Stdout, "Usage: bi2x-mark-reader --observe --policy-sha256 EXACT_APPROVED_DIGEST")
		return
	}
	if len(args) != 3 || args[0] != "--observe" || args[1] != "--policy-sha256" || !validDigest(args[2]) || os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "BI2X standing mark reader refused")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, e := openReader(filepath.Join(configDir, "policy.json"), filepath.Join(configDir, "lease.json"), stateDir, args[2])
	if e != nil {
		fmt.Fprintln(os.Stderr, "BI2X standing mark reader withheld")
		os.Exit(1)
	}
	defer r.close()
	e = r.serve(ctx, pollEvery, os.Stdout)
	if e != nil && ctx.Err() == nil {
		r.close()
		fmt.Fprintln(os.Stderr, "BI2X standing mark reader withheld")
		os.Exit(1)
	}
}

type evidence struct {
	State                 string `json:"state"`
	SourceTimestampUnixMS int64  `json:"sourceTimestampUnixMs,omitempty"`
	LeaseGeneration       uint64 `json:"leaseGeneration,omitempty"`
}

// Only a redacted source timestamp/generation is emitted. No raw mark or
// credentials, listener, Redis command pass-through or legacy fallback.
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
