//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/dex/matching-engine/internal/bi2xstandingreader"
)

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
	if len(args) != 3 || args[0] != "--observe" || args[1] != "--policy-sha256" || !bi2xstandingreader.ValidPolicyDigest(args[2]) || os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "BI2X standing mark reader refused")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, e := bi2xstandingreader.Open(args[2])
	if e != nil {
		fmt.Fprintln(os.Stderr, "BI2X standing mark reader withheld")
		os.Exit(1)
	}
	defer r.Close()
	e = r.ServeRedacted(ctx, os.Stdout)
	if e != nil && ctx.Err() == nil {
		r.Close()
		fmt.Fprintln(os.Stderr, "BI2X standing mark reader withheld")
		os.Exit(1)
	}
}
