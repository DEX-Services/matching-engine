//go:build !darwin && !linux

package main

func readStandardV2PreflightFile(string, int64) ([]byte, error) { return nil, errV2DryRunProof }
