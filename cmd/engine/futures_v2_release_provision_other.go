//go:build !darwin && !linux

package main

import "os"

func protectedV2Directory(string, os.FileInfo, uint32) bool { return false }
func readProtectedV2OperatorFile(string, string, uint32, int64, bool) ([]byte, error) {
	return nil, errV2OperatorProvision
}
