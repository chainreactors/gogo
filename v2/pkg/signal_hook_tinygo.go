//go:build tinygo
// +build tinygo

package pkg

import "github.com/chainreactors/utils/fileutils"

func installFileSyncSignalHandler(file *fileutils.File) func() {
	return nil
}
