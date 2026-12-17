//go:build !tinygo
// +build !tinygo

package pkg

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/chainreactors/logs"
	"github.com/chainreactors/utils/fileutils"
)

func installFileSyncSignalHandler(file *fileutils.File) func() {
	c := make(chan os.Signal, 2)
	done := make(chan struct{})
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-c:
			logs.Log.Debug("save and exit!")
			file.Sync()
			os.Exit(0)
		case <-done:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(c)
			close(done)
		})
	}
}
