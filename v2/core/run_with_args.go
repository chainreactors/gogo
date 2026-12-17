package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/logs"
	"github.com/chainreactors/utils/parsers"
	"github.com/jessevdk/go-flags"
)

type RunOptions struct {
	Output           io.Writer
	BeforeInit       func() error
	AfterInit        func() error
	OnResult         func(*parsers.GOGOResult)
	EnableSignalHook bool
	EnableLogFile    bool
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func newSyncWriter(w io.Writer) *syncWriter {
	return &syncWriter{w: w}
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}

func Help() string {
	var runner Runner
	parser := flags.NewParser(&runner, flags.Default&^flags.PrintErrors)
	parser.Usage = Usage()
	var buf bytes.Buffer
	parser.WriteHelp(&buf)
	return buf.String()
}

func RunWithArgs(ctx context.Context, args []string, opts RunOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var runner Runner
	standalone := opts.EnableSignalHook || opts.EnableLogFile
	runner.embedded = !standalone
	runner.DisableSignalHook = !opts.EnableSignalHook
	runner.DisableLogFile = !opts.EnableLogFile

	output := opts.Output
	if output == nil {
		output = os.Stdout
	}
	safeOutput := newSyncWriter(output)
	runner.out = safeOutput
	runner.ctx = ctx

	if runner.embedded {
		logger := logs.NewLogger(logs.WarnLevel)
		logger.SetOutput(safeOutput)
		runner.logger = logger
	} else if opts.Output != nil {
		oldLog := logs.Log
		logger := logs.NewLogger(oldLog.Level)
		logger.SetOutput(safeOutput)
		logs.Log = logger
		runner.logger = logger
		defer func() {
			logs.Log = oldLog
		}()
	}

	parser := flags.NewParser(&runner, flags.Default&^flags.PrintErrors)
	parser.Usage = Usage()
	if _, err := parser.ParseArgs(args); err != nil {
		if flagsErr, ok := err.(*flags.Error); ok && flagsErr.Type == flags.ErrHelp {
			fmt.Fprintln(safeOutput, err.Error())
			return nil
		}
		return err
	}

	if runner.Quiet && runner.logger != nil {
		runner.logger.SetQuiet(true)
	}

	if opts.BeforeInit != nil {
		if err := opts.BeforeInit(); err != nil {
			runner.getLogger().Error(err.Error())
			return err
		}
	}

	ok, err := runner.Prepare()
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	logger := runner.getLogger()
	logger.SetOutput(safeOutput)
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	logger.Important(Banner())
	err = runner.Init()
	if err != nil {
		logger.Error(err.Error())
		return err
	}
	if opts.AfterInit != nil {
		if err := opts.AfterInit(); err != nil {
			logger.Error(err.Error())
			return err
		}
	}
	if opts.OnResult != nil {
		existing := runner.Config.ResultCallback
		runner.Config.ResultCallback = func(r *pkg.Result) {
			if existing != nil {
				existing(r)
			}
			if r.GOGOResult != nil {
				opts.OnResult(r.GOGOResult)
			}
		}
	}
	runner.Config.Ctx = ctx
	if runner.Config.RunnerOpt != nil {
		runner.Config.RunnerOpt.Ctx = ctx
	}
	if err := runner.Run(); err != nil {
		return err
	}
	if !runner.DisableLogFile {
		if runner.Debug {
			logger.Close(false)
		} else {
			logger.Close(true)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}
