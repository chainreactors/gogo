//go:build !tinygo
// +build !tinygo

package core

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	. "github.com/chainreactors/gogo/v2/pkg"
)

func withParentCancel(ctx, parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil || parent.Done() == nil {
		if ctx == nil {
			return context.Background(), func() {}
		}
		return ctx, func() {}
	}
	if ctx == nil || ctx.Done() == nil {
		return parent, func() {}
	}
	merged, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		select {
		case <-parent.Done():
			cancel()
		case <-done:
		}
	}()
	return merged, func() {
		close(done)
		cancel()
	}
}

func resolveParentContext(fallback context.Context, opt *RunnerOption) context.Context {
	if opt != nil && opt.Ctx != nil {
		return opt.Ctx
	}
	if fallback != nil {
		return fallback
	}
	return context.Background()
}

// configureRunnerProxy 仅把代理拨号器写入【本次运行的 RunnerOption】（per-instance），
// 不触碰任何包级全局。socket/http 扫描经此 dialer 工作，因此并发的不同 Runner
// 各自携带各自的 dialer，互不覆盖。
func configureRunnerProxy(parentCtx context.Context, opt *RunnerOption, dialContext func(context.Context, string, string) (net.Conn, error)) {
	opt.ProxyDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		pctx := resolveParentContext(parentCtx, opt)
		dialCtx, cancel := withParentCancel(ctx, pctx)
		defer cancel()
		return dialContext(dialCtx, network, address)
	}
	opt.ProxyDialTimeout = func(network, address string, duration time.Duration) (net.Conn, error) {
		pctx := resolveParentContext(parentCtx, opt)
		dialCtx, cancel := context.WithTimeout(pctx, duration)
		defer cancel()
		return dialContext(dialCtx, network, address)
	}
}

func isProxyTLSError(err error) bool {
	var recordErr tls.RecordHeaderError
	var alertErr tls.AlertError
	var verifyErr *tls.CertificateVerificationError
	return errors.As(err, &recordErr) || errors.As(err, &alertErr) || errors.As(err, &verifyErr)
}
