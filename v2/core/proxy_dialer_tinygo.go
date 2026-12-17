//go:build tinygo
// +build tinygo

package core

import (
	"context"
	"net"
	"time"

	. "github.com/chainreactors/gogo/v2/pkg"
)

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
// 不触碰任何包级全局。见 proxy_dialer.go 的说明。
func configureRunnerProxy(parentCtx context.Context, opt *RunnerOption, dialContext func(context.Context, string, string) (net.Conn, error)) {
	opt.ProxyDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		pctx := resolveParentContext(parentCtx, opt)
		if ctx == nil || ctx.Done() == nil {
			ctx = pctx
		}
		return dialContext(ctx, network, address)
	}
	opt.ProxyDialTimeout = func(network, address string, duration time.Duration) (net.Conn, error) {
		pctx := resolveParentContext(parentCtx, opt)
		dialCtx, cancel := context.WithTimeout(pctx, duration)
		defer cancel()
		return dialContext(dialCtx, network, address)
	}
}

func isProxyTLSError(error) bool {
	return false
}
