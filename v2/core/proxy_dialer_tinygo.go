//go:build tinygo
// +build tinygo

package core

import (
	"context"
	"net"
	"net/url"
	"time"

	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/proxyclient"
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

func buildProxyDialer(proxies []*url.URL) (func(context.Context, string, string) (net.Conn, error), error) {
	dialer, err := proxyclient.NewClientChain(proxies)
	if err != nil {
		return nil, err
	}
	return dialer.DialContext, nil
}
