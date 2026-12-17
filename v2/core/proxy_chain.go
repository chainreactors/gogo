package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"

	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/proxyclient"
	httpproxy "github.com/chainreactors/proxyclient/http"
)

func buildProxyDialer(proxies []*url.URL) (func(context.Context, string, string) (net.Conn, error), error) {
	var direct net.Dialer
	reachProxy := func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := direct.DialContext(ctx, network, address)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			return nil, &ProxyError{Kind: ProxyFailure, Err: err}
		}
		return conn, nil
	}
	dial, err := proxyclient.NewClientChainWithDial(proxies, reachProxy)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial.DialContext(ctx, network, address)
		if err != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, classifyProxyDialError(err)
		}
		return conn, nil
	}, nil
}

func classifyProxyDialError(err error) error {
	var proxyErr *ProxyError
	if errors.As(err, &proxyErr) {
		return err
	}
	if kind := proxyErrorKind(err); kind != 0 {
		return &ProxyError{Kind: kind, Err: err}
	}
	return err
}

func proxyErrorKind(err error) ProxyErrorKind {
	var connectErr *httpproxy.ConnectError
	if errors.As(err, &connectErr) {
		switch connectErr.StatusCode {
		case http.StatusProxyAuthRequired:
			return ProxyFailure
		case http.StatusTooManyRequests:
			return ProxyRateLimited
		}
		return 0
	}
	if isProxyTLSError(err) {
		return ProxyFailure
	}
	return 0
}
