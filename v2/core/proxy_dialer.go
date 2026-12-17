//go:build !tinygo
// +build !tinygo

package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/proxyclient"
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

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

func buildProxyDialer(proxies []*url.URL) (func(context.Context, string, string) (net.Conn, error), error) {
	baseDialer := &net.Dialer{}
	var dial proxyclient.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if ctx == nil {
			ctx = context.Background()
		}
		conn, err := baseDialer.DialContext(ctx, network, address)
		if err != nil {
			if ctx.Err() == context.Canceled {
				return nil, context.Canceled
			}
			return nil, fmt.Errorf("proxy dial %s failed: %v", address, err)
		}
		return conn, nil
	}
	for _, proxyURL := range proxies {
		if proxyURL == nil {
			return nil, errors.New("proxy url is nil")
		}
		scheme := strings.ToUpper(proxyURL.Scheme)
		if scheme == "HTTP" || scheme == "HTTPS" {
			dial = newHTTPConnectDialer(proxyURL, dial)
			continue
		}
		var err error
		dial, err = proxyclient.NewClientWithDial(proxyURL, dial)
		if err != nil {
			return nil, err
		}
	}
	return dial.DialContext, nil
}

func proxyTLSConfig(proxyURL *url.URL) *tls.Config {
	query := proxyURL.Query()
	serverName := query.Get("tls-domain")
	if serverName == "" {
		serverName = proxyURL.Hostname()
	}
	conf := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: query.Get("tls-insecure-skip-verify") == "true",
	}
	if caFile := query.Get("tls-ca-file"); caFile != "" {
		certPool := x509.NewCertPool()
		if pemData, err := ioutil.ReadFile(caFile); err == nil && certPool.AppendCertsFromPEM(pemData) {
			conf.RootCAs = certPool
			conf.ClientCAs = certPool
		}
	}
	return conf
}

func newHTTPConnectDialer(proxyURL *url.URL, upstream proxyclient.Dial) proxyclient.Dial {
	scheme := strings.ToUpper(proxyURL.Scheme)
	proxyHost := proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyHost); err != nil {
		if scheme == "HTTPS" {
			proxyHost = net.JoinHostPort(proxyURL.Hostname(), "443")
		} else {
			proxyHost = net.JoinHostPort(proxyURL.Hostname(), "80")
		}
	}
	var authHeader string
	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		password, hasPassword := proxyURL.User.Password()
		if username != "" || hasPassword {
			authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
		}
	}
	var tlsConf *tls.Config
	if scheme == "HTTPS" {
		tlsConf = proxyTLSConfig(proxyURL)
	}

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		switch strings.ToLower(network) {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, errors.New("unsupported network type.")
		}
		if ctx == nil {
			ctx = context.Background()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := upstream(ctx, "tcp", proxyHost)
		if err != nil {
			return nil, err
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		var stopWatch chan struct{}
		var watchDone chan struct{}
		if ctx.Done() != nil {
			stopWatch = make(chan struct{})
			watchDone = make(chan struct{})
			go func() {
				defer close(watchDone)
				select {
				case <-ctx.Done():
					_ = conn.SetDeadline(time.Now())
				case <-stopWatch:
				}
			}()
		}
		finishWatch := func() {
			if stopWatch != nil {
				close(stopWatch)
				<-watchDone
				stopWatch = nil
			}
		}
		defer finishWatch()

		if scheme == "HTTPS" {
			tlsConn := tls.Client(conn, tlsConf)
			if err := tlsConn.Handshake(); err != nil {
				finishWatch()
				_ = tlsConn.Close()
				if ctx.Err() == context.Canceled {
					return nil, context.Canceled
				}
				return nil, fmt.Errorf("proxy TLS handshake failed: %v", err)
			}
			conn = tlsConn
		}

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: address},
			Host:   address,
			Header: make(http.Header),
		}
		if authHeader != "" {
			req.Header.Set("Proxy-Authorization", authHeader)
		}
		if err := req.Write(conn); err != nil {
			finishWatch()
			_ = conn.Close()
			if ctx.Err() == context.Canceled {
				return nil, context.Canceled
			}
			return nil, fmt.Errorf("proxy CONNECT failed: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		finishWatch()
		if err != nil {
			_ = conn.Close()
			if ctx.Err() == context.Canceled {
				return nil, context.Canceled
			}
			return nil, fmt.Errorf("proxy CONNECT failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT failed: %s", resp.Status)
		}
		if ctx.Err() == context.Canceled {
			_ = conn.Close()
			return nil, context.Canceled
		}
		if ctx.Err() != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT failed: %v", ctx.Err())
		}
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}
}
