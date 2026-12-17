package pkg

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestIsProxyErrorClassification(t *testing.T) {
	proxyCases := []error{
		errors.New("proxy CONNECT failed: 502 Bad Gateway"),
		errors.New("proxy CONNECT failed: 407 Proxy Authentication Required"),
		errors.New("proxy CONNECT failed: 403 Forbidden"),
		errors.New("proxy dial 127.0.0.1:8080 failed: dial tcp 127.0.0.1:8080: connect: connection refused"),
		errors.New("proxy TLS handshake failed: tls: first record does not look like a TLS handshake"),
		errors.New("password authentication failed."),
		errors.New("socks method negotiation failed."),
		errors.New("Socks connection request rejected or failed."),
		errors.New("reject dial"),
	}
	for _, err := range proxyCases {
		if !IsProxyError(err) {
			t.Errorf("expected IsProxyError(%q) = true", err)
		}
	}

	nonProxyCases := []error{
		nil,
		context.Canceled,
		errors.New("dial tcp 127.0.0.1:9: connect: connection refused"),
		errors.New("i/o timeout"),
		errors.New("Can't complete SOCKS5 connection."),
	}
	for _, err := range nonProxyCases {
		if IsProxyError(err) {
			t.Errorf("expected IsProxyError(%v) = false", err)
		}
	}
}

func TestScanStatsConcurrentRecording(t *testing.T) {
	stats := NewScanStats()
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			stats.IncRun()
			if idx%2 == 0 {
				stats.IncAlive()
			} else {
				stats.RecordDialError(errors.New("proxy CONNECT failed: 502 Bad Gateway"), true)
			}
			stats.RecordDialError(context.Canceled, true)
		}(i)
	}
	wg.Wait()

	if got := stats.LoadRun(); got != workers {
		t.Fatalf("LoadRun = %d, want %d", got, workers)
	}
	if got := stats.LoadAlive(); got != workers/2 {
		t.Fatalf("LoadAlive = %d, want %d", got, workers/2)
	}
	if got := stats.LoadDialFail(); got != workers/2 {
		t.Fatalf("LoadDialFail = %d, want %d", got, workers/2)
	}
	if got := stats.LoadProxyErr(); got != workers/2 {
		t.Fatalf("LoadProxyErr = %d, want %d", got, workers/2)
	}
	if sample := stats.ProxySampleError(); sample != "proxy CONNECT failed: 502 Bad Gateway" {
		t.Fatalf("unexpected ProxySampleError: %q", sample)
	}
}
