package pkg

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
)

type ScanStats struct {
	AliveSum    int32
	RunSum      int32
	DialFailSum int32
	ProxyErrSum int32

	sampleMu       sync.Mutex
	proxySampleErr string
	dialSampleErr  string
}

func NewScanStats() *ScanStats {
	return &ScanStats{}
}

func (s *ScanStats) IncAlive() int32 {
	if s == nil {
		return 0
	}
	return atomic.AddInt32(&s.AliveSum, 1)
}

func (s *ScanStats) LoadAlive() int32 {
	if s == nil {
		return 0
	}
	return atomic.LoadInt32(&s.AliveSum)
}

func (s *ScanStats) IncRun() int32 {
	if s == nil {
		return 0
	}
	return atomic.AddInt32(&s.RunSum, 1)
}

func (s *ScanStats) LoadRun() int32 {
	if s == nil {
		return 0
	}
	return atomic.LoadInt32(&s.RunSum)
}

func (s *ScanStats) LoadDialFail() int32 {
	if s == nil {
		return 0
	}
	return atomic.LoadInt32(&s.DialFailSum)
}

func (s *ScanStats) LoadProxyErr() int32 {
	if s == nil {
		return 0
	}
	return atomic.LoadInt32(&s.ProxyErrSum)
}

func (s *ScanStats) ProxySampleError() string {
	if s == nil {
		return ""
	}
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	return s.proxySampleErr
}

func (s *ScanStats) DialSampleError() string {
	if s == nil {
		return ""
	}
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	return s.dialSampleErr
}

func (s *ScanStats) RecordDialError(err error, proxyEnabled bool) {
	if s == nil || err == nil {
		return
	}
	if err == context.Canceled || strings.Contains(strings.ToLower(err.Error()), "context canceled") {
		return
	}
	atomic.AddInt32(&s.DialFailSum, 1)
	errMsg := err.Error()
	s.sampleMu.Lock()
	if s.dialSampleErr == "" {
		s.dialSampleErr = errMsg
	}
	s.sampleMu.Unlock()

	if proxyEnabled && IsProxyError(err) {
		atomic.AddInt32(&s.ProxyErrSum, 1)
		s.sampleMu.Lock()
		if s.proxySampleErr == "" {
			s.proxySampleErr = errMsg
		}
		s.sampleMu.Unlock()
	}
}

func IsProxyError(err error) bool {
	if err == nil || err == context.Canceled {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "context canceled") {
		return false
	}
	directIndicators := []string{
		"proxy connect failed",
		"proxy dial ",
		"proxy tls handshake failed",
		"proxy authentication",
		"proxy-authorization",
		"proxy error",
		"proxy url",
		"unsupported proxy",
		"reject dial",
		"bad gateway",
		"password authentication failed",
		"socks method negotiation failed",
		"authentication method not supported",
		"unexpected auth",
		"socks connection request rejected",
		"socks5 udp associate failed",
		"version error",
		"command not supported",
		"address type not supported",
	}
	for _, marker := range directIndicators {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	if strings.Contains(msg, "proxy") {
		statusOrErrIndicators := []string{
			"400", "403", "407", "429", "500", "502", "503", "504",
			"forbidden", "unavailable", "timeout", "deadline exceeded",
			"refused", "failed", "error", "reset", "eof", "no route", "unreachable",
		}
		for _, marker := range statusOrErrIndicators {
			if strings.Contains(msg, marker) {
				return true
			}
		}
	}
	return false
}
