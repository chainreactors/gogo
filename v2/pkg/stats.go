package pkg

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

type ScanStats struct {
	AliveSum    int32
	RunSum      int32
	DialFailSum int32
	ProxyErrSum int32

	ProxyRateLimitSum int32

	sampleMu           sync.Mutex
	proxySampleErr     string
	rateLimitSampleErr string
	dialSampleErr      string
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

func (s *ScanStats) LoadProxyRateLimit() int32 {
	if s == nil {
		return 0
	}
	return atomic.LoadInt32(&s.ProxyRateLimitSum)
}

func (s *ScanStats) RateLimitSampleError() string {
	if s == nil {
		return ""
	}
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	return s.rateLimitSampleErr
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

func (s *ScanStats) RecordDialError(err error) {
	if s == nil || err == nil || errors.Is(err, context.Canceled) {
		return
	}
	atomic.AddInt32(&s.DialFailSum, 1)
	s.keepSample(&s.dialSampleErr, err)

	var proxyErr *ProxyError
	if !errors.As(err, &proxyErr) {
		return
	}
	switch proxyErr.Kind {
	case ProxyRateLimited:
		atomic.AddInt32(&s.ProxyRateLimitSum, 1)
		s.keepSample(&s.rateLimitSampleErr, err)
	default:
		atomic.AddInt32(&s.ProxyErrSum, 1)
		s.keepSample(&s.proxySampleErr, err)
	}
}

func (s *ScanStats) keepSample(sample *string, err error) {
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	if *sample == "" {
		*sample = err.Error()
	}
}
