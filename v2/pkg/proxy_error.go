package pkg

type ProxyErrorKind int

const (
	ProxyFailure ProxyErrorKind = iota + 1
	ProxyRateLimited
)

type ProxyError struct {
	Kind ProxyErrorKind
	Err  error
}

func (e *ProxyError) Error() string {
	return e.Err.Error()
}

func (e *ProxyError) Unwrap() error {
	return e.Err
}
