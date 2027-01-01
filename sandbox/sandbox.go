package sandbox

import (
	"context"
	"errors"
	"io"

	"github.com/leftmike/sbrt/policy"
)

type ProxyEndpoint struct {
	Socket string
	Addr   string
}

type TrustFiles struct {
	Cert   string
	Bundle string
}

type RunOptions struct {
	Proxy      ProxyEndpoint
	Trust      TrustFiles
	TraceFiles bool
	TraceProcs bool
	Trace      func(io.Reader)
	Started    func(pid int) // called with the host pid of __inner
}

type Sandbox interface {
	Run(ctx context.Context, p *policy.Policy, opts RunOptions) (int, error)
}

var errTraceUnsupported = errors.New("tracing needs Linux 5.5 or newer (seccomp user notification); " +
	"use --no-trace to run without it")
