package sandbox

import (
	"context"
	"io"

	"github.com/leftmike/sbrt/policy"
)

type ProxyEndpoint struct {
	Socket string
	Addr   string
}

type RunOptions struct {
	Proxy      ProxyEndpoint
	TraceFiles bool
	TraceProcs bool
	Trace      func(io.Reader)
}

type Sandbox interface {
	Run(ctx context.Context, p *policy.Policy, opts RunOptions) (int, error)
}
