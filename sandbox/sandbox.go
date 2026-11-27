package sandbox

import (
	"context"

	"github.com/leftmike/sbrt/policy"
)

type ProxyEndpoint struct {
	Socket string
	Addr   string
}

type Sandbox interface {
	Run(ctx context.Context, p *policy.Policy, px ProxyEndpoint) (int, error)
}
