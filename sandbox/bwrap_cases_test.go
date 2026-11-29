package sandbox

import (
	"fmt"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/policy"
)

var bwrapArity = map[string]int{
	"--unshare-all": 0, "--unshare-user": 0, "--disable-userns": 0, "--die-with-parent": 0,
	"--as-pid-1": 0, "--clearenv": 0, "--cap-drop": 1, "--json-status-fd": 1, "--seccomp": 1,
	"--setenv": 2, "--proc": 1, "--dev": 1, "--tmpfs": 1, "--ro-bind": 2, "--bind": 2,
	"--remount-ro": 1, "--chdir": 1,
}

type bwrapOp struct {
	name string
	args []string
}

func (o bwrapOp) dest() string {
	switch o.name {
	case "--proc", "--dev", "--tmpfs":
		return o.args[0]
	case "--ro-bind", "--bind":
		return o.args[1]
	}
	return ""
}

func under(path, dir string) bool {
	return path == dir || dir == "/" || strings.HasPrefix(path, dir+"/")
}

func parseBwrap(t *testing.T, args []string) ([]bwrapOp, []string) {
	t.Helper()
	var ops []bwrapOp
	for i := 0; i < len(args); {
		if args[i] == "--" {
			return ops, args[i+1:]
		}
		n, ok := bwrapArity[args[i]]
		if !ok {
			t.Fatalf("unknown bwrap option %q: add it to bwrapArity once its placement is checked", args[i])
		}
		if i+n >= len(args) {
			t.Fatalf("%s is missing arguments", args[i])
		}
		ops = append(ops, bwrapOp{args[i], args[i+1 : i+1+n]})
		i += 1 + n
	}
	t.Fatal("no -- before the command")
	return nil, nil
}

func checkBwrapInvariants(t *testing.T, p *policy.Policy, opts Options, args []string) {
	t.Helper()
	ops, tail := parseBwrap(t, args)

	has := map[string]bool{}
	envNames := map[string]bool{}
	chdir := ""
	for _, o := range ops {
		has[o.name] = true
		switch o.name {
		case "--cap-drop":
			if o.args[0] != "ALL" {
				t.Errorf("--cap-drop %s", o.args[0])
			}
		case "--setenv":
			if envNames[o.args[0]] {
				t.Errorf("%s is set twice", o.args[0])
			}
			envNames[o.args[0]] = true
		case "--chdir":
			chdir = o.args[0]
		}
	}
	for _, f := range []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
		"--as-pid-1", "--cap-drop", "--clearenv", "--proc", "--dev"} {
		if !has[f] {
			t.Errorf("%s is missing", f)
		}
	}
	if (opts.SeccompFD > 0) != has["--seccomp"] || (opts.StatusFD > 0) != has["--json-status-fd"] {
		t.Errorf("--seccomp/--json-status-fd don't match the options")
	}
	if chdir != p.Cwd {
		t.Errorf("--chdir %q, want %q", chdir, p.Cwd)
	}

	trusted := map[string]bool{}
	selfMounted, proxyMounted := false, false
	for i, o := range ops {
		d := o.dest()
		if d == "" {
			continue
		}
		if o.name == "--ro-bind" && d == InnerPath {
			selfMounted = o.args[0] == opts.Self
		}
		if o.name == "--bind" && d == "/run/sbrt/proxy.sock" {
			proxyMounted = o.args[0] == opts.ProxySocket
		}
		if o.name == "--ro-bind" && opts.Trust.Bundle != "" &&
			(o.args[0] == opts.Trust.Bundle || o.args[0] == opts.Trust.Cert) {
			trusted[d] = true
		}
		for _, later := range ops[i+1:] {
			if ld := later.dest(); ld != "" && ld != d && under(d, ld) {
				t.Errorf("%s %v comes after %s %v and would cover it", later.name, later.args, o.name, o.args)
			}
		}
	}
	if !selfMounted {
		t.Errorf("sbrt itself isn't mounted at %s", InnerPath)
	}
	if (opts.ProxySocket != "") != proxyMounted {
		t.Errorf("proxy socket mount doesn't match the options")
	}
	wantTrust := map[string]bool{}
	if opts.Trust.Bundle != "" {
		wantTrust["/run/sbrt/ca.pem"] = true
		wantTrust["/run/sbrt/ca-bundle.pem"] = true
		for _, d := range p.TrustDests {
			wantTrust[d] = true
		}
		for _, k := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"} {
			if !envNames[k] {
				t.Errorf("%s isn't set", k)
			}
		}
	}
	if fmt.Sprint(trusted) != fmt.Sprint(wantTrust) {
		t.Errorf("trust binds %v, want %v", trusted, wantTrust)
	}

	remounted := map[string]bool{}
	for _, o := range ops {
		if o.name == "--remount-ro" {
			remounted[o.args[0]] = true
		}
	}
	for _, o := range ops {
		if o.name == "--tmpfs" && o.args[0] != "/tmp" && !remounted[o.args[0]] {
			t.Errorf("--tmpfs %s is never remounted read-only, so it stays writable", o.args[0])
		}
	}

	for i, o := range ops {
		if o.name != "--remount-ro" {
			continue
		}
		path := o.args[0]
		mounted := false
		for _, before := range ops[:i] {
			if before.dest() == path {
				mounted = true
			}
		}
		if !mounted {
			t.Errorf("--remount-ro %s: nothing was mounted there", path)
		}
		for _, after := range ops[i+1:] {
			if d := after.dest(); d != "" && under(d, path) {
				t.Errorf("%s %v comes after --remount-ro %s", after.name, after.args, path)
			}
		}
	}

	want := []string{InnerPath, "__inner"}
	if opts.JobControl {
		want = append(want, "--job-control")
	}
	if opts.TraceFiles {
		want = append(want, "--trace-files")
	}
	if opts.TraceProcs {
		want = append(want, "--trace-procs")
	}
	if opts.ProxySocket != "" {
		want = append(want, "--proxy", "/run/sbrt/proxy.sock")
	}
	want = append(append(want, "--"), p.Command...)
	if fmt.Sprint(tail) != fmt.Sprint(want) {
		t.Errorf("command:\n got  %q\n want %q", tail, want)
	}
}

func dir(path, source string, a policy.Access) policy.Rule {
	return policy.Rule{Path: path, Source: source, Access: a, Dir: true}
}

func TestBwrapCases(t *testing.T) {
	baseEnv := []string{"HOME=/home/u", "TMPDIR=/tmp"}
	cases := []struct {
		name string
		p    *policy.Policy
		opts Options
	}{
		{
			name: "minimal",
			p: &policy.Policy{
				Rules:        []policy.Rule{dir("/usr", "/usr", policy.Read)},
				Placeholders: []string{"/home/u", "/home/u/proj"},
				Env:          baseEnv,
				Cwd:          "/home/u/proj",
				Command:      []string{"true"},
			},
			opts: Options{Self: "/opt/sbrt"},
		},
		{
			name: "inner-flags",
			p: &policy.Policy{
				Rules:   []policy.Rule{dir("/usr", "/usr", policy.Read), dir("/home/u", "/home/u", policy.Write)},
				Env:     baseEnv,
				Cwd:     "/home/u",
				Command: []string{"claude", "--resume"},
			},
			opts: Options{Self: "/opt/sbrt", StatusFD: 3, SeccompFD: 4, JobControl: true, TraceFiles: true,
				TraceProcs: true, ProxySocket: "/home/u/.sbrt/run/7/proxy.sock"},
		},
		{
			name: "trust",
			p: &policy.Policy{
				Rules: []policy.Rule{
					dir("/usr", "/usr", policy.Read),
					dir("/etc/ssl", "/etc/ssl", policy.Read),
					dir("/home/u", "/home/u", policy.Write),
				},
				Env:        baseEnv,
				Inspect:    true,
				TrustDests: []string{"/etc/ssl/certs/ca-certificates.crt"},
				Cwd:        "/home/u",
				Command:    []string{"curl", "https://example.com"},
			},
			opts: Options{Self: "/opt/sbrt", StatusFD: 3, SeccompFD: 4, ProxySocket: "/home/u/.sbrt/run/7/proxy.sock",
				Trust: TrustFiles{Cert: "/home/u/.sbrt/run/7/ca.pem", Bundle: "/home/u/.sbrt/run/7/ca-bundle.pem"}},
		},
		{
			name: "placeholder-with-grant",
			p: &policy.Policy{
				Rules: []policy.Rule{
					dir("/usr", "/usr", policy.Read),
					dir("/home/u/proj", "/home/u/proj", policy.Write),
					dir("/home/u/proj/.git/hooks", "/home/u/proj/.git/hooks", policy.Read),
				},
				Placeholders: []string{"/home/u"},
				Env:          baseEnv,
				Cwd:          "/home/u/proj",
				Command:      []string{"make"},
			},
			opts: Options{Self: "/opt/sbrt", StatusFD: 3, SeccompFD: 4},
		},
		{
			name: "grant-at-fixed-mount",
			p: &policy.Policy{
				Rules: []policy.Rule{
					dir("/usr", "/usr", policy.Read),
					dir("/tmp", "/tmp", policy.Write),
					dir("/dev/shm", "/dev/shm", policy.Write),
					dir("/tmp/cache", "/tmp/cache", policy.Deny),
					{Path: "/tmp/secret.txt", Source: "/tmp/secret.txt", Access: policy.Deny},
				},
				Placeholders: []string{"/home/u"},
				Masks:        []policy.Rule{dir("/tmp/cache/sbrt", "", policy.Deny)},
				Env:          baseEnv,
				Cwd:          "/home/u",
				Command:      []string{"sh"},
			},
			opts: Options{Self: "/opt/sbrt", StatusFD: 3, SeccompFD: 4},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args, err := BwrapArgs(c.p, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, c.name+".golden", FormatCommand("bwrap", args)+"\n")
			checkBwrapInvariants(t, c.p, c.opts, args)
		})
	}
}

func TestBwrapInvariantsOnMainGolden(t *testing.T) {
	p := &policy.Policy{
		Rules: []policy.Rule{
			dir("/", "/", policy.Read),
			dir("/home/u", "/home/u", policy.Read),
			dir("/lib", "/usr/lib", policy.Read),
			dir("/run", "/run", policy.Deny),
			dir("/tmp", "/tmp", policy.Write),
			dir("/home/u/.ssh", "/home/u/.ssh", policy.Deny),
			dir("/home/u/proj", "/home/u/proj", policy.Write),
			{Path: "/home/u/proj/.env", Source: "/home/u/proj/.env", Access: policy.Deny},
			{Path: "/home/u/.ssh/known_hosts", Source: "/home/u/.ssh/known_hosts", Access: policy.Read},
		},
		Placeholders: []string{"/work/x"},
		Masks: []policy.Rule{
			{Path: "/home/u/.sbrt", Access: policy.Deny, Dir: true},
			{Path: "/home/u/proj/sbrt.hcl", Access: policy.Deny},
		},
		Env:     []string{"HOME=/home/u", "PATH=/usr/bin:/bin"},
		Cwd:     "/work/x",
		Command: []string{"sh"},
	}
	opts := Options{Self: "/opt/sbrt", StatusFD: 3, SeccompFD: 4, ProxySocket: "/home/u/.sbrt/run/42/proxy.sock"}
	args, err := BwrapArgs(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	checkBwrapInvariants(t, p, opts, args)
}
