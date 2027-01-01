//go:build linux

package test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/jsonlog"
)

// The secret is assembled at run time, so it isn't in any argument either.
const sessionProbe = `
import os
secret = "top" + "secret"
def run(name, env):
    if os.fork() == 0:
        env = dict(env, CLAUDE_CODE_MESSAGING_TOKEN=secret, OPENAI_API_KEY=secret)
        os.execve("/usr/bin/true", [name], env)
    os.wait()
run("claude", {"CLAUDE_CODE_SESSION_ID": "claude-1", "AI_AGENT": "claude-code"})
run("codex", {"CODEX_THREAD_ID": "codex-1"})
run("neither", {})
print("probe done")
`

func TestSandboxAgentSession(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "session.py"), sessionProbe)
	logPath := filepath.Join(se.home, "session.log")
	out, err := se.sbrt("--trace-file", logPath, "--", "/usr/bin/python3", "-I", "session.py")
	if err != nil || !strings.Contains(out, "probe done") {
		t.Fatalf("exit %d:\n%s", exitCode(err), out)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"topsecret", "MESSAGING_TOKEN", "OPENAI_API_KEY"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("%s reached the trace", s)
		}
	}
	events, err := jsonlog.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range events {
		argv, _ := e.Attrs["process.command_args"].([]any)
		if e.Name != "sbrt.proc.exec" || len(argv) != 1 {
			continue
		}
		env := map[string]any{}
		for k, v := range e.Attrs {
			if name, ok := strings.CutPrefix(k, "process.environment_variable."); ok {
				env[name] = v
			}
		}
		got[fmt.Sprint(argv[0])] = fmt.Sprint(env)
	}
	want := map[string]string{
		"claude":  "map[AI_AGENT:claude-code CLAUDE_CODE_SESSION_ID:claude-1]",
		"codex":   "map[CODEX_THREAD_ID:codex-1]",
		"neither": "map[]",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
