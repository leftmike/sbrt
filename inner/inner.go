package inner

const (
	ProxySocket = "/run/sbrt/proxy.sock"
	CACert      = "/run/sbrt/ca.pem"
	CABundle    = "/run/sbrt/ca-bundle.pem"
	ProxyPort   = 3128
	LogFD       = 7
)

// PreambleSize is the length of what the relay sends the proxy before a
// client's data when tracing: the client's pid, big-endian, or 0 if unknown.
const PreambleSize = 4

const (
	KindFile = "file"
	KindProc = "proc"
)

type Record struct {
	Kind      string            `json:"kind"`
	Pid       uint32            `json:"pid"`
	PPid      uint32            `json:"ppid,omitempty"`
	Syscall   string            `json:"syscall,omitempty"`
	Path      string            `json:"path,omitempty"`
	Access    string            `json:"access,omitempty"`
	OpenFlags *uint64           `json:"open_flags,omitempty"`
	Role      string            `json:"role,omitempty"`
	Event     string            `json:"event,omitempty"`
	Argv      []string          `json:"argv,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Flags     uint64            `json:"flags,omitempty"`
	Status    string            `json:"status,omitempty"`
	Target    int32             `json:"target,omitempty"`
	Signal    int               `json:"signal,omitempty"`
}
