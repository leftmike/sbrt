package proxy

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

type NetLog struct {
	Out io.Writer
	mu  sync.Mutex
}

type netRecord struct {
	Time   time.Time `json:"time"`
	Conn   uint64    `json:"conn"`
	Event  string    `json:"event"`
	Target string    `json:"target"`
	Proto  string    `json:"proto,omitempty"`
	Method string    `json:"method,omitempty"`
	URL    string    `json:"url,omitempty"`
	Status int       `json:"status,omitempty"`
	Error  string    `json:"error,omitempty"`
	Millis int64     `json:"ms,omitempty"`
}

func (l *NetLog) write(r netRecord) {
	if l == nil || l.Out == nil {
		return
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Out.Write(append(b, '\n'))
}
