// Package jsonlog writes and reads traces: one flat JSON object per line, with
// OpenTelemetry attribute names where there is one.
package jsonlog

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const Version = 1

// Fixed width, so times also sort as strings.
const timeFormat = "2006-01-02T15:04:05.000000000Z"

type Severity string

const (
	Info  Severity = "INFO"
	Warn  Severity = "WARN"
	Error Severity = "ERROR"
)

type Attr struct {
	Key   string
	Value any
}

func Str(k, v string) Attr           { return Attr{k, v} }
func Int(k string, v int64) Attr     { return Attr{k, v} }
func Bool(k string, v bool) Attr     { return Attr{k, v} }
func KVs(k string, kvs ...Attr) Attr { return Attr{k, object(kvs)} }

func Strs(k string, vs []string) Attr {
	if vs == nil {
		vs = []string{}
	}
	return Attr{k, vs}
}

// An object keeps its members in order.
type object []Attr

func (o object) encode(b *bytes.Buffer) error {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	put := func(v any) error {
		if err := enc.Encode(v); err != nil {
			return err
		}
		b.Truncate(b.Len() - 1)
		return nil
	}
	b.WriteByte('{')
	for i, a := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		if err := put(a.Key); err != nil {
			return err
		}
		b.WriteByte(':')
		var err error
		if inner, ok := a.Value.(object); ok {
			err = inner.encode(b)
		} else {
			err = put(a.Value)
		}
		if err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

func InstanceID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Emit writes one record as one line in a single Write, so records from
// concurrent callers never interleave.
func (w *Writer) Emit(name string, t time.Time, sev Severity, attrs ...Attr) error {
	if w == nil {
		return nil
	}
	rec := append(object{Str("time", t.UTC().Format(timeFormat)), Str("event", name),
		Str("severity", string(sev))}, attrs...)
	var b bytes.Buffer
	if err := rec.encode(&b); err != nil {
		return err
	}
	b.WriteByte('\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.w.Write(b.Bytes())
	return err
}

type Event struct {
	Name     string
	Time     time.Time
	Severity Severity
	Attrs    map[string]any
}

// Read parses a trace. Attribute values become string, int64, bool, float64,
// []any or map[string]any.
func Read(r io.Reader) ([]Event, error) {
	var events []Event
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 64<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		e, err := parse(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		events = append(events, e)
	}
	return events, sc.Err()
}

func parse(line []byte) (Event, error) {
	if !json.Valid(line) {
		return Event{}, errors.New("not valid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return Event{}, err
	}
	name, _ := m["event"].(string)
	at, _ := m["time"].(string)
	sev, _ := m["severity"].(string)
	if name == "" {
		return Event{}, errors.New("not a trace record: no event")
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return Event{}, err
	}
	for _, k := range []string{"time", "event", "severity"} {
		delete(m, k)
	}
	return Event{Name: name, Time: t, Severity: Severity(sev), Attrs: numbers(m).(map[string]any)}, nil
}

func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = numbers(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = numbers(x[k])
		}
	}
	return v
}

func ReadFile(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}
