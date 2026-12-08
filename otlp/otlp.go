// Package otlp writes and reads traces in the OpenTelemetry file format: one
// protojson-encoded LogsData per line.
package otlp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const ScopeName = "github.com/leftmike/sbrt"

type Severity = logspb.SeverityNumber

const (
	Info  = logspb.SeverityNumber_SEVERITY_NUMBER_INFO
	Warn  = logspb.SeverityNumber_SEVERITY_NUMBER_WARN
	Error = logspb.SeverityNumber_SEVERITY_NUMBER_ERROR
)

var severityText = map[Severity]string{Info: "INFO", Warn: "WARN", Error: "ERROR"}

var marshal = protojson.MarshalOptions{UseEnumNumbers: true}

type Writer struct {
	mu       sync.Mutex
	w        io.Writer
	resource *resourcepb.Resource
	scope    *commonpb.InstrumentationScope
}

func NewWriter(w io.Writer, resource *resourcepb.Resource) *Writer {
	return &Writer{w: w, resource: resource, scope: &commonpb.InstrumentationScope{Name: ScopeName}}
}

func Resource(attrs ...*commonpb.KeyValue) *resourcepb.Resource {
	return &resourcepb.Resource{Attributes: attrs}
}

func InstanceID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Emit writes one log record as one line in a single Write, so records from
// concurrent callers never interleave.
func (w *Writer) Emit(name string, t time.Time, sev Severity, body string, attrs ...*commonpb.KeyValue) error {
	if w == nil {
		return nil
	}
	rec := &logspb.LogRecord{
		TimeUnixNano:         uint64(t.UnixNano()),
		ObservedTimeUnixNano: uint64(t.UnixNano()),
		SeverityNumber:       sev,
		SeverityText:         severityText[sev],
		EventName:            name,
		Attributes:           attrs,
	}
	if body != "" {
		rec.Body = strValue(body)
	}
	data := &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		Resource:  w.resource,
		ScopeLogs: []*logspb.ScopeLogs{{Scope: w.scope, LogRecords: []*logspb.LogRecord{rec}}},
	}}}
	b, err := marshal.Marshal(data)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.w.Write(append(b, '\n'))
	return err
}

func strValue(v string) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}}
}

func Str(k, v string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: strValue(v)}
}

func Int(k string, v int64) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: v}}}
}

func Bool(k string, v bool) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: v}}}
}

func Strs(k string, vs []string) *commonpb.KeyValue {
	values := make([]*commonpb.AnyValue, len(vs))
	for i, v := range vs {
		values[i] = strValue(v)
	}
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{
		Value: &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{Values: values}}}}
}

func KVs(k string, kvs ...*commonpb.KeyValue) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{
		Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{Values: kvs}}}}
}

type Event struct {
	Name     string
	Time     time.Time
	Severity Severity
	Body     string
	Resource map[string]any
	Attrs    map[string]any
}

// Read parses a trace. Attribute values become string, int64, bool, float64,
// []byte, []any or map[string]any.
func Read(r io.Reader) ([]Event, error) {
	var events []Event
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 64<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var data logspb.LogsData
		if err := protojson.Unmarshal(line, &data); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		for _, rl := range data.ResourceLogs {
			res := attrMap(rl.GetResource().GetAttributes())
			for _, sl := range rl.ScopeLogs {
				for _, lr := range sl.LogRecords {
					events = append(events, Event{
						Name:     lr.EventName,
						Time:     time.Unix(0, int64(lr.TimeUnixNano)),
						Severity: lr.SeverityNumber,
						Body:     lr.GetBody().GetStringValue(),
						Resource: res,
						Attrs:    attrMap(lr.Attributes),
					})
				}
			}
		}
	}
	return events, sc.Err()
}

func ReadFile(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

func attrMap(kvs []*commonpb.KeyValue) map[string]any {
	m := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		m[kv.Key] = value(kv.Value)
	}
	return m
}

func value(v *commonpb.AnyValue) any {
	switch x := v.GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		return x.StringValue
	case *commonpb.AnyValue_IntValue:
		return x.IntValue
	case *commonpb.AnyValue_BoolValue:
		return x.BoolValue
	case *commonpb.AnyValue_DoubleValue:
		return x.DoubleValue
	case *commonpb.AnyValue_BytesValue:
		return x.BytesValue
	case *commonpb.AnyValue_ArrayValue:
		out := make([]any, len(x.ArrayValue.Values))
		for i, e := range x.ArrayValue.Values {
			out[i] = value(e)
		}
		return out
	case *commonpb.AnyValue_KvlistValue:
		return attrMap(x.KvlistValue.Values)
	}
	return nil
}
