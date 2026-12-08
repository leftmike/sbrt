package otlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, Resource(Str("service.name", "sbrt"), Int("process.pid", 42)))
	at := time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC)
	err := w.Emit("sbrt.test", at, Warn, "hello",
		Str("s", "x\ny"), Int("i", -7), Bool("b", true), Strs("a", []string{"p", "q"}),
		KVs("kv", Int("size", 3), Str("text", "abc")))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("not one line: %q", buf.String())
	}
	events, err := Read(&buf)
	if err != nil || len(events) != 1 {
		t.Fatalf("%v %v", events, err)
	}
	e := events[0]
	if e.Name != "sbrt.test" || !e.Time.Equal(at) || e.Severity != Warn || e.Body != "hello" {
		t.Errorf("event: %+v", e)
	}
	want := map[string]any{"s": "x\ny", "i": int64(-7), "b": true, "a": []any{"p", "q"},
		"kv": map[string]any{"size": int64(3), "text": "abc"}}
	if !reflect.DeepEqual(e.Attrs, want) {
		t.Errorf("attrs: %#v", e.Attrs)
	}
	if e.Resource["service.name"] != "sbrt" || e.Resource["process.pid"] != int64(42) {
		t.Errorf("resource: %v", e.Resource)
	}
}

func TestWireFormat(t *testing.T) {
	var buf bytes.Buffer
	NewWriter(&buf, nil).Emit("e", time.Unix(1, 0), Error, "")
	var doc struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				Scope      struct{ Name string }
				LogRecords []map[string]any
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	rec := doc.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if rec["severityNumber"] != 17.0 || rec["timeUnixNano"] != "1000000000" || rec["eventName"] != "e" {
		t.Errorf("record: %v", rec)
	}
	if doc.ResourceLogs[0].ScopeLogs[0].Scope.Name != ScopeName {
		t.Errorf("scope: %s", buf.String())
	}
}

func TestConcurrentLines(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, nil)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w.Emit(fmt.Sprint("e", i), time.Now(), Info, "", Str("pad", strings.Repeat("x", 4096)))
		}(i)
	}
	wg.Wait()
	events, err := Read(&buf)
	if err != nil || len(events) != 50 {
		t.Errorf("%d events: %v", len(events), err)
	}
}

func TestNilWriter(t *testing.T) {
	var w *Writer
	if err := w.Emit("e", time.Now(), Info, ""); err != nil {
		t.Error(err)
	}
}
