package jsonlog

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6e6+7, time.UTC)
	err := w.Emit("sbrt.test", at, Warn,
		Str("s", "x\ny"), Int("i", -7), Int("big", 1<<62+1), Bool("b", true), Strs("a", []string{"p", "q"}),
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
	if e.Name != "sbrt.test" || !e.Time.Equal(at) || e.Severity != Warn {
		t.Errorf("event: %+v", e)
	}
	want := map[string]any{"s": "x\ny", "i": int64(-7), "big": int64(1<<62 + 1), "b": true, "a": []any{"p", "q"},
		"kv": map[string]any{"size": int64(3), "text": "abc"}}
	if !reflect.DeepEqual(e.Attrs, want) {
		t.Errorf("attrs: %#v", e.Attrs)
	}
}

func TestWireFormat(t *testing.T) {
	var buf bytes.Buffer
	at := time.Unix(1, 5e8).In(time.FixedZone("x", 3600))
	NewWriter(&buf).Emit("e", at, Error, Str("z", "<a&b>"), Int("a", 2), Strs("none", nil),
		KVs("kv", Int("size", 3), Str("base64", "")))
	want := `{"time":"1970-01-01T00:00:01.500000000Z","event":"e","severity":"ERROR",` +
		`"z":"<a&b>","a":2,"none":[],"kv":{"size":3,"base64":""}}` + "\n"
	if buf.String() != want {
		t.Errorf("got  %swant %s", buf.String(), want)
	}
}

func TestInvalidUTF8(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.Emit("e", time.Now(), Info, Str("s", "a\xffb"), Strs("k\xff", []string{"\xfe"}), Int("i", 1)); err != nil {
		t.Fatal(err)
	}
	events, err := Read(&buf)
	if err != nil || len(events) != 1 {
		t.Fatalf("%v %v", events, err)
	}
	want := map[string]any{"s": "a\ufffdb", "k\ufffd": []any{"\ufffd"}, "i": int64(1)}
	if !reflect.DeepEqual(events[0].Attrs, want) {
		t.Errorf("attrs: %#v", events[0].Attrs)
	}
}

func TestReadRejects(t *testing.T) {
	for _, line := range []string{`{"resourceLogs":[]}`, `{"event":"e"}`, `[]`, `null`, `x`,
		`{"time":"1970-01-01T00:00:01Z","event":"e"} {}`} {
		if events, err := Read(strings.NewReader("\n" + line + "\n")); err == nil || !strings.HasPrefix(err.Error(), "line 2: ") {
			t.Errorf("%s: %v %v", line, events, err)
		}
	}
}

func TestConcurrentLines(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w.Emit(fmt.Sprint("e", i), time.Now(), Info, Str("pad", strings.Repeat("x", 4096)))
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
	if err := w.Emit("e", time.Now(), Info); err != nil {
		t.Error(err)
	}
}
