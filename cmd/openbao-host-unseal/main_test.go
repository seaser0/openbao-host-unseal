package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seaser0/openbao-host-unseal/baoclient"
	"github.com/seaser0/openbao-host-unseal/sealfile"
)

// fakeBao implements the subset of the bao HTTP API tryUnseal calls.
type fakeBao struct {
	progress   atomic.Int32
	threshold  int32
	sealedFlip int32 // if >0, transitions sealed→unsealed when progress reaches threshold
	initOK     bool
}

func (f *fakeBao) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sys/seal-status", func(w http.ResponseWriter, r *http.Request) {
		init := "true"
		if !f.initOK {
			init = "false"
		}
		sealed := "true"
		if f.progress.Load() >= f.threshold && f.sealedFlip > 0 {
			sealed = "false"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"sealed":` + sealed + `,"initialized":` + init + `,"n":5,"t":` + itoa(int(f.threshold)) + `,"progress":` + itoa(int(f.progress.Load())) + `,"version":"test"}`))
	})
	mux.HandleFunc("/v1/sys/unseal", func(w http.ResponseWriter, r *http.Request) {
		f.progress.Add(1)
		sealed := "true"
		if f.progress.Load() >= f.threshold {
			sealed = "false"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"sealed":` + sealed + `,"initialized":true,"n":5,"t":` + itoa(int(f.threshold)) + `,"progress":` + itoa(int(f.progress.Load())) + `,"version":"test"}`))
	})
	return mux
}

func itoa(i int) string {
	// avoid strconv import in tiny test
	if i == 0 {
		return "0"
	}
	neg := ""
	if i < 0 {
		neg = "-"
		i = -i
	}
	var d [10]byte
	n := 0
	for i > 0 {
		d[n] = byte('0' + i%10)
		i /= 10
		n++
	}
	out := make([]byte, n)
	for j := 0; j < n; j++ {
		out[j] = d[n-1-j]
	}
	return neg + string(out)
}

func TestTryUnseal_SuccessAtThreshold(t *testing.T) {
	f := &fakeBao{threshold: 3, sealedFlip: 1, initOK: true}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()

	c := baoclient.New(srv.URL)
	p := sealfile.Payload{UnsealKeys: []string{"a", "b", "c", "d", "e"}}
	res := tryUnseal(c, p, 5*time.Second)
	if !res.unsealed {
		t.Fatalf("expected unsealed=true, got %+v", res)
	}
	if res.submitted != 3 {
		t.Errorf("expected exactly 3 shares submitted (threshold), got %d", res.submitted)
	}
}

func TestTryUnseal_SkipsEmptyShares(t *testing.T) {
	f := &fakeBao{threshold: 2, sealedFlip: 1, initOK: true}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()

	c := baoclient.New(srv.URL)
	// First share empty — must be skipped, real submissions begin at index 1.
	p := sealfile.Payload{UnsealKeys: []string{"", "real-a", "real-b"}}
	res := tryUnseal(c, p, 5*time.Second)
	if !res.unsealed {
		t.Fatalf("expected unsealed=true despite empty leading share, got %+v", res)
	}
	if res.submitted != 2 {
		t.Errorf("expected 2 real shares submitted, got %d", res.submitted)
	}
}

func TestTryUnseal_AlreadyUnsealed(t *testing.T) {
	f := &fakeBao{threshold: 3, sealedFlip: 1, initOK: true}
	f.progress.Store(3) // already past threshold → sealed=false in status
	srv := httptest.NewServer(f.handler())
	defer srv.Close()

	c := baoclient.New(srv.URL)
	p := sealfile.Payload{UnsealKeys: []string{"a", "b", "c"}}
	res := tryUnseal(c, p, 5*time.Second)
	if !res.alreadyUnsealed {
		t.Fatalf("expected alreadyUnsealed=true, got %+v", res)
	}
	if res.submitted != 0 {
		t.Errorf("expected zero submissions when already unsealed, got %d", res.submitted)
	}
}

func TestTryUnseal_NotInitialized(t *testing.T) {
	f := &fakeBao{threshold: 3, initOK: false}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()

	c := baoclient.New(srv.URL)
	res := tryUnseal(c, sealfile.Payload{UnsealKeys: []string{"a"}}, 5*time.Second)
	if !res.notInitialized {
		t.Fatalf("expected notInitialized=true, got %+v", res)
	}
}

func TestTryUnseal_Unreachable(t *testing.T) {
	c := baoclient.New("http://127.0.0.1:1") // closed port
	res := tryUnseal(c, sealfile.Payload{UnsealKeys: []string{"a"}}, 500*time.Millisecond)
	if !res.unreachable {
		t.Fatalf("expected unreachable=true, got %+v", res)
	}
	if res.err == nil || !strings.Contains(res.err.Error(), "deadline") && !strings.Contains(res.err.Error(), "refused") && !strings.Contains(res.err.Error(), "context") {
		t.Errorf("expected timeout/refused error, got %v", res.err)
	}
}

func TestCountNonEmpty(t *testing.T) {
	cases := []struct {
		in   []string
		want int
	}{
		{nil, 0},
		{[]string{}, 0},
		{[]string{""}, 0},
		{[]string{"a"}, 1},
		{[]string{"", "a", "", "b"}, 2},
	}
	for _, c := range cases {
		if got := countNonEmpty(c.in); got != c.want {
			t.Errorf("countNonEmpty(%v) = %d, want %d", c.in, got, c.want)
		}
	}
}
