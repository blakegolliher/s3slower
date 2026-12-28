package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const query = "?X-Amz-Signature=NOT-FOR-THE-LOG"

// answers serves one kind of answer under each path.
func answers(t *testing.T) http.Handler {
	hijack := func(w http.ResponseWriter, answer string) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		io.WriteString(conn, answer)
		conn.Close()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/good", func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/1.1" {
			t.Errorf("a request over %s, which s3slower does not read", r.Proto)
		}
		io.WriteString(w, "whole")
	})
	mux.HandleFunc("/denied", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/good"+query, 301) })
	mux.HandleFunc("/short", func(w http.ResponseWriter, _ *http.Request) {
		hijack(w, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nok")
	})
	mux.HandleFunc("/disconnect", func(w http.ResponseWriter, _ *http.Request) { hijack(w, "") })
	mux.HandleFunc("/hang", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	mux.HandleFunc("/stall", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "6")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	return mux
}

// check runs the client and compares its exit status and the statuses it
// reports. It returns what went to standard error.
func check(t *testing.T, client *http.Client, urls []string, exit int, statuses ...int) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if got := run(client, urls, &stdout, &stderr); got != exit {
		t.Errorf("exit status %d, want %d", got, exit)
	}
	if out := stdout.String() + stderr.String(); strings.Contains(out, "NOT-FOR-THE-LOG") {
		t.Errorf("a signature was printed:\n%s", out)
	}
	rows := json.NewDecoder(&stdout)
	var first struct {
		Client string
		PID    int
	}
	if err := rows.Decode(&first); err != nil || first.Client != "go" || first.PID == 0 {
		t.Errorf("the first line does not say who this is: %+v, %v", first, err)
	}
	for i, want := range statuses {
		var row struct {
			Op     string
			Status int
		}
		if err := rows.Decode(&row); err != nil || row.Op != "GET_OBJECT" || row.Status != want {
			t.Errorf("request %d: %+v, %v, want status %d", i+1, row, err, want)
		}
	}
	if rows.More() {
		t.Error("more lines than requests")
	}
	return stderr.String()
}

func TestRun(t *testing.T) {
	server := httptest.NewServer(answers(t))
	defer server.Close()
	client := newClient(300 * time.Millisecond)

	for _, tt := range []struct {
		path   string
		status int
		says   string
	}{
		{"/good", 200, ""},
		{"/denied", 403, "status 403"},
		{"/moved", 301, "status 301"}, // one line is one request
		{"/short", 200, "cut short"},
		{"/disconnect", 0, "cut short"},
		{"/hang", 0, "timeout"},
		{"/stall", 200, "timeout"},
	} {
		t.Run(tt.path[1:], func(t *testing.T) {
			exit := 1
			if tt.says == "" {
				exit = 0
			}
			stderr := check(t, client, []string{server.URL + tt.path + query}, exit, tt.status)
			if !strings.Contains(stderr, tt.says) || (tt.says == "") != (stderr == "") {
				t.Errorf("standard error %q, want %q in it", stderr, tt.says)
			}
		})
	}
}

// One failure does not keep the others from being made, and is told by its
// place among them.
func TestRunCountsRequests(t *testing.T) {
	server := httptest.NewServer(answers(t))
	defer server.Close()
	urls := []string{server.URL + "/good" + query, server.URL + "/short" + query, server.URL + "/good" + query}
	stderr := check(t, newClient(time.Second), urls, 1, 200, 200, 200)
	if !strings.HasPrefix(stderr, "request 2: ") || strings.Count(stderr, "\n") != 1 {
		t.Errorf("standard error %q, want one line, on request 2", stderr)
	}
}

func TestRunWithoutRequests(t *testing.T) {
	check(t, newClient(time.Second), nil, 0)
}

func TestRunOverTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(answers(t))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	url := []string{server.URL + "/good" + query}

	client := newClient(time.Second)
	if stderr := check(t, client, url, 1, 0); !strings.Contains(stderr, "certificate") {
		t.Errorf("standard error %q, want the certificate in it", stderr)
	}
	client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	client.Transport.(*http.Transport).TLSClientConfig.NextProtos = nil
	check(t, client, url, 0, 200)
}

func TestRunWithoutAServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	stderr := check(t, newClient(time.Second), []string{"http://" + address + "/good" + query, "http://bad host/" + query}, 1, 0, 0)
	if !strings.Contains(stderr, "request 1: no connection") || !strings.Contains(stderr, "request 2: ") {
		t.Errorf("standard error %q", stderr)
	}
}
