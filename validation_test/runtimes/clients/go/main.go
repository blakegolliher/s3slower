// Command s3go fetches the URLs it is given, with Go's own HTTP and TLS,
// and prints each as a line of JSON. It is the Go client of s3slower's
// runtime tests; the URLs are presigned S3 GETs.
//
// What it prints is held against what s3slower reported, so each line is one
// request with the status that came back, and the exit status is not 0 unless
// every object came back whole. The URLs carry signatures: they are not in any
// message.
package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	os.Exit(run(newClient(time.Minute), os.Args[1:], os.Stdout, os.Stderr))
}

// newClient returns a client that takes at most timeout for a request and its
// whole response. It speaks HTTP/1.1, all that s3slower reads, and does not
// follow redirects, which would be requests nobody is told of.
func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			// Not nil, and without "h2": this is what turns HTTP/2 off.
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// run fetches the URLs and returns the exit status.
func run(client *http.Client, urls []string, stdout, stderr io.Writer) int {
	fmt.Fprintf(stdout, "{\"client\":\"go\",\"pid\":%d,\"runtime\":\"Go\",\"tls\":\"crypto/tls\"}\n", os.Getpid())
	exit := 0
	for i, url := range urls {
		status, problem := fetch(client, url)
		if problem != "" {
			fmt.Fprintf(stderr, "request %d: %s\n", i+1, problem)
			exit = 1
		}
		fmt.Fprintf(stdout, "{\"op\":\"GET_OBJECT\",\"status\":%d}\n", status)
	}
	return exit
}

// fetch gets a URL. It returns the status of the response, 0 if there was none,
// and what was wrong, if anything.
func fetch(client *http.Client, url string) (status int, problem string) {
	resp, err := client.Get(url)
	if err != nil {
		return 0, describe(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	switch {
	case err != nil:
		return resp.StatusCode, "the response: " + describe(err)
	case resp.StatusCode != http.StatusOK:
		return resp.StatusCode, fmt.Sprintf("status %d", resp.StatusCode)
	}
	return resp.StatusCode, ""
}

// describe says what kind of error err is. Its own text has the URL in it.
func describe(err error) string {
	var timeout net.Error
	var certificate *tls.CertificateVerificationError
	var network *net.OpError
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &certificate):
		return "the server's certificate was not accepted"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "cut short"
	case errors.As(err, &network) && network.Op == "dial":
		return "no connection"
	case errors.As(err, &network):
		return "the connection failed"
	}
	return "failed"
}
