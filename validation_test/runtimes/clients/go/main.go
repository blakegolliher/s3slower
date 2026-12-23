// Command s3go fetches the URLs it is given, with Go's own HTTP and TLS,
// and prints each as a line of JSON. It is the Go client of s3slower's
// runtime tests; the URLs are presigned S3 GETs.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	fmt.Printf("{\"client\":\"go\",\"pid\":%d,\"runtime\":\"Go\",\"tls\":\"crypto/tls\"}\n", os.Getpid())
	failed := 0
	for _, url := range os.Args[1:] {
		status := 0
		resp, err := http.Get(url)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			status = resp.StatusCode
		}
		if status != http.StatusOK {
			failed++
		}
		fmt.Printf("{\"op\":\"GET_OBJECT\",\"status\":%d}\n", status)
	}
	if failed > 0 {
		os.Exit(1)
	}
}
