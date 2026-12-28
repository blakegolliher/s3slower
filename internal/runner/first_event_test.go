package runner

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/metrics"
)

// A capture is the client's and the server's bytes. Whatever they are, the
// request is counted once and s3slower goes on.
func TestFirstRequestOfASeries(t *testing.T) {
	const get, put = "GET /bucket/key HTTP/1.1\r\nHost: s3.amazonaws.com\r\n", "PUT /bucket/key HTTP/1.1\r\nHost: s3.amazonaws.com\r\n"
	for _, tc := range []struct {
		name, client, request, response string
		extraKeys                       []string
		sent, received                  float64
		status                          string
	}{
		{name: "plain", client: "aws", request: get, response: "200 OK\r\nContent-Length: 12", received: 12, status: "200"},
		{name: "zero_length", client: "aws", request: get, response: "200 OK\r\nContent-Length: 0", status: "200"},
		{name: "over_4_gib", client: "aws", request: put + "Content-Length: 6000000000\r\n", response: "200 OK\r\nContent-Length: 0", sent: 6e9, status: "200"},
		{name: "negative_length", client: "aws", request: get, response: "200 OK\r\nContent-Length: -1", status: "200"},
		{name: "overflowing_length", client: "aws", request: put + "Content-Length: 18446744073709551615\r\n", response: "200 OK\r\nContent-Length: 99999999999999999999", status: "200"},
		{name: "conflicting_lengths", client: "aws", request: get, response: "200 OK\r\nContent-Length: 5\r\nContent-Length: 6", status: "200"},
		{name: "name_cut_within_a_character", client: "worker\xe2", request: get, response: "200 OK\r\nContent-Length: 12", received: 12, status: "200"},
		{name: "label_of_a_histogram", client: "aws", extraKeys: []string{"le"}, request: get, response: "200 OK\r\nContent-Length: 12", received: 12, status: "200"},
		{name: "invalid_status", client: "aws", request: get, response: "777 ?\r\nContent-Length: 12", status: ""},
	} {
		for _, matched := range []bool{false, true} {
			name := tc.name + "_unmatched_pid"
			if matched {
				name = tc.name + "_matched_pid"
			}
			t.Run(name, func(t *testing.T) {
				keys := filterReservedLabels(append([]string{"team"}, tc.extraKeys...))
				m := metrics.New(nil, keys)
				reg := prometheus.NewRegistry()
				require.NoError(t, m.Register(reg))
				r := &Runner{metrics: m, extraLabelKeys: keys}
				if matched {
					r.targetLabels = map[uint32]map[string]string{7: {"team": "storage\xff", "le": "x"}}
				}

				e := event.NewS3Event()
				e.PID, e.ClientType = 7, tc.client
				e.ParseFromRaw([]byte(tc.request+"\r\n"), nil)
				e.ParseStatusCode([]byte("HTTP/1.1 "+tc.response+"\r\n\r\n"), nil)
				require.NoError(t, r.handleEvent(e))

				families, err := reg.Gather()
				require.NoError(t, err)
				values, status := map[string]float64{}, ""
				for _, f := range families {
					if f.GetName() == "s3slower_events_dropped_total" {
						continue // one for each reason, from the start
					}
					require.Len(t, f.Metric, 1, f.GetName())
					one := f.Metric[0]
					if h := one.GetHistogram(); h != nil {
						values[f.GetName()] = float64(h.GetSampleCount())
						continue
					}
					values[f.GetName()] = one.GetCounter().GetValue()
					for _, l := range one.Label {
						if l.GetName() == "status_code" {
							status = l.GetValue()
						}
					}
				}
				want := map[string]float64{
					"s3slower_requests_total":       1,
					"s3slower_request_errors_total": 0,
					"s3slower_request_duration_ms":  1,
					"s3slower_request_bytes_total":  tc.sent,
					"s3slower_response_bytes_total": tc.received,
				}
				if tc.status != "" {
					want["s3slower_response_status_total"] = 1
				}
				assert.Equal(t, want, values)
				assert.Equal(t, tc.status, status)
			})
		}
	}
}
