package metrics

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// maxScrapes is how many scrapes are answered at a time. Each has all of the
// metrics in memory.
const maxScrapes = 10

// Exporter serves the metrics over HTTP, on one address or several. It is used
// once: Listen, then Serve, then Stop, which is final. Stop may come at any
// time, also before the goroutine that is to call Serve has got to it.
type Exporter struct {
	metrics  *Metrics
	registry *prometheus.Registry
	addrs    []string

	mu        sync.Mutex
	listeners []net.Listener
	servers   []*http.Server // set once by Serve
	stopped   bool
	serving   sync.WaitGroup
}

// NewExporter creates a Prometheus exporter for the given host:port
// addresses. Nothing is listened on until Listen.
func NewExporter(addrs []string, optionalLabels, extraLabels []string) (*Exporter, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no address to serve the metrics on")
	}
	if err := validateLabels(optionalLabels, extraLabels); err != nil {
		return nil, err
	}
	reg := prometheus.NewRegistry()
	metrics := New(optionalLabels, extraLabels)
	if err := metrics.Register(reg); err != nil {
		return nil, fmt.Errorf("failed to register metrics: %w", err)
	}

	return &Exporter{
		metrics:  metrics,
		registry: reg,
		addrs:    append([]string(nil), addrs...),
	}, nil
}

// Metrics returns the metrics instance.
func (e *Exporter) Metrics() *Metrics {
	return e.metrics
}

// network returns the network to listen on for an address. On "tcp", 0.0.0.0
// would be every interface with IPv6 as well, as :: is.
func network(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().Is4() {
			return "tcp4"
		}
	}
	return "tcp"
}

// Listen binds every address, or none: if one cannot be bound the others
// are released and the error names it. It is separate from Serve so that
// a port already in use is found before tracing starts, not afterwards in
// a goroutine nobody is waiting for.
func (e *Exporter) Listen() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped {
		return errors.New("metrics exporter has been stopped")
	}
	if len(e.listeners) > 0 {
		return nil
	}
	var listeners []net.Listener
	for _, addr := range e.addrs {
		l, err := net.Listen(network(addr), addr)
		if err != nil {
			for _, open := range listeners {
				open.Close()
			}
			return fmt.Errorf("cannot listen on %s: %w", addr, err)
		}
		listeners = append(listeners, l)
	}
	e.listeners = listeners
	return nil
}

// Addrs returns the addresses being listened on, as bound: with the port
// the system chose where 0 was asked for. Before Listen, and after Stop, it
// is the addresses as given.
func (e *Exporter) Addrs() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.listeners) == 0 {
		return append([]string(nil), e.addrs...)
	}
	addrs := make([]string, 0, len(e.listeners))
	for _, l := range e.listeners {
		addrs = append(addrs, l.Addr().String())
	}
	return addrs
}

// Serve answers requests on every address Listen bound, until Stop. It
// returns nil after Stop, also if that came first, and the first error
// otherwise.
func (e *Exporter) Serve() error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(e.registry, promhttp.HandlerOpts{MaxRequestsInFlight: maxScrapes}))
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OK") // who asked may be gone
	})

	e.mu.Lock()
	switch {
	case e.stopped:
		e.mu.Unlock()
		return nil
	case len(e.listeners) == 0:
		e.mu.Unlock()
		return errors.New("metrics exporter is not listening")
	case e.servers != nil:
		e.mu.Unlock()
		return errors.New("metrics exporter is serving already")
	}
	listeners := e.listeners
	servers := make([]*http.Server, len(listeners))
	for i := range listeners {
		servers[i] = &http.Server{
			Handler:      mux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
		}
	}
	e.servers = servers
	e.serving.Add(len(listeners))
	e.mu.Unlock()

	errs := make(chan error, len(listeners))
	for i, l := range listeners {
		go func(server *http.Server, l net.Listener) {
			defer e.serving.Done()
			errs <- server.Serve(l)
		}(servers[i], l)
	}
	var first error
	for range listeners {
		if err := <-errs; !errors.Is(err, http.ErrServerClosed) && first == nil {
			first = err
			// One address failing takes the others down with it: an
			// exporter that answers on half of what was asked for is
			// harder to notice than one that does not answer.
			_ = e.Stop() // first is the reason
		}
	}
	return first
}

// Stop stops serving, for good, releases every address and waits until
// nothing listens any more. Calling it again does nothing.
func (e *Exporter) Stop() error {
	e.mu.Lock()
	servers, listeners := e.servers, e.listeners
	e.listeners = nil
	e.stopped = true
	e.mu.Unlock()

	// The servers first, so that they know the end of their listeners for
	// what it is. A server closes its own, but not one it has yet to be
	// given or never will be.
	var first error
	for _, server := range servers {
		if err := server.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, l := range listeners {
		if err := l.Close(); err != nil && !errors.Is(err, net.ErrClosed) && first == nil {
			first = err
		}
	}
	e.serving.Wait()
	return first
}
