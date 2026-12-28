package runner

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/s3slower/s3slower/internal/event"
)

// Requests go to up to three places: the terminal, the request log and
// Prometheus. One that cannot be written does not stop the others. It is
// reported when it starts failing and when it works again, and is tried for
// every request in between. These are not dropped events: the request was
// captured, and is in the outputs that work.

// outputNoticeInterval is the least time between two notices that an output
// is failing, for one that keeps failing and recovering.
const outputNoticeInterval = time.Minute

// outputHealth is how writing to one output is going.
type outputHealth struct {
	// redrawn is set for an output that shows totals over and over. What
	// it could not show at one time it shows the next, so it misses no
	// requests.
	redrawn bool

	failing   bool
	announced bool   // the operator has been told, and not yet that it is over
	missed    uint64 // requests not written since the operator was last told
	quietTill time.Time
}

// observe records the result of writing one request, and returns what to tell
// the operator about it, if anything.
func (h *outputHealth) observe(name string, err error, now time.Time) string {
	if err != nil {
		h.failing = true
		if !h.redrawn {
			h.missed++
		}
		if h.announced || now.Before(h.quietTill) {
			return ""
		}
		h.announced = true
		h.quietTill = now.Add(outputNoticeInterval)
		if h.redrawn {
			return fmt.Sprintf("warning: cannot write to the %s: %v", name, err)
		}
		return fmt.Sprintf("warning: cannot write to the %s, requests are missing from it: %v", name, err)
	}
	h.failing = false
	if !h.announced {
		return ""
	}
	return h.summary(name, "works again")
}

// summary says how many requests an output missed, and starts counting anew.
func (h *outputHealth) summary(name, state string) string {
	missed := h.missed
	h.announced, h.missed = false, 0
	if h.redrawn {
		return fmt.Sprintf("the %s %s", name, state)
	}
	return fmt.Sprintf("the %s %s; %d requests are missing from it", name, state, missed)
}

// The names of the outputs in messages.
const (
	terminalName = "terminal output"
	logName      = "request log"
)

// errNoOutput ends Run: with nowhere left to report requests to, tracing them
// has no use.
var errNoOutput = errors.New("no output can be written")

// report writes a request to every output. It returns an error if none of
// them can be written any more.
func (r *Runner) report(evt *event.S3Event) error {
	var failures []error
	working := 0
	write := func(name string, health *outputHealth, err error) {
		if notice := health.observe(name, err, time.Now()); notice != "" {
			fmt.Fprintln(os.Stderr, notice)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		} else {
			working++
		}
	}
	if r.terminal != nil {
		write(terminalName, &r.terminalHealth, r.terminal.WriteEvent(evt))
	}
	if r.logger != nil {
		write(logName, &r.logHealth, r.logger.WriteEvent(evt))
	}
	if r.metrics != nil {
		r.recordMetrics(evt)
		working++
	}
	if working == 0 && len(failures) > 0 {
		return fmt.Errorf("%w: %w", errNoOutput, errors.Join(failures...))
	}
	return nil
}

// writeHeaders starts the outputs that have a heading. A failure is counted
// like that of a request.
func (r *Runner) writeHeaders() {
	note := func(name string, health *outputHealth, err error) {
		if err == nil {
			return
		}
		if notice := health.observe(name, err, time.Now()); notice != "" {
			fmt.Fprintln(os.Stderr, notice)
		}
		health.missed = 0 // no request has been lost yet
	}
	if r.terminal != nil {
		r.terminalHealth.redrawn = r.terminal.Redraws()
		note(terminalName, &r.terminalHealth, r.terminal.WriteHeader())
	}
	if r.logger != nil {
		note(logName, &r.logHealth, r.logger.WriteHeader())
	}
}

// summarizeOutputs says at shutdown what an output still lacks.
func (r *Runner) summarizeOutputs() {
	for _, o := range []struct {
		name   string
		health *outputHealth
	}{{terminalName, &r.terminalHealth}, {logName, &r.logHealth}} {
		if o.health.missed > 0 {
			state := "worked in the end"
			if o.health.failing {
				state = "was still failing at the end"
			}
			fmt.Fprintln(os.Stderr, o.health.summary(o.name, state))
		}
	}
}
