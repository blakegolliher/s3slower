package terminal

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s3slower/s3slower/internal/event"
)

// topWindow is how many completed seconds the top view aggregates over.
// One more slot holds the second in progress.
const topWindow = 5

// maxSamplesPerSlot bounds the latency samples kept per key per second so
// a very busy host cannot grow the view's memory without limit. The requests
// beyond it are counted, and their maximum is known, but percentiles of the
// others would leave them out: there are none for such a key.
const maxSamplesPerSlot = 20000

// agg accumulates requests for one key (operation or client) in one slot.
type agg struct {
	n, errs   int
	req, resp uint64
	max       float64
	lat       []float64 // of every request, or else of no use
}

func (a *agg) add(e *event.S3Event) {
	a.n++
	if e.IsError {
		a.errs++
	}
	a.req += uint64(e.RequestSize)
	a.resp += uint64(e.ResponseSize)
	a.max = max(a.max, e.LatencyMs)
	if len(a.lat) < maxSamplesPerSlot {
		a.lat = append(a.lat, e.LatencyMs)
	}
}

func (a *agg) merge(b *agg) {
	a.n += b.n
	a.errs += b.errs
	a.req += b.req
	a.resp += b.resp
	a.max = max(a.max, b.max)
	a.lat = append(a.lat, b.lat...)
}

// complete reports whether lat has the latency of every request.
func (a *agg) complete() bool { return len(a.lat) == a.n }

func allComplete(m map[string]*agg) bool {
	for _, a := range m {
		if !a.complete() {
			return false
		}
	}
	return true
}

// percentile formats a percentile for the table, "-" if it is not known. lat
// has to be sorted.
func (a *agg) percentile(q float64) string {
	if !a.complete() {
		return "-"
	}
	return fmt.Sprintf("%.2f", quantile(a.lat, q))
}

type slot struct {
	ops, clients map[string]*agg
	took         time.Duration // set when the slot is closed
}

func newSlot() slot {
	return slot{ops: map[string]*agg{}, clients: map[string]*agg{}}
}

// topView aggregates events into a sliding window and renders a
// refreshing per-operation / per-client summary.
type topView struct {
	mu     sync.Mutex
	slots  [topWindow + 1]slot
	cur    int
	totals map[string]uint64
	outErr error // of the last redraw

	// now is the time, and newTicker what says when to draw. Tests have
	// their own.
	now       func() time.Time
	newTicker func() (ticks <-chan time.Time, stop func())
}

func newTopView() *topView {
	t := &topView{
		totals: map[string]uint64{},
		now:    time.Now,
		newTicker: func() (<-chan time.Time, func()) {
			ticker := time.NewTicker(time.Second)
			return ticker.C, ticker.Stop
		},
	}
	for i := range t.slots {
		t.slots[i] = newSlot()
	}
	return t
}

// add counts an event and returns the error of the last redraw, if it failed.
func (t *topView) add(e *event.S3Event) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.slots[t.cur]
	op := string(e.Operation)
	addTo(s.ops, op, e)
	addTo(s.clients, e.ClientName(), e)
	t.totals[op]++
	return t.outErr
}

func addTo(m map[string]*agg, key string, e *event.S3Event) {
	a := m[key]
	if a == nil {
		a = &agg{}
		m[key] = a
	}
	a.add(e)
}

// tick closes the current slot after one second.
func (t *topView) tick() { t.closeSlot(time.Second) }

// closeSlot closes the current slot, which requests were added to for the
// given time, and starts a new one in the place of the oldest.
func (t *topView) closeSlot(took time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.slots[t.cur].took = took
	t.cur = (t.cur + 1) % len(t.slots)
	t.slots[t.cur] = newSlot()
}

type row struct {
	key string
	a   agg
}

// render returns the screen contents (without the clear sequence).
func (t *topView) render(now time.Time) string {
	t.mu.Lock()
	ops, clients := map[string]*agg{}, map[string]*agg{}
	secs := 0.0
	for i, s := range t.slots {
		if i == t.cur {
			continue // partial second; excluded so rates stay honest
		}
		secs += s.took.Seconds()
		for k, a := range s.ops {
			if ops[k] == nil {
				ops[k] = &agg{}
			}
			ops[k].merge(a)
		}
		for k, a := range s.clients {
			if clients[k] == nil {
				clients[k] = &agg{}
			}
			clients[k].merge(a)
		}
	}
	totals := make(map[string]uint64, len(t.totals))
	for k, v := range t.totals {
		totals[k] = v
	}
	t.mu.Unlock()
	if secs == 0 {
		secs = 1
	}

	var all agg
	for _, a := range ops {
		all.n += a.n
		all.errs += a.errs
		all.req += a.req
		all.resp += a.resp
	}

	var b strings.Builder
	errPct := 0.0
	if all.n > 0 {
		errPct = 100 * float64(all.errs) / float64(all.n)
	}
	fmt.Fprintf(&b, "s3slower top  %s  (last %.0fs)   %.1f req/s   read %s/s   write %s/s   errors %.1f%%\n\n",
		now.Format("15:04:05"), secs, float64(all.n)/secs, humanBytes(float64(all.resp)/secs),
		humanBytes(float64(all.req)/secs), errPct)

	writeTable(&b, "OPERATION", sortRows(ops), secs, totals)
	b.WriteString("\n")
	writeTable(&b, "CLIENT", sortRows(clients), secs, nil)
	if !allComplete(ops) || !allComplete(clients) {
		fmt.Fprintf(&b, "\n- : more than %d requests from one redraw to the next, too many for percentiles. Everything else is exact.\n",
			maxSamplesPerSlot)
	}
	b.WriteString("\nGET latency = time to first byte; PUT/part latency includes the upload.  Ctrl-C to quit.\n")
	return b.String()
}

func sortRows(m map[string]*agg) []row {
	rows := make([]row, 0, len(m))
	for k, a := range m {
		rows = append(rows, row{k, *a})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].a.n != rows[j].a.n {
			return rows[i].a.n > rows[j].a.n
		}
		return rows[i].key < rows[j].key
	})
	return rows
}

// maxTopRows is how many rows a table has at most, those with the most
// requests. There are fewer operations than that.
const maxTopRows = 30

func writeTable(b *strings.Builder, title string, rows []row, secs float64, totals map[string]uint64) {
	fmt.Fprintf(b, "%-18s %8s %10s %10s %9s %9s %9s %9s %6s", title,
		"REQ/S", "READ/S", "WRITE/S", "AVG SIZE", "P50 ms", "P99 ms", "MAX ms", "ERR%")
	if totals != nil {
		fmt.Fprintf(b, " %9s", "TOTAL")
	}
	b.WriteString("\n")
	for _, r := range rows[:min(len(rows), maxTopRows)] {
		a := r.a
		if a.complete() {
			sort.Float64s(a.lat)
		}
		avg := 0.0
		if a.n > 0 {
			avg = float64(a.req+a.resp) / float64(a.n)
		}
		fmt.Fprintf(b, "%-18s %8.1f %10s %10s %9s %9s %9s %9.2f %6.1f",
			truncateRight(event.Printable(r.key), 18), float64(a.n)/secs,
			humanBytes(float64(a.resp)/secs), humanBytes(float64(a.req)/secs), humanBytes(avg),
			a.percentile(0.5), a.percentile(0.99), a.max,
			100*float64(a.errs)/float64(max(a.n, 1)))
		if totals != nil {
			fmt.Fprintf(b, " %9d", totals[r.key])
		}
		b.WriteString("\n")
	}
	switch {
	case len(rows) == 0:
		b.WriteString("  (no requests in window)\n")
	case len(rows) > maxTopRows:
		fmt.Fprintf(b, "  and %d more\n", len(rows)-maxTopRows)
	}
}

// quantile returns the q-quantile of sorted values by nearest rank: the
// smallest value that at least the fraction q of all values do not exceed. For
// 1 to 100 that is 50 for 0.5 and 99 for 0.99. It is 0 if there are no values.
func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	// q times n can come out a little above a whole number it should be.
	const rounding = 1e-9
	rank := int(math.Ceil(q*float64(len(sorted)) - rounding))
	return sorted[min(max(rank, 1), len(sorted))-1]
}

// humanBytes formats a byte count with SI units.
func humanBytes(v float64) string {
	units := []string{"B", "kB", "MB", "GB", "TB"}
	i := 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f%s", v, units[i])
	}
	return fmt.Sprintf("%.1f%s", v, units[i])
}

// run redraws the view every second until stop is closed.
func (t *topView) run(out io.Writer, stop <-chan struct{}) {
	last := t.now()
	ticks, stopTicker := t.newTicker()
	defer stopTicker()
	for {
		select {
		case <-stop:
			return
		case <-ticks:
			// The next tick may have come during a redraw that took long,
			// and with both to choose from select takes either.
			select {
			case <-stop:
				return
			default:
			}
			// The tick may be an old one: a terminal that is slow, or was
			// stopped with Ctrl-S, holds up the redraw while requests go on
			// being added. The time they were added in is what counts.
			now := t.now()
			t.closeSlot(now.Sub(last))
			last = now
			// Home the cursor, clear the screen, draw.
			_, err := io.WriteString(out, "\x1b[H\x1b[2J"+t.render(now))
			t.mu.Lock()
			t.outErr = err
			t.mu.Unlock()
		}
	}
}
