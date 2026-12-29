package terminal

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/http"
)

func topEvent(op http.S3Operation, client string, latency float64, req, resp uint64, isErr bool) *event.S3Event {
	return &event.S3Event{Operation: op, ClientType: client, LatencyMs: latency,
		RequestSize: req, ResponseSize: resp, IsError: isErr}
}

// TestTopViewRender tests window aggregation, rates and percentiles.
func TestTopViewRender(t *testing.T) {
	v := newTopView()
	for i := 1; i <= 100; i++ {
		v.add(topEvent(http.OpGetObjectRange, "boto3", float64(i), 0, 65536, false))
	}
	v.add(topEvent(http.OpHeadObject, "aws", 2, 0, 0, true))
	v.tick() // close the first second

	out := v.render(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	lines := strings.Split(out, "\n")

	assert.Contains(t, lines[0], "101.0 req/s")
	assert.Contains(t, lines[0], "read 6.6MB/s")
	var rangeLine, headLine string
	for _, l := range lines {
		if strings.HasPrefix(l, "GET_OBJECT_RANGE") {
			rangeLine = l
		}
		if strings.HasPrefix(l, "HEAD_OBJECT") {
			headLine = l
		}
	}
	fields := strings.Fields(rangeLine)
	assert.Equal(t, "100.0", fields[1], "req/s")
	assert.Equal(t, "65.5kB", fields[4], "avg size")
	assert.Equal(t, "50.00", fields[5], "p50: nearest rank, the 50th of 100")
	assert.Equal(t, "99.00", fields[6], "p99")
	assert.Equal(t, "100.00", fields[7], "max")
	assert.Equal(t, "100", fields[9], "total")
	assert.Contains(t, headLine, "100.0") // 100% errors
	assert.Contains(t, out, "boto3")
	assert.Contains(t, out, "aws")
}

// TestTopViewExcludesCurrentSlot checks that the partial current second
// does not count until it is closed.
func TestTopViewExcludesCurrentSlot(t *testing.T) {
	v := newTopView()
	v.add(topEvent(http.OpGetObject, "boto3", 1, 0, 10, false))
	assert.Contains(t, v.render(time.Now()), "(no requests in window)")

	// Old slots age out after topWindow ticks.
	for i := 0; i < topWindow+1; i++ {
		v.tick()
	}
	assert.Contains(t, v.render(time.Now()), "(no requests in window)")
}

// TestTopModeWriter checks the writer routes events to the view and
// redraws with a clear-screen sequence.
func TestTopModeWriter(t *testing.T) {
	var buf safeBuffer
	w := NewWriter(&buf, OutputModeTop, 50)
	clock := newFakeClock(w)
	w.WriteHeader()
	w.WriteEvent(topEvent(http.OpPutObject, "awscli", 5, 1024, 0, false))
	assert.Empty(t, buf.String(), "top mode draws only on ticks")

	w.Start()
	clock.tick(time.Second)
	w.Stop()
	assert.Contains(t, buf.String(), "\x1b[H\x1b[2J")
	assert.Contains(t, buf.String(), "PUT_OBJECT")
}

// TestTopViewSteadyRate checks a constant rate reads correctly once the
// window is full.
func TestTopViewSteadyRate(t *testing.T) {
	v := newTopView()
	for s := 0; s < 10; s++ {
		for i := 0; i < 10; i++ {
			v.add(topEvent(http.OpGetObject, "boto3", 1, 0, 1000, false))
		}
		v.tick()
	}
	out := v.render(time.Now())
	assert.Contains(t, out, "(last 5s)   10.0 req/s")
	assert.Contains(t, out, "read 10.0kB/s")
}

// fieldsOf returns the columns of the row for a key.
func fieldsOf(t *testing.T, screen, key string) []string {
	t.Helper()
	for _, line := range strings.Split(screen, "\n") {
		if fields := strings.Fields(line); len(fields) > 7 && fields[0] == key {
			return fields
		}
	}
	t.Fatalf("no row for %s in:\n%s", key, screen)
	return nil
}

func TestQuantile(t *testing.T) {
	values := func(n int) []float64 {
		v := make([]float64, n)
		for i := range v {
			v[i] = float64(i + 1)
		}
		return v
	}
	for _, tc := range []struct {
		n    int
		q    float64
		want float64
	}{
		{0, 0.5, 0}, {1, 0.5, 1}, {1, 0.99, 1}, {2, 0.5, 1}, {2, 0.51, 2}, {3, 0.5, 2}, {4, 0.5, 2},
		{100, 0, 1}, {100, 0.07, 7}, {100, 0.5, 50}, {100, 0.99, 99}, {100, 0.991, 100}, {100, 1, 100},
		{101, 0.99, 100}, {1000, 0.99, 990},
	} {
		assert.Equal(t, tc.want, quantile(values(tc.n), tc.q), "%v of %d", tc.q, tc.n)
	}
	// Whole ranks are whole for every size, whatever 0.99 is in binary.
	many := values(100_000)
	for n := 100; n <= len(many); n += 100 {
		assert.Equal(t, float64(n/100*99), quantile(many[:n], 0.99))
	}
}

// A slow request counts wherever in its second it comes. The view kept the
// first 20000 latencies and showed the maximum and the percentiles of those.
func TestTopViewLateSpike(t *testing.T) {
	v := newTopView()
	for range maxSamplesPerSlot {
		v.add(topEvent(http.OpGetObject, "s3go", 1, 0, 0, false))
	}
	v.tick()
	complete := v.render(time.Now())
	assert.Equal(t, []string{"1.00", "1.00", "1.00"}, fieldsOf(t, complete, "GET_OBJECT")[5:8])
	assert.NotContains(t, complete, "too many for percentiles")

	// The next second has more than that, the slow ones last.
	for range maxSamplesPerSlot {
		v.add(topEvent(http.OpGetObject, "s3go", 1, 0, 0, false))
	}
	for range 1000 {
		v.add(topEvent(http.OpGetObject, "s3go", 9001, 0, 0, true))
	}
	for range 100 {
		v.add(topEvent(http.OpPutObject, "awscli", 7, 0, 0, false))
	}
	v.tick()
	v.add(topEvent(http.OpGetObject, "s3go", 99999, 0, 0, false)) // the second in progress
	screen := v.render(time.Now())
	for _, key := range []string{"GET_OBJECT", "s3go"} {
		row := fieldsOf(t, screen, key)
		assert.Equal(t, []string{"-", "-", "9001.00"}, row[5:8], "percentiles are not known, the maximum is")
		assert.Equal(t, "20500.0", row[1], "every request of both seconds is counted")
	}
	assert.Equal(t, []string{"7.00", "7.00", "7.00"}, fieldsOf(t, screen, "PUT_OBJECT")[5:8], "others are not affected")
	assert.Contains(t, screen, "more than 20000 requests from one redraw to the next, too many for percentiles")

	// Five completed seconds later both are out of the window.
	for range topWindow {
		assert.NotContains(t, v.render(time.Now()), "no requests")
		v.tick()
	}
	assert.Equal(t, "99999.00", fieldsOf(t, v.render(time.Now()), "GET_OBJECT")[7])
	v.tick()
	assert.Contains(t, v.render(time.Now()), "(no requests in window)")
}

// A redraw that is held up makes a second longer. Rates are by the time that
// went by.
func TestTopViewDelayedRedraw(t *testing.T) {
	v := newTopView()
	for range 60 {
		v.add(topEvent(http.OpGetObject, "s3go", 1, 0, 1000, false))
	}
	v.closeSlot(3 * time.Second)
	assert.Contains(t, v.render(time.Now()), "(last 3s)   20.0 req/s   read 20.0kB/s")
	v.tick() // an empty second counts as one
	assert.Contains(t, v.render(time.Now()), "(last 4s)   15.0 req/s   read 15.0kB/s")
}

// blockedOnce is a terminal that does not take the first redraw until it is
// released.
type blockedOnce struct {
	safeBuffer
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockedOnce) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.release })
	return b.safeBuffer.Write(p)
}

func TestTopViewMeasuresTheDelay(t *testing.T) {
	out := &blockedOnce{entered: make(chan struct{}), release: make(chan struct{})}
	w := NewWriter(out, OutputModeTop, 50)
	clock := newFakeClock(w)
	w.Start()
	clock.tick(time.Second)
	<-out.entered
	for range 100 {
		w.WriteEvent(topEvent(http.OpGetObject, "s3go", 1, 0, 0, false))
	}
	clock.advance(3 * time.Second) // while the terminal holds up the first screen
	close(out.release)
	clock.tick(time.Second)
	w.Stop()
	screens := strings.Split(out.String(), "s3slower top")
	assert.Len(t, screens, 3)
	assert.Contains(t, screens[2], "(last 5s)   20.0 req/s", "100 requests in the 5 seconds since the start")
}

// Stop waits for a draw that is under way, and nothing is drawn after it.
func TestStopWaitsForASlowRedraw(t *testing.T) {
	out := &blockedOnce{entered: make(chan struct{}), release: make(chan struct{})}
	w := NewWriter(out, OutputModeTop, 0)
	clock := newFakeClock(w)
	w.Start()
	clock.tick(time.Second)
	<-out.entered

	stopped := make(chan struct{})
	go func() { w.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned during a redraw")
	case <-time.After(20 * time.Millisecond):
	}
	close(out.release)
	<-stopped
	assert.Equal(t, 1, strings.Count(out.String(), "s3slower top"))
	select {
	case clock.ticks <- time.Time{}:
		t.Fatal("the view is still waiting to be drawn")
	default:
	}
}

// fakeClock is the time of a writer's top view, which moves when it is told.
type fakeClock struct {
	mu      sync.Mutex
	time    time.Time
	ticks   chan time.Time
	started chan struct{} // closed when the view waits for its first tick
	begun   chan struct{} // gets one for each redraw that begins
}

func newFakeClock(w *Writer) *fakeClock {
	c := &fakeClock{time: time.Unix(1_800_000_000, 0), ticks: make(chan time.Time), started: make(chan struct{}), begun: make(chan struct{}, 10)}
	w.top.now = func() time.Time {
		select {
		case <-c.started: // it asks once before that
			c.begun <- struct{}{}
		default:
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.time
	}
	w.top.newTicker = func() (<-chan time.Time, func()) {
		close(c.started)
		return c.ticks, func() {}
	}
	return c
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.time = c.time.Add(d)
}

// tick has the view drawn after d. It returns when the redraw has begun.
func (c *fakeClock) tick(d time.Duration) {
	<-c.started
	c.advance(d)
	c.ticks <- time.Time{}
	<-c.begun
}

func TestHumanBytes(t *testing.T) {
	assert.Equal(t, "999B", humanBytes(999))
	assert.Equal(t, "1.0kB", humanBytes(1000))
	assert.Equal(t, "8.4MB", humanBytes(8388608))
}

// safeBuffer is a bytes.Buffer safe for the redraw goroutine and the test.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// A terminal that takes nothing, such as one stopped with Ctrl-S, does not
// keep s3slower from ending.
func TestStopGivesUpOnAStuckTerminal(t *testing.T) {
	out := &blockedOnce{entered: make(chan struct{}), release: make(chan struct{})}
	w := NewWriter(out, OutputModeTop, 0)
	w.stopWait = 10 * time.Millisecond
	clock := newFakeClock(w)
	w.Start()
	clock.tick(time.Second)
	<-out.entered
	w.Stop()
	w.Stop()
	close(out.release)
}

// A tick that is waiting when the view is stopped is not drawn. Which of the two
// select takes is random, so it is asked often.
func TestStoppedViewIsNotDrawn(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	ticks := make(chan time.Time, 1)
	for range 100 {
		v := newTopView()
		v.newTicker = func() (<-chan time.Time, func()) { return ticks, func() {} }
		select {
		case ticks <- time.Time{}:
		default:
		}
		var out safeBuffer
		v.run(&out, stop)
		require.Empty(t, out.String())
	}
}

// A redraw that Stop has given up on is still under way. There is no second one
// beside it or after it.
func TestNoRedrawAfterAStuckOne(t *testing.T) {
	out := &blockedOnce{entered: make(chan struct{}), release: make(chan struct{})}
	w := NewWriter(out, OutputModeTop, 0)
	w.stopWait = time.Millisecond
	ticks := make(chan time.Time, 1)
	var started atomic.Int32
	w.top.newTicker = func() (<-chan time.Time, func()) { started.Add(1); return ticks, func() {} }
	w.Start()
	ticks <- time.Time{}
	<-out.entered
	done := w.topDone
	ticks <- time.Time{}
	w.Stop()
	w.Start()
	close(out.release)
	<-done
	assert.Equal(t, 1, strings.Count(out.String(), "s3slower top"))
	assert.Equal(t, int32(1), started.Load())
}

// More than fits in the samples of one redraw, but not of one second.
func TestTopViewNoteAfterADelay(t *testing.T) {
	v := newTopView()
	for range maxSamplesPerSlot + 1000 {
		require.NoError(t, v.add(topEvent(http.OpGetObject, "s3go", 1, 0, 0, false)))
	}
	v.closeSlot(30 * time.Second)
	screen := v.render(time.Now())
	assert.Contains(t, screen, "- : more than 20000 requests from one redraw to the next")
	assert.NotContains(t, screen, "in a second")
}

// Clients are process names, of which there can be any number. A screen that
// is longer than the terminal shows only its end.
func TestTopShowsTheBusiestClients(t *testing.T) {
	v := newTopView()
	for i := range 1000 {
		v.add(topEvent(http.OpGetObject, "client"+strconv.Itoa(i), 1, 0, 10, false))
	}
	v.add(topEvent(http.OpGetObject, "client777", 1, 0, 10, false))
	v.tick()
	out := v.render(time.Now())
	assert.Equal(t, maxTopRows, strings.Count(out, "\nclient"))
	assert.Regexp(t, `ERR%\nclient777 `, out, "it has the most requests")
	assert.Contains(t, out, fmt.Sprintf("\n  and %d more\n", 1000-maxTopRows))
}
