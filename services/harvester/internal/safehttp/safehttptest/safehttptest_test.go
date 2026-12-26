package safehttptest_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

var start = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

func TestClockStartsAtChristmasAndMovesOnlyWhenTheClientSleeps(t *testing.T) {
	c, clock := safehttptest.New(t, http.NotFoundHandler(), "api.example.org")
	if !clock.Now().Equal(start) || !c.Now().Equal(start) {
		t.Fatalf("clock starts at %v, client sees %v", clock.Now(), c.Now())
	}
	time.Sleep(5 * time.Millisecond)
	if !clock.Now().Equal(start) {
		t.Error("the clock moved by itself")
	}
	if err := c.Sleep(t.Context(), 90*time.Minute); err != nil {
		t.Fatal(err)
	}
	if want := start.Add(90 * time.Minute); !clock.Now().Equal(want) || !c.Now().Equal(want) {
		t.Errorf("after a sleep of 90 minutes the clock says %v", clock.Now())
	}
	clock.Set(start.AddDate(0, 0, 30))
	if !c.Now().Equal(start.AddDate(0, 0, 30)) {
		t.Errorf("Set did not reach the client: %v", c.Now())
	}
	if got := clock.Slept(); len(got) != 1 || got[0] != 90*time.Minute {
		t.Errorf("Slept %v", got)
	}
}

func TestSleepDoesNotReallyWaitAndStopsForACancelledContext(t *testing.T) {
	c, clock := safehttptest.New(t, http.NotFoundHandler(), "api.example.org")
	begin := time.Now()
	if err := c.Sleep(t.Context(), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if time.Since(begin) > time.Second {
		t.Error("a sleep of a day took real time")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if got := clock.Slept(); len(got) != 1 {
		t.Errorf("a cancelled sleep must not count: %v", got)
	}
	if !clock.Now().Equal(start.Add(24 * time.Hour)) {
		t.Errorf("a cancelled sleep moved the clock: %v", clock.Now())
	}
}

func TestSleptIsACopy(t *testing.T) {
	c, clock := safehttptest.New(t, http.NotFoundHandler(), "api.example.org")
	_ = c.Sleep(t.Context(), time.Second)
	got := clock.Slept()
	got[0] = time.Hour
	if clock.Slept()[0] != time.Second {
		t.Error("the caller changed the record of the clock")
	}
}

func TestClockIsSafeForManyGoroutines(t *testing.T) {
	c, clock := safehttptest.New(t, http.NotFoundHandler(), "api.example.org")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = c.Sleep(t.Context(), time.Second)
				_ = clock.Now()
				_ = c.Now()
				_ = clock.Slept()
				clock.Set(clock.Now())
			}
		}()
	}
	wg.Wait()
	if n := len(clock.Slept()); n != 1000 {
		t.Errorf("%d pauses, want 1000", n)
	}
}

func TestHandlerAnswersForTheListedHostsAndNothingElse(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	c, _ := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		io.WriteString(w, "from the handler for "+r.Host)
	}), "hole.cert.pl", "formulae.brew.sh")
	for _, h := range []string{"hole.cert.pl", "formulae.brew.sh"} {
		reply, err := c.Get(t.Context(), "https://"+h+"/x", nil, 100)
		if err != nil || string(reply.Body) != "from the handler for "+h {
			t.Fatalf("%s: %v, %v", h, reply, err)
		}
	}
	for _, u := range []string{"https://evil.example/", "http://hole.cert.pl/", "https://hole.cert.pl:8443/", "https://sub.hole.cert.pl/"} {
		if _, err := c.Get(t.Context(), u, nil, 100); err == nil {
			t.Errorf("%s was allowed", u)
		}
	}
	if len(hosts) != 2 {
		t.Errorf("the handler saw %v", hosts)
	}
}

func TestRealClientCodeRunsAboveTheConnection(t *testing.T) {
	var n int
	var mu sync.Mutex
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}), "api.example.org")
	_, err := c.Get(t.Context(), "https://api.example.org/", nil, 10)
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.Code != 502 || n != 3 {
		t.Fatalf("%v after %d tries", err, n)
	}
	if got := clock.Slept(); len(got) != 2 || got[0] != time.Second || got[1] != 4*time.Second {
		t.Errorf("pauses %v", got)
	}
	if !clock.Now().Equal(start.Add(5 * time.Second)) {
		t.Errorf("the clock says %v after 5 seconds of pauses", clock.Now())
	}
}

func TestRetryAfterDatesUseTheFakeClock(t *testing.T) {
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", start.Add(17*time.Second).Format(http.TimeFormat))
		w.WriteHeader(http.StatusTooManyRequests)
	}), "api.example.org")
	_, _ = c.Get(t.Context(), "https://api.example.org/", nil, 10)
	if got := clock.Slept(); len(got) != 2 || got[0] != 17*time.Second || got[1] != 0 {
		t.Errorf("pauses %v: the second date is already past on the fake clock", got)
	}
}
