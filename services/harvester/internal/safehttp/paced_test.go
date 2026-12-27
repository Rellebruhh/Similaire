package safehttp_test

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// failTwice answers 503 twice, with the Retry-After header when retryAfter is not empty, and then 200.
func failTwice(retryAfter string, n *counter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		if n.got() <= 2 {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}
}

func TestGetPacedWaitsAtLeastMinWaitBetweenTries(t *testing.T) {
	cases := []struct {
		name       string
		retryAfter string
		minWait    time.Duration
		want       []time.Duration
	}{
		{"no Retry-After: the pause of the client is raised", "", time.Minute, []time.Duration{time.Minute, time.Minute}},
		{"a short Retry-After is raised too", "2", time.Minute, []time.Duration{time.Minute, time.Minute}},
		{"a Retry-After above it is capped at a minute, as in Get", "90", time.Minute, []time.Duration{time.Minute, time.Minute}}, // capped at a minute like Get
		{"a minimum above the cap of Get is kept", "", 2 * time.Minute, []time.Duration{2 * time.Minute, 2 * time.Minute}},
		{"no minimum is Get: 1 s then 4 s", "", 0, []time.Duration{time.Second, 4 * time.Second}},
		{"a minimum below the pause changes nothing", "", 500 * time.Millisecond, []time.Duration{time.Second, 4 * time.Second}},
		{"a Retry-After below the minimum, no minimum", "2", 0, []time.Duration{2 * time.Second, 2 * time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var n counter
			c, clock := serve(t, failTwice(tc.retryAfter, &n))
			reply, err := c.GetPaced(t.Context(), base+"/x", nil, 100, tc.minWait)
			if err != nil || string(reply.Body) != "ok" {
				t.Fatalf("got %v, %v", reply, err)
			}
			wantSleeps(t, clock, tc.want...)
			if n.got() != 3 {
				t.Errorf("%d requests, want 3", n.got())
			}
		})
	}
}

func TestGetPacedStillGivesUpAfterThreeTries(t *testing.T) {
	var n counter
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		http.Error(w, "busy", http.StatusBadGateway)
	})
	_, err := c.GetPaced(t.Context(), base+"/x", nil, 100, time.Minute)
	wantStatus(t, err, 502)
	if n.got() != 3 {
		t.Errorf("%d tries, want 3", n.got())
	}
	wantSleeps(t, clock, time.Minute, time.Minute)
}

func TestGetPacedWithAnErrorThatIsFinalDoesNotWait(t *testing.T) {
	c, clock := serve(t, http.NotFound)
	if _, err := c.GetPaced(t.Context(), base+"/x", nil, 100, time.Minute); err == nil {
		t.Fatal("a 404 is an error")
	}
	wantSleeps(t, clock)
}

func TestGetPacedStopsWhenTheContextEndsInTheWait(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var n counter
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		cancel()
		http.Error(w, "busy", http.StatusServiceUnavailable)
	})
	if _, err := c.GetPaced(ctx, base+"/x", nil, 100, time.Minute); err == nil || n.got() != 1 {
		t.Errorf("got %v after %d requests", err, n.got())
	}
}
