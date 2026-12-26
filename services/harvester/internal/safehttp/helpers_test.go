package safehttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

const (
	host = "api.example.org"
	base = "https://" + host
)

// serve returns a client whose only listed hosts are hosts (default: host) and whose answers come from h.
func serve(t *testing.T, h http.HandlerFunc, hosts ...string) (*safehttp.Client, *safehttptest.Clock) {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{host}
	}
	return safehttptest.New(t, h, hosts...)
}

// counter counts the requests a handler saw.
type counter struct{ n atomic.Int32 }

func (c *counter) hit()     { c.n.Add(1) }
func (c *counter) got() int { return int(c.n.Load()) }

func wantSleeps(t *testing.T, clock *safehttptest.Clock, want ...time.Duration) {
	t.Helper()
	got := clock.Slept()
	if len(got) != len(want) {
		t.Fatalf("paused %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("paused %v, want %v", got, want)
		}
	}
}

func wantStatus(t *testing.T, err error, code int) {
	t.Helper()
	var p *safehttp.StatusError
	if !errors.As(err, &p) {
		t.Fatalf("got %v, want a *StatusError", err)
	}
	if p.Code != code || p.Host != host {
		t.Fatalf("got host %q code %d, want %q %d", p.Host, p.Code, host, code)
	}
	var v safehttp.StatusError
	if !errors.As(err, &v) || v.Code != code {
		t.Fatalf("errors.As to a StatusError value failed for %v", err)
	}
}

// chain lists err and everything it wraps, also through Unwrap() []error.
func chain(err error) []error {
	if err == nil {
		return nil
	}
	out := []error{err}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		out = append(out, chain(u.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			out = append(out, chain(e)...)
		}
	}
	return out
}

// assertClean fails when anything in err, however printed or reached, holds one of the secrets. It prints every error of
// the chain with several verbs and also looks into every field by reflection, unexported ones included, because a
// holder that Unwrap does not show would still be there for %#v or a debugger.
func assertClean(t *testing.T, name string, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", name)
		return
	}
	for i, e := range chain(err) {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			s := fmt.Sprintf(verb, e)
			for _, secret := range secrets {
				if strings.Contains(s, secret) {
					t.Errorf("%s: level %d (%T) printed with %s leaks %q: %s", name, i, e, verb, secret, s)
				}
			}
		}
		for _, secret := range secrets {
			if holds(reflect.ValueOf(e), secret, map[uintptr]bool{}, 0) {
				t.Errorf("%s: level %d (%T) holds %q in a field", name, i, e, secret)
			}
		}
	}
}

func holds(v reflect.Value, secret string, seen map[uintptr]bool, depth int) bool {
	if depth > 12 || !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.String:
		return strings.Contains(v.String(), secret)
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return false
		}
		seen[v.Pointer()] = true
		return holds(v.Elem(), secret, seen, depth+1)
	case reflect.Interface:
		return !v.IsNil() && holds(v.Elem(), secret, seen, depth+1)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if holds(v.Field(i), secret, seen, depth+1) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return strings.Contains(string(v.Bytes()), secret)
		}
		for i := 0; i < v.Len(); i++ {
			if holds(v.Index(i), secret, seen, depth+1) {
				return true
			}
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			if holds(k, secret, seen, depth+1) || holds(v.MapIndex(k), secret, seen, depth+1) {
				return true
			}
		}
	}
	return false
}

// expiring returns a context that reports context.DeadlineExceeded once expire is called. The deadline passes when the
// test says so, and not when a timer does.
func expiring(parent context.Context) (context.Context, func()) {
	inner, cancel := context.WithCancel(parent)
	return deadline{inner}, cancel
}

type deadline struct{ context.Context }

func (d deadline) Err() error {
	if d.Context.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}
