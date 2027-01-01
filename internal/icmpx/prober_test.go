package icmpx

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
)

var here = netip.MustParseAddr("192.0.2.1")

// lab is a prober on a computer that allows only some kinds of socket.
func lab(raw, other bool) (*Prober, func(bool) int) {
	p := New(DefaultOptions())
	var mu sync.Mutex
	tried := map[bool]int{}
	p.send = func(_ context.Context, _ netip.Addr, kind bool) (Result, error) {
		mu.Lock()
		defer mu.Unlock()
		tried[kind]++
		if (kind && !raw) || (!kind && !other) {
			return Result{}, errors.New("socket: operation not permitted")
		}
		return Result{Reachable: true}, nil
	}
	return p, func(kind bool) int { mu.Lock(); defer mu.Unlock(); return tried[kind] }
}

// A container without the capability can still send pings, through the other kind of socket.
func TestWithoutARawSocket(t *testing.T) {
	p, tried := lab(false, true)
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			if res, err := p.Probe(context.Background(), here); err != nil || !res.Reachable {
				t.Errorf("%+v %v", res, err)
			}
		})
	}
	all.Wait()
	if !p.Available() || !p.Checked() {
		t.Error("pings work here, and it says that they do not")
	}
	before := tried(true)
	if _, err := p.Probe(context.Background(), here); err != nil || tried(true) != before {
		t.Errorf("the raw socket is asked for again: %v", err)
	}
}

func TestWithoutAnySocket(t *testing.T) {
	p, tried := lab(false, false)
	for range 3 {
		if _, err := p.Probe(context.Background(), here); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	}
	if p.Available() || !p.Checked() || tried(true) != 1 || tried(false) != 1 {
		t.Errorf("available %v, checked %v, tried %d and %d times", p.Available(), p.Checked(), tried(true), tried(false))
	}
}

// What is wrong with one device or its network says nothing about this computer.
func TestAnOrdinaryErrorIsNotRemembered(t *testing.T) {
	p, _ := lab(true, true)
	ok := p.send
	for _, text := range []string{"network is unreachable", "sendto: operation not permitted"} {
		p.send = func(context.Context, netip.Addr, bool) (Result, error) {
			return Result{}, errors.New(text)
		}
		if _, err := p.Probe(context.Background(), here); err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: got %v", text, err)
		}
	}
	p.send = ok
	if res, err := p.Probe(context.Background(), here); err != nil || !res.Reachable {
		t.Errorf("%+v %v", res, err)
	}
}
