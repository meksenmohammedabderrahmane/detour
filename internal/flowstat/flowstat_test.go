package flowstat

import (
	"sync"
	"testing"
)

func TestConcurrentCounting(t *testing.T) {
	r := New()
	const (
		flows = 32
		iters = 1000
		up    = int64(10)
		down  = int64(5)
	)

	handles := make([]*Handle, flows)
	for i := range handles {
		f := &Flow{Proto: "tcp", App: "app.exe", Adapter: "Ethernet"}
		handles[i] = r.Register(f)
	}

	var wg sync.WaitGroup
	for _, h := range handles {
		h := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				h.AddUp(up)
				h.AddDown(down)
				_ = r.Snapshot() // concurrent snapshot must not race counters
			}
		}()
	}
	wg.Wait()
	for _, h := range handles {
		h.Close()
	}

	s := r.Snapshot()
	if want := int64(flows * iters * int(up)); s.Tun.In != want {
		t.Errorf("Tun.In = %d, want %d", s.Tun.In, want)
	}
	if want := int64(flows * iters * int(down)); s.Tun.Out != want {
		t.Errorf("Tun.Out = %d, want %d", s.Tun.Out, want)
	}
	if len(s.Group) != 1 {
		t.Fatalf("groups = %d, want 1", len(s.Group))
	}
	g := s.Group[0]
	if g.Up != s.Tun.In || g.Down != s.Tun.Out {
		t.Errorf("group counters (%d/%d) differ from totals (%d/%d)", g.Up, g.Down, s.Tun.In, s.Tun.Out)
	}
	if g.Flows != 0 {
		t.Errorf("closed flows still counted: %d", g.Flows)
	}
	if len(s.Flows) != 0 {
		t.Errorf("live table still has %d rows", len(s.Flows))
	}
}

func TestCloseIdempotent(t *testing.T) {
	r := New()
	h := r.Register(&Flow{Proto: "udp", App: "game.exe", Adapter: "Wi-Fi"})
	h.AddUp(7)
	h.AddDown(11)
	h.Close()
	h.Close()

	s := r.Snapshot()
	if len(s.Flows) != 0 {
		t.Fatalf("live flows = %d, want 0", len(s.Flows))
	}
	if len(s.Group) != 1 || s.Group[0].Flows != 0 {
		t.Fatalf("group flow count = %+v, want 0", s.Group)
	}
	if s.Group[0].Up != 7 || s.Group[0].Down != 11 {
		t.Fatalf("group bytes = %d/%d, want 7/11", s.Group[0].Up, s.Group[0].Down)
	}
}

func TestDelayRingIsBounded(t *testing.T) {
	r := New()
	n := maxDelaySamples + 500
	for i := 0; i < n; i++ {
		h := r.Register(&Flow{App: "a.exe", Adapter: "Ethernet", DelayMs: int64(i)})
		h.Close()
	}

	r.mu.Lock()
	count, head := r.delayCount, r.delayHead
	r.mu.Unlock()
	if count != maxDelaySamples {
		t.Errorf("delayCount = %d, want %d", count, maxDelaySamples)
	}
	if head != n%maxDelaySamples {
		t.Errorf("delayHead = %d, want %d", head, n%maxDelaySamples)
	}

	s := r.Snapshot()
	if s.Attribution.MedianMs < 500 || s.Attribution.MedianMs > float64(n) {
		t.Errorf("median %v outside the retained ring window", s.Attribution.MedianMs)
	}
}

func TestSnapshotFlowRows(t *testing.T) {
	r := New()
	h := r.Register(&Flow{Proto: "tcp", App: "browser.exe", Adapter: "Ethernet", Rule: "browser.exe"})
	h.AddUp(100)
	h.AddDown(200)

	s := r.Snapshot()
	if len(s.Flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(s.Flows))
	}
	if s.Flows[0].Up != 100 || s.Flows[0].Down != 200 {
		t.Fatalf("flow bytes = %d/%d, want 100/200", s.Flows[0].Up, s.Flows[0].Down)
	}
	h.Close()
}
