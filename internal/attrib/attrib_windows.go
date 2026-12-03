//go:build windows

// Package attrib maps a flow's (proto, local, remote) tuple to the PID+exe
// that owns it, retrying briefly to cover the race between a connection's
// first packet and the kernel's socket table visibility.
package attrib

import (
	"net/netip"
	"sync"
	"time"

	"detour/internal/winsys"
)

const (
	// maxWait bounds the attribution retry loop. WHY 250ms: the socket
	// becomes visible within a few milliseconds on real machines; 250ms is
	// the long tail. Past that we classify as "unknown" and (importantly for
	// honesty) the status UI reports the flow as unknown instead of guessing.
	maxWait = 250 * time.Millisecond
	// step: small sleeps between table re-reads (~10 attempts).
	step = 20 * time.Millisecond
)

// Result is what the flow's attribution produced.
type Result struct {
	PID        uint32
	Exe        string // full image path ("" when unresolvable)
	Attributed bool
	Delay      time.Duration // 0 → first read hit
}

// Self PID is excluded: the engine's own sockets must never be attributed
// (they would otherwise appear as apps pinned to adapters they already are
// on, which hides routing-loop bugs instead of surfacing them).
var selfPID = uint32(0)

func SetSelf(pid uint32) { selfPID = pid }

const (
	// WHY a short TTL keyed by the full local tuple: a bare port mapped to a
	// stale PID for 60s, so a recycled ephemeral port could send another app's
	// datagrams through the wrong adapter. Five seconds bounds that window and
	// the validation below re-checks ownership after the first second.
	udpCacheTTL           = 5 * time.Second
	udpUnattributedTTL    = 2 * time.Second
	udpCacheValidateAfter = 1 * time.Second
	udpCacheMaxEntries    = 4096
)

type udpPortCacheEntry struct {
	res Result
	at  time.Time
}

var (
	udpPortMu    sync.RWMutex
	udpPortCache = map[netip.AddrPort]udpPortCacheEntry{}
)

// Owner returns the owning process for the given 5-tuple, or unknown.
func Owner(proto string, local, remote netip.AddrPort) Result {
	if proto == "udp" {
		if res, ok := cachedUDPOwner(local); ok {
			return res
		}
	}

	deadline := time.Now().Add(maxWait)
	start := time.Now()
	for {
		var r Result
		switch proto {
		case "tcp":
			r = ownerTCP(local, remote)
		case "udp":
			r = ownerUDP(local)
		}
		if r.Attributed {
			r.Delay = time.Since(start)
			if proto == "udp" {
				storeUDPOwner(local, r)
			}
			return r
		}
		if time.Now().After(deadline) {
			r.Delay = maxWait
			if proto == "udp" {
				// Cache unattributed briefly so a burst does not pay 250ms per
				// datagram, but retry attribution soon instead of pinning the
				// flow to "unknown" for a minute.
				storeUDPOwner(local, r)
			}
			return r
		}
		time.Sleep(step)
	}
}

// cachedUDPOwner returns a cache hit only while the recorded owner still owns
// a socket for that local tuple. Validation costs one IP Helper read per
// second per active UDP flow, far cheaper than a 250ms attribution retry.
func cachedUDPOwner(local netip.AddrPort) (Result, bool) {
	now := time.Now()
	udpPortMu.RLock()
	entry, ok := udpPortCache[local]
	udpPortMu.RUnlock()
	if !ok {
		return Result{}, false
	}
	age := now.Sub(entry.at)
	if entry.res.PID == 0 {
		// Unattributed flows keep the short negative cache, then retry.
		if age < udpUnattributedTTL {
			return entry.res, true
		}
		udpPortMu.Lock()
		delete(udpPortCache, local)
		udpPortMu.Unlock()
		return Result{}, false
	}
	if age >= udpCacheTTL {
		udpPortMu.Lock()
		delete(udpPortCache, local)
		udpPortMu.Unlock()
		return Result{}, false
	}
	if age < udpCacheValidateAfter {
		return entry.res, true
	}
	if entry.res.PID != 0 && udpOwnerStillMatches(entry.res.PID, local) {
		entry.at = now
		udpPortMu.Lock()
		udpPortCache[local] = entry
		udpPortMu.Unlock()
		return entry.res, true
	}
	udpPortMu.Lock()
	delete(udpPortCache, local)
	udpPortMu.Unlock()
	return Result{}, false
}

func storeUDPOwner(local netip.AddrPort, res Result) {
	now := time.Now()
	udpPortMu.Lock()
	defer udpPortMu.Unlock()
	if len(udpPortCache) >= udpCacheMaxEntries {
		for k, e := range udpPortCache {
			if now.Sub(e.at) >= udpCacheTTL {
				delete(udpPortCache, k)
			}
		}
		if len(udpPortCache) >= udpCacheMaxEntries {
			udpPortCache = map[netip.AddrPort]udpPortCacheEntry{}
		}
	}
	udpPortCache[local] = udpPortCacheEntry{res: res, at: now}
}

func udpOwnerStillMatches(pid uint32, local netip.AddrPort) bool {
	rows, err := winsys.UDPSnapshot()
	if err != nil {
		// Transient table failure: keep the existing decision rather than
		// introducing a 250ms stall into an active real-time flow.
		return true
	}
	for _, row := range rows {
		if row.PID == pid && row.Local.Port() == local.Port() &&
			(row.Local.Addr().IsUnspecified() || row.Local == local) {
			return true
		}
	}
	return false
}

func ownerTCP(local, remote netip.AddrPort) Result {
	rows, err := winsys.TCPSnapshot()
	if err != nil {
		return Result{}
	}
	for _, row := range rows {
		// HOW we match: state is irrelevant here (a SYN_SENT row already
		// carries the owner PID  -  the common case; the retry loop covers
		// tables sampled in the instant before row insertion).
		if row.PID == selfPID {
			continue
		}
		if row.Local == local && (remote.Port() == 0 || row.Remote == remote) {
			path, _ := winsys.ExePath(row.PID)
			return Result{PID: row.PID, Exe: path, Attributed: true}
		}
	}
	return Result{}
}

func ownerUDP(local netip.AddrPort) Result {
	rows, err := winsys.UDPSnapshot()
	if err != nil {
		return Result{}
	}
	// PASS 1: exact local tuple. PASS 2 (WHY): UDP sockets are commonly bound
	// to the wildcard address (0.0.0.0) in the kernel table even when their
	// packets leave via an adapter IP, so a port-only match is the honest
	// fallback; it can only widen the match to sockets of the same ephemeral
	// port, which is effectively unique.
	for _, row := range rows {
		if row.PID == selfPID {
			continue
		}
		if row.Local == local {
			path, _ := winsys.ExePath(row.PID)
			return Result{PID: row.PID, Exe: path, Attributed: true}
		}
	}
	for _, row := range rows {
		if row.PID == selfPID {
			continue
		}
		if row.Local.Port() == local.Port() {
			path, _ := winsys.ExePath(row.PID)
			return Result{PID: row.PID, Exe: path, Attributed: true}
		}
	}
	return Result{}
}
