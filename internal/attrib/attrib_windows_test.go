//go:build windows

package attrib

import (
	"net/netip"
	"testing"
	"time"
)

func resetUDPCache(t *testing.T) {
	t.Helper()
	udpPortMu.Lock()
	old := udpPortCache
	udpPortCache = map[netip.AddrPort]udpPortCacheEntry{}
	udpPortMu.Unlock()
	t.Cleanup(func() {
		udpPortMu.Lock()
		udpPortCache = old
		udpPortMu.Unlock()
	})
}

func TestUDPCacheKeysIncludeAddress(t *testing.T) {
	resetUDPCache(t)
	a := netip.MustParseAddrPort("10.0.0.1:50000")
	b := netip.MustParseAddrPort("10.0.0.2:50000")
	storeUDPOwner(a, Result{PID: 1234, Exe: `C:\Games\a.exe`, Attributed: true})

	if res, ok := cachedUDPOwner(a); !ok || res.PID != 1234 {
		t.Fatalf("same tuple must hit: ok=%v res=%+v", ok, res)
	}
	if _, ok := cachedUDPOwner(b); ok {
		t.Fatal("same port on another address must not hit")
	}
}

func TestUDPCacheTTL(t *testing.T) {
	resetUDPCache(t)
	local := netip.MustParseAddrPort("10.0.0.1:50001")

	udpPortMu.Lock()
	udpPortCache[local] = udpPortCacheEntry{
		res: Result{PID: 42, Attributed: true},
		at:  time.Now().Add(-udpCacheTTL - time.Second),
	}
	udpPortMu.Unlock()
	if _, ok := cachedUDPOwner(local); ok {
		t.Fatal("entry past TTL must miss")
	}

	udpPortMu.Lock()
	udpPortCache[local] = udpPortCacheEntry{
		res: Result{PID: 0, Attributed: false},
		at:  time.Now().Add(-udpUnattributedTTL - time.Second),
	}
	udpPortMu.Unlock()
	if _, ok := cachedUDPOwner(local); ok {
		t.Fatal("unattributed entry past its shorter TTL must miss")
	}
}

func TestUDPCacheMaxEntriesBound(t *testing.T) {
	resetUDPCache(t)
	for i := 0; i < udpCacheMaxEntries; i++ {
		local := netip.AddrPortFrom(netip.MustParseAddr("10.1.0.1"), uint16(10000+i%50000))
		storeUDPOwner(local, Result{PID: uint32(i + 1), Attributed: true})
	}
	udpPortMu.RLock()
	n := len(udpPortCache)
	udpPortMu.RUnlock()
	if n > udpCacheMaxEntries {
		t.Fatalf("cache grew to %d entries, cap %d", n, udpCacheMaxEntries)
	}
}
