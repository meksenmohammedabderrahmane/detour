//go:build windows

package engine

import (
	"net/netip"
	"testing"
	"time"
)

func TestIsBypassedDefaults(t *testing.T) {
	e := New(nil, DefaultMTU, "clamp")
	e.SetBypass(true, nil)

	bypassed := []netip.Addr{
		netip.MustParseAddr("10.1.2.3"),
		netip.MustParseAddr("172.16.5.4"),
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("169.254.10.10"),
		netip.MustParseAddr("127.0.0.1"),
		netip.AddrFrom4([4]byte{224, 0, 0, 251}),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("fd6e:6d65:7267::1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("ff02::fb"),
	}
	for _, a := range bypassed {
		if !e.isBypassed(a) {
			t.Errorf("%s should bypass capture", a)
		}
	}

	public := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2001:4860:4860::8888"),
	}
	for _, a := range public {
		if e.isBypassed(a) {
			t.Errorf("%s must not bypass capture", a)
		}
	}
	if e.isBypassed(netip.Addr{}) {
		t.Error("invalid address must not bypass")
	}
}

func TestSweepUDPDecisions(t *testing.T) {
	e := New(nil, DefaultMTU, "clamp")
	now := time.Now()
	oldKey := udpKey{PID: 1, Port: 1000}
	newKey := udpKey{PID: 2, Port: 2000}
	e.udpDecisions = map[udpKey]udpDecision{
		oldKey: {lastUsed: now.Add(-udpDecisionIdleTTL - time.Second)},
		newKey: {lastUsed: now},
	}
	e.udpSweptAt = now.Add(-2 * time.Minute)
	e.sweepUDPDecisionsLocked(now)

	if _, ok := e.udpDecisions[oldKey]; ok {
		t.Fatal("idle decision was not evicted")
	}
	if _, ok := e.udpDecisions[newKey]; !ok {
		t.Fatal("fresh decision was evicted")
	}
}

func TestSweepUDPDecisionsHardCap(t *testing.T) {
	e := New(nil, DefaultMTU, "clamp")
	now := time.Now()
	for i := 0; i < udpDecisionMaxItems+100; i++ {
		e.udpDecisions[udpKey{PID: uint32(i + 1), Port: uint16(i % 60000)}] = udpDecision{lastUsed: now}
	}
	e.udpSweptAt = now
	e.sweepUDPDecisionsLocked(now)
	if got := len(e.udpDecisions); got > udpDecisionMaxItems*3/4 {
		t.Fatalf("map still has %d entries after hard-cap sweep", got)
	}
}

func TestBypassDisabledAndExtraCIDRs(t *testing.T) {
	e := New(nil, DefaultMTU, "clamp")

	e.SetBypass(false, nil)
	if e.isBypassed(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("bypass_lan=false must disable RFC1918 defaults")
	}

	e.SetBypass(false, []string{"198.51.100.0/24"})
	if !e.isBypassed(netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("explicit bypass CIDR must be honored")
	}
	if e.isBypassed(netip.MustParseAddr("203.0.113.7")) {
		t.Fatal("prefix boundary leaked")
	}
}
