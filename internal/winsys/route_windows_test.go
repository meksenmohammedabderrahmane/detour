//go:build windows

package winsys

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func rawV4(a, b, c, d byte) windows.RawSockaddrInet {
	return windows.RawSockaddrInet{
		Family: windows.AF_INET,
		Data: [6]uint32{
			uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24,
		},
	}
}

func rawV6(addr [16]byte) windows.RawSockaddrInet {
	var sa windows.RawSockaddrInet
	sa.Family = windows.AF_INET6
	sa.Data[0] = 0x11223344 // sin6_flowinfo must not be read as address data
	for i := 0; i < 4; i++ {
		sa.Data[i+1] = uint32(addr[i*4]) | uint32(addr[i*4+1])<<8 |
			uint32(addr[i*4+2])<<16 | uint32(addr[i*4+3])<<24
	}
	return sa
}

func TestNetipFromRawV4(t *testing.T) {
	got, err := NetipFromRaw(rawV4(192, 168, 1, 20))
	if err != nil {
		t.Fatalf("NetipFromRaw: %v", err)
	}
	if want := netip.MustParseAddr("192.168.1.20"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestNetipFromRawV6(t *testing.T) {
	addr := netip.MustParseAddr("2001:db8::1")
	got, err := NetipFromRaw(rawV6(addr.As16()))
	if err != nil {
		t.Fatalf("NetipFromRaw: %v", err)
	}
	if got != addr {
		t.Fatalf("got %s, want %s", got, addr)
	}
}

func TestNetipFromRawUnknownFamily(t *testing.T) {
	if _, err := NetipFromRaw(windows.RawSockaddrInet{Family: 999}); err == nil {
		t.Fatal("expected error for unsupported family")
	}
}

func TestIsCaptureRoute(t *testing.T) {
	cases := []struct {
		name   string
		sa     windows.RawSockaddrInet
		bits   uint8
		expect bool
	}{
		{"v4 split low", rawV4(0, 0, 0, 0), 1, true},
		{"v4 split high", rawV4(128, 0, 0, 0), 1, true},
		{"v4 lan", rawV4(10, 0, 0, 0), 8, false},
		{"v6 split low", rawV6(netip.MustParseAddr("::").As16()), 1, true},
		{"v6 split high", rawV6(netip.MustParseAddr("8000::").As16()), 1, true},
		{"v6 global", rawV6(netip.MustParseAddr("2001:db8::").As16()), 32, false},
	}
	for _, tc := range cases {
		row := windows.MibIpForwardRow2{
			DestinationPrefix: windows.IpAddressPrefix{
				Prefix:       tc.sa,
				PrefixLength: tc.bits,
			},
		}
		if got := isCaptureRoute(row); got != tc.expect {
			t.Errorf("%s: isCaptureRoute=%v, want %v", tc.name, got, tc.expect)
		}
	}
}

func TestIPv6Enabled(t *testing.T) {
	cases := map[string]bool{
		"off":   false,
		" OFF ": false,
		"clamp": true,
		"relay": true,
		"":      true,
	}
	for mode, want := range cases {
		if got := ipv6Enabled(mode); got != want {
			t.Errorf("ipv6Enabled(%q) = %v, want %v", mode, got, want)
		}
	}
}

func TestV4Mask(t *testing.T) {
	cases := map[int]string{
		0:  "0.0.0.0",
		1:  "128.0.0.0",
		8:  "255.0.0.0",
		24: "255.255.255.0",
		32: "255.255.255.255",
	}
	for bits, want := range cases {
		if got := v4Mask(bits); got != want {
			t.Errorf("v4Mask(%d) = %q, want %q", bits, got, want)
		}
	}
}
