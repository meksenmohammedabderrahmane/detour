//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestAppIconDataURL(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		t.Skip("SystemRoot not set")
	}
	exe := filepath.Join(root, "System32", "notepad.exe")
	if _, err := os.Stat(exe); err != nil {
		t.Skipf("notepad.exe not available: %v", err)
	}

	url := appIconDataURL(exe)
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(url, prefix) {
		t.Fatalf("icon is not a PNG data URL (len=%d)", len(url))
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(url, prefix))
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	if b := img.Bounds(); b.Dx() < 16 || b.Dy() < 16 {
		t.Fatalf("icon too small: %v", b)
	}

	// Cache hit must return the exact same string.
	if again := appIconDataURL(exe); again != url {
		t.Fatal("icon cache did not return the cached data URL")
	}
}

func TestAppIconMonogramFallback(t *testing.T) {
	if got := appIconDataURL(`Z:\does-not-exist\detour-nope.exe`); got != "" {
		t.Fatalf("missing executable should fall back, got %d bytes", len(got))
	}
}

func TestSingleInstanceMutex(t *testing.T) {
	if !acquireSingleInstance() {
		t.Fatal("first acquire failed")
	}
	if singleMutex != 0 {
		defer windows.CloseHandle(singleMutex)
	}
	if acquireSingleInstance() {
		t.Fatal("second acquire succeeded; single-instance guard is broken")
	}
}

func TestOpenFileNameLayout(t *testing.T) {
	// OPENFILENAMEW is 152 bytes on 64-bit Windows (Vista+ layout).
	if got := unsafe.Sizeof(openFileNameW{}); got != 152 {
		t.Fatalf("openFileNameW size = %d, want 152", got)
	}
}

func TestUTF16Z(t *testing.T) {
	got := utf16z("exe")
	if len(got) != 4 || got[0] != 'e' || got[1] != 'x' || got[2] != 'e' || got[3] != 0 {
		t.Fatalf("utf16z = %#v", got)
	}
}
