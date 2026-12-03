//go:build windows

package winsys

import (
	"os"
	"strings"
	"testing"
	"time"
)

func withDosMap(t *testing.T, m map[string]string) {
	t.Helper()
	dosMapMu.Lock()
	oldMap, oldAt := dosMap, dosMapAt
	dosMap = m
	dosMapAt = time.Now()
	dosMapMu.Unlock()
	t.Cleanup(func() {
		dosMapMu.Lock()
		dosMap, dosMapAt = oldMap, oldAt
		dosMapMu.Unlock()
	})
}

func TestNtToDosPathVolumeBoundary(t *testing.T) {
	withDosMap(t, map[string]string{
		`\device\harddiskvolume1`: "C:",
	})

	cases := []struct {
		in, want string
	}{
		{`\Device\HarddiskVolume1\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe`},
		{`\Device\HarddiskVolume1`, `C:`},
		{`\device\harddiskvolume10\Windows\cmd.exe`, `\device\harddiskvolume10\Windows\cmd.exe`},
		{`\Device\HarddiskVolume12\Games\app.exe`, `\Device\HarddiskVolume12\Games\app.exe`},
		{`\Device\HarddiskVolume2\Games\app.exe`, `\Device\HarddiskVolume2\Games\app.exe`},
	}
	for _, tc := range cases {
		if got := ntToDosPath(tc.in); got != tc.want {
			t.Errorf("ntToDosPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNtToDosPathCaseInsensitive(t *testing.T) {
	withDosMap(t, map[string]string{
		`\device\harddiskvolume3`: "D:",
	})
	if got := ntToDosPath(`\DEVICE\HARDDISKVOLUME3\Tools\x.exe`); got != `D:\Tools\x.exe` {
		t.Fatalf("got %q", got)
	}
}

func TestExePathHandleLessAndDos(t *testing.T) {
	pid := uint32(os.Getpid())
	path, ok := ExePath(pid)
	if !ok || path == "" {
		t.Fatalf("ExePath(%d) failed: ok=%v, path=%q", pid, ok, path)
	}
	t.Logf("ExePath(%d) = %q", pid, path)
	if !strings.HasPrefix(path, "C:\\") {
		t.Errorf("expected C:\\ prefix, got %q", path)
	}
	if !strings.Contains(strings.ToLower(path), "winsys.test.exe") {
		t.Errorf("expected path containing winsys.test.exe, got %q", path)
	}
}
