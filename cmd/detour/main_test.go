//go:build windows

package main

import "testing"

func TestAppDisplayName(t *testing.T) {
	cases := map[string]string{
		`c:\program files\app\chrome.exe`: "chrome.exe",
		`C:/Tools/curl.exe`:               "curl.exe",
		"chrome.exe":                      "chrome.exe",
		"unknown":                         "unknown",
	}
	for in, want := range cases {
		if got := appDisplayName(in); got != want {
			t.Errorf("appDisplayName(%q) = %q, want %q", in, got, want)
		}
	}
}
