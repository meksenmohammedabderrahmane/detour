//go:build windows

// dialogs.go: native Win32 file picker for the exception editor.
package main

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ofnExplorer        = 0x00080000
	ofnFileMustExist   = 0x00001000
	ofnPathMustExist   = 0x00000800
	ofnNoChangeDir     = 0x00000008
	ofnDontAddToRecent = 0x02000000
)

// openFileNameW mirrors OPENFILENAMEW (Vista+ layout). The explicit padding
// in the C struct is produced by Go's natural alignment on amd64.
type openFileNameW struct {
	StructSize      uint32
	Owner           uintptr
	Instance        uintptr
	Filter          *uint16
	CustomFilter    *uint16
	MaxCustomFilter uint32
	FilterIndex     uint32
	File            *uint16
	MaxFile         uint32
	FileTitle       *uint16
	MaxFileTitle    uint32
	InitialDir      *uint16
	Title           *uint16
	Flags           uint32
	FileOffset      uint16
	FileExtension   uint16
	DefExt          *uint16
	CustData        uintptr
	Hook            uintptr
	TemplateName    *uint16
	Reserved        unsafe.Pointer
	Reserved2       uint32
	FlagsEx         uint32
}

var comdlg32 = windows.NewLazySystemDLL("comdlg32.dll")
var procGetOpenFileNameW = comdlg32.NewProc("GetOpenFileNameW")

// browseExe opens the system picker and returns the selected path.
func browseExe() (string, bool) {
	buf := make([]uint16, 32768)

	filter := utf16z("Executables (*.exe)")
	filter = append(filter, utf16z("*.exe")...)
	filter = append(filter, utf16z("All files (*.*)")...)
	filter = append(filter, utf16z("*.*")...)
	filter = append(filter, 0, 0) // double NUL terminates the filter block

	title := utf16z("Choose an application for Detour")
	defExt := utf16z("exe")
	ofn := openFileNameW{
		StructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
		Owner:       rootWindow(),
		Filter:      &filter[0],
		FilterIndex: 1,
		File:        &buf[0],
		MaxFile:     uint32(len(buf)),
		Title:       &title[0],
		DefExt:      &defExt[0],
		Flags:       ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnDontAddToRecent,
	}
	r, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return "", false
	}
	path := strings.TrimSpace(windows.UTF16ToString(buf))
	if path == "" {
		return "", false
	}
	return path, true
}

func utf16z(s string) []uint16 {
	p, err := windows.UTF16FromString(s)
	if err != nil {
		return []uint16{0}
	}
	return p
}
