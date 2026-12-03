//go:build windows

// session.go: single-instance guard, close-to-tray subclass, and window
// helpers shared by the tray and the WebView2 harness.
package main

import (
	"errors"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmClose            = 0x0010
	gwlpWndProc        = ^uintptr(3) // -4
	swHide             = 0
	swRestore          = 9
	singleInstanceName = `Local\DetourUI-SingleInstance`
)

var (
	procCreateMutex      = kernel32.NewProc("CreateMutexW")
	procFindWindow       = user32.NewProc("FindWindowW")
	procGetWindowLongPtr = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtr = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProc   = user32.NewProc("CallWindowProcW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")

	singleMutex windows.Handle
	oldWndProc  uintptr
	subclassCB  uintptr
	closeToTray atomic.Bool
)

func hasArg(want string) bool {
	for _, a := range os.Args {
		if a == want {
			return true
		}
	}
	return false
}

// acquireSingleInstance returns false when another Detour UI already owns the
// per-session mutex. The mutex handle is kept for the process lifetime.
func acquireSingleInstance() bool {
	name, err := windows.UTF16PtrFromString(singleInstanceName)
	if err != nil {
		return true
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			return false
		}
		// A broken mutex must not block the UI; the tray is still usable.
		return true
	}
	singleMutex = h
	return true
}

// focusExistingWindow retries briefly: the first instance may still be
// creating its WebView2 window when the user launches Detour again.
func focusExistingWindow() bool {
	class, _ := windows.UTF16PtrFromString("webview")
	title, _ := windows.UTF16PtrFromString("Detour")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hwnd, _, _ := procFindWindow.Call(
			uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)))
		if hwnd != 0 {
			_, _, _ = procShowWindow.Call(hwnd, swRestore)
			_, _, _ = procSetForegroundWindow.Call(hwnd)
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// rootWindow returns the top-level window that owns the WebView2 controller.
func rootWindow() uintptr {
	if wv == nil {
		return 0
	}
	hwnd, _, _ := procGetAncestor.Call(uintptr(wv.Window()), 2 /* GA_ROOTOWNER */)
	return hwnd
}

// installCloseToTray subclasses the library window so the close button hides
// the UI instead of destroying it. Tray Quit calls DestroyWindow directly,
// which bypasses WM_CLOSE.
func installCloseToTray(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	old, _, _ := procGetWindowLongPtr.Call(hwnd, gwlpWndProc)
	if old == 0 {
		return
	}
	closeToTray.Store(true)
	oldWndProc = old
	subclassCB = windows.NewCallback(closeToTrayProc)
	_, _, _ = procSetWindowLongPtr.Call(hwnd, gwlpWndProc, subclassCB)
}

func closeToTrayProc(hwnd, msg, wp, lp uintptr) uintptr {
	if msg == wmClose && closeToTray.Load() {
		_, _, _ = procShowWindow.Call(hwnd, swHide)
		return 0
	}
	r, _, _ := procCallWindowProc.Call(oldWndProc, hwnd, msg, wp, lp)
	return r
}

func hideWindow() {
	if hwnd := rootWindow(); hwnd != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swHide)
	}
}

func destroyWindow() {
	if hwnd := rootWindow(); hwnd != 0 {
		_, _, _ = procDestroyWindow.Call(hwnd)
	}
}
