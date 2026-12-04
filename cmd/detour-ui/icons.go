//go:build windows

// icons.go: extract an .exe icon with Win32, convert it to PNG, and cache the
// data URL for the WebView2 UI. Falls back to the JS monogram on any failure.
package main

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32           = windows.NewLazySystemDLL("shell32.dll")
	gdi32             = windows.NewLazySystemDLL("gdi32.dll")
	procExtractIconEx = shell32.NewProc("ExtractIconExW")
	procGetDC         = user32.NewProc("GetDC")
	procReleaseDC     = user32.NewProc("ReleaseDC")
	procGetIconInfo   = user32.NewProc("GetIconInfo")
	procDestroyIcon   = user32.NewProc("DestroyIcon")
	procGetDIBits     = gdi32.NewProc("GetDIBits")
	procGetObjectW    = gdi32.NewProc("GetObjectW")
	procDeleteObject  = gdi32.NewProc("DeleteObject")
)

type bitmap struct {
	Type       int32
	Width      int32
	Height     int32
	WidthBytes int32
	Planes     uint16
	BitsPixel  uint16
	Bits       uintptr
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [2]uint32
}

type iconInfo struct {
	Icon     int32
	XHotspot uint32
	YHotspot uint32
	Mask     windows.Handle
	Color    windows.Handle
}

const (
	iconCacheTTL = 15 * time.Minute
	iconCacheMax = 512
)

type iconCacheEntry struct {
	dataURL string
	at      time.Time
}

var (
	iconMu    sync.Mutex
	iconCache = map[string]iconCacheEntry{}
)

// appIconDataURL returns a cached PNG data URL for path, or "".
func appIconDataURL(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	key := strings.ToLower(path)

	iconMu.Lock()
	if e, ok := iconCache[key]; ok {
		if time.Since(e.at) < iconCacheTTL {
			iconMu.Unlock()
			return e.dataURL
		}
		delete(iconCache, key)
	}
	iconMu.Unlock()

	dataURL := ""
	if full := resolveExePath(path); full != "" {
		dataURL = extractIconDataURL(full)
	}

	iconMu.Lock()
	if len(iconCache) >= iconCacheMax {
		for k, e := range iconCache {
			if time.Since(e.at) >= iconCacheTTL {
				delete(iconCache, k)
			}
		}
		if len(iconCache) >= iconCacheMax {
			iconCache = map[string]iconCacheEntry{}
		}
	}
	iconCache[key] = iconCacheEntry{dataURL: dataURL, at: time.Now()}
	iconMu.Unlock()
	return dataURL
}

func resolveExePath(path string) string {
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		return path
	}
	if !filepath.IsAbs(path) {
		if p, err := exec.LookPath(path); err == nil {
			if fi, statErr := os.Stat(p); statErr == nil && !fi.IsDir() {
				return p
			}
		}
	}
	return ""
}

func extractIconDataURL(exePath string) string {
	p, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return ""
	}
	var large windows.Handle
	// One icon group, large variant, no small handle needed.
	n, _, _ := procExtractIconEx.Call(uintptr(unsafe.Pointer(p)), 0,
		uintptr(unsafe.Pointer(&large)), 0, 1)
	if int32(n) <= 0 || large == 0 {
		return ""
	}
	defer procDestroyIcon.Call(uintptr(large))
	return iconToPNGDataURL(large)
}

func iconToPNGDataURL(hicon windows.Handle) string {
	var ii iconInfo
	if r, _, _ := procGetIconInfo.Call(uintptr(hicon), uintptr(unsafe.Pointer(&ii))); r == 0 {
		return ""
	}
	if ii.Mask != 0 {
		defer procDeleteObject.Call(uintptr(ii.Mask))
	}
	if ii.Color == 0 {
		return ""
	}
	defer procDeleteObject.Call(uintptr(ii.Color))

	var bmp bitmap
	if r, _, _ := procGetObjectW.Call(uintptr(ii.Color),
		unsafe.Sizeof(bmp), uintptr(unsafe.Pointer(&bmp))); r == 0 {
		return ""
	}
	w, h := int(bmp.Width), int(bmp.Height)
	if w <= 0 || h <= 0 || w > 1024 || h > 1024 {
		return ""
	}

	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return ""
	}
	defer procReleaseDC.Call(0, hdc)

	bmi := bitmapInfo{Header: bitmapInfoHeader{
		Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:       int32(w),
		Height:      int32(-h), // top-down rows
		Planes:      1,
		BitCount:    32,
		Compression: 0, // BI_RGB
	}}
	pixels := make([]byte, w*h*4)
	if n, _, _ := procGetDIBits.Call(hdc, uintptr(ii.Color), 0, uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&bmi)), 0); n == 0 {
		return ""
	}

	hasAlpha := false
	for i := 3; i < len(pixels); i += 4 {
		if pixels[i] != 0 {
			hasAlpha = true
			break
		}
	}

	// Older icons store transparency only in the AND mask (1 = transparent).
	maskStride := ((w + 31) / 32) * 4
	var mask []byte
	if !hasAlpha && ii.Mask != 0 {
		mask = make([]byte, maskStride*h)
		maskBMI := bitmapInfo{Header: bitmapInfoHeader{
			Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			Width:       int32(w),
			Height:      int32(-h),
			Planes:      1,
			BitCount:    1,
			Compression: 0,
		}}
		if n, _, _ := procGetDIBits.Call(hdc, uintptr(ii.Mask), 0, uintptr(h),
			uintptr(unsafe.Pointer(&mask[0])), uintptr(unsafe.Pointer(&maskBMI)), 0); n == 0 {
			mask = nil
		}
	}

	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			src := (y*w + x) * 4
			dst := y*img.Stride + x*4
			img.Pix[dst+0] = pixels[src+2] // B,G,R,A -> R,G,B,A
			img.Pix[dst+1] = pixels[src+1]
			img.Pix[dst+2] = pixels[src+0]
			a := pixels[src+3]
			if !hasAlpha {
				a = 255
				if mask != nil {
					bit := (mask[y*maskStride+x/8] >> (7 - uint(x%8))) & 1
					if bit == 1 {
						a = 0
					}
				}
			}
			img.Pix[dst+3] = a
		}
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(out.Bytes())
}
