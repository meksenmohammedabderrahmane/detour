//go:build windows

package ipc

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const DefaultPipeName = `\\.\pipe\DetourControl`

var errListenerClosed = errors.New("listener closed")

// ---------- overlapped helpers ----------

func newOverlapped() (*windows.Overlapped, windows.Handle, error) {
	// Manual reset: the event stays signaled after the kernel completes the
	// operation, so GetOverlappedResult can read the status without racing an
	// auto-reset event that a preceding WaitForSingleObject consumed.
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, 0, err
	}
	return &windows.Overlapped{HEvent: ev}, ev, nil
}

// completeOverlapped waits for an operation that returned ERROR_IO_PENDING
// and returns its result. Handles opened with FILE_FLAG_OVERLAPPED require a
// valid OVERLAPPED for every ReadFile/WriteFile; passing nil is undefined.
//
// WHY transferred is a parameter: ReadFile/WriteFile fill the count on an
// immediate success and leave it at zero on ERROR_IO_PENDING. A local zero
// here silently turned every immediate read into "0 bytes read", which made
// io.ReadFull consume the header and then block for the body forever.
func completeOverlapped(h windows.Handle, ov *windows.Overlapped, transferred uint32, opErr error) (uint32, error) {
	done := transferred
	if opErr == windows.ERROR_IO_PENDING {
		done = 0
		// bWait=true waits on the (manual-reset) event and reads the final
		// status; a separate WaitForSingleObject plus bWait=false was racy.
		opErr = windows.GetOverlappedResult(h, ov, &done, true)
	}
	return done, opErr
}

func isPipeEOF(err error) bool {
	return err == windows.ERROR_BROKEN_PIPE || err == windows.ERROR_PIPE_NOT_CONNECTED ||
		err == windows.ERROR_OPERATION_ABORTED
}

// ---------- server-side connection ----------

type pipeConn struct {
	h    windows.Handle
	once sync.Once
}

func (c *pipeConn) Read(b []byte) (int, error) {
	ov, ev, err := newOverlapped()
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var done uint32
	err = windows.ReadFile(c.h, b, &done, ov)
	done, err = completeOverlapped(c.h, ov, done, err)
	if isPipeEOF(err) {
		return int(done), io.EOF
	}
	return int(done), err
}

func (c *pipeConn) Write(b []byte) (int, error) {
	ov, ev, err := newOverlapped()
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var done uint32
	err = windows.WriteFile(c.h, b, &done, ov)
	done, err = completeOverlapped(c.h, ov, done, err)
	if isPipeEOF(err) {
		return int(done), io.EOF
	}
	return int(done), err
}

func (c *pipeConn) Close() error {
	var err error
	c.once.Do(func() {
		_ = windows.DisconnectNamedPipe(c.h)
		err = windows.CloseHandle(c.h)
	})
	return err
}

// ---------- client-side connection (synchronous handle) ----------

type clientConn struct {
	h    windows.Handle
	once sync.Once
}

func (c *clientConn) Read(b []byte) (int, error) {
	var done uint32
	err := windows.ReadFile(c.h, b, &done, nil)
	if isPipeEOF(err) {
		return int(done), io.EOF
	}
	return int(done), err
}

func (c *clientConn) Write(b []byte) (int, error) {
	var done uint32
	err := windows.WriteFile(c.h, b, &done, nil)
	return int(done), err
}

func (c *clientConn) Close() error {
	var err error
	c.once.Do(func() {
		err = windows.CloseHandle(c.h)
	})
	return err
}

// Listener is a Windows Named Pipe listener.
type Listener struct {
	name     string
	sa       *windows.SecurityAttributes
	closed   bool
	mu       sync.Mutex
	shutdown windows.Handle

	// acceptWG lets Close wait until a pending Accept has left the kernel
	// wait before the shutdown event handle is destroyed.
	acceptWG sync.WaitGroup
}

func Listen(name string, installingUserSID string) (*Listener, error) {
	if name == "" {
		name = DefaultPipeName
	}

	// SDDL: SYSTEM (SY), Built-in Administrators (BA), Owner (OW)
	// plus Installing User SID if present.
	sddl := "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
	if installingUserSID != "" {
		// WHY StringToSid: the SID is persisted in rules.json (user-writable
		// ProgramData). Formatting it into an SDDL string verbatim allowed an
		// injected ACE such as `S-1-1-0)(A;;GA;;;WD` to widen the DACL. Only
		// the canonical SID string of a validated SID reaches the descriptor.
		sid, err := windows.StringToSid(installingUserSID)
		if err != nil {
			return nil, fmt.Errorf("invalid installing user SID %q: %w", installingUserSID, err)
		}
		sddl += fmt.Sprintf("(A;;GA;;;%s)", sid.String())
	}
	// WHY Mandatory Label S:(ML;;NW;;;ME): the service runs as SYSTEM in
	// Session 0 (System Integrity Level). Without a Medium Integrity (ME)
	// label in the SACL, Windows Mandatory Integrity Control (MIC) denies
	// write access to non-admin Medium Integrity processes in Session 1
	// regardless of the DACL.
	sddl += "S:(ML;;NW;;;ME)"

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build security descriptor: %w", err)
	}

	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	shutdown, err := windows.CreateEvent(nil, 1 /* manual reset */, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("create pipe shutdown event: %w", err)
	}

	return &Listener{name: name, sa: sa, shutdown: shutdown}, nil
}

func (l *Listener) Accept() (io.ReadWriteCloser, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, errListenerClosed
	}
	l.acceptWG.Add(1)
	l.mu.Unlock()
	defer l.acceptWG.Done()

	namePtr, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return nil, err
	}

	// WHY FILE_FLAG_OVERLAPPED: a synchronous ConnectNamedPipe blocks until a
	// client appears, so Listener.Close could never unblock Serve during a
	// service stop. The overlapped wait can observe the shutdown event.
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	pipeMode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)

	h, err := windows.CreateNamedPipe(
		namePtr,
		openMode,
		pipeMode,
		windows.PIPE_UNLIMITED_INSTANCES,
		64*1024, // 64K out buffer
		64*1024, // 64K in buffer
		0,       // default timeout
		l.sa,
	)
	if err != nil {
		return nil, fmt.Errorf("CreateNamedPipe: %w", err)
	}

	ov, ev, err := newOverlapped()
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	defer windows.CloseHandle(ev)

	connectErr := windows.ConnectNamedPipe(h, ov)
	switch connectErr {
	case nil:
		// Completed synchronously.
	case windows.ERROR_PIPE_CONNECTED:
		// A client connected between CreateNamedPipe and ConnectNamedPipe.
	case windows.ERROR_IO_PENDING:
		idx, waitErr := windows.WaitForMultipleObjects(
			[]windows.Handle{ev, l.shutdown}, false, windows.INFINITE)
		if waitErr != nil {
			_ = windows.CancelIoEx(h, ov)
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("wait for pipe client: %w", waitErr)
		}
		if idx == 0 {
			var done uint32
			// bWait=true is safe: the manual-reset event is already signaled.
			if err := windows.GetOverlappedResult(h, ov, &done, true); err != nil {
				_ = windows.CloseHandle(h)
				return nil, fmt.Errorf("ConnectNamedPipe: %w", err)
			}
		} else {
			_ = windows.CancelIoEx(h, ov)
			_ = windows.CloseHandle(h)
			return nil, errListenerClosed
		}
	default:
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("ConnectNamedPipe: %w", connectErr)
	}

	return &pipeConn{h: h}, nil
}

func (l *Listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	if l.shutdown != 0 {
		_ = windows.SetEvent(l.shutdown)
	}
	l.mu.Unlock()

	l.acceptWG.Wait()

	l.mu.Lock()
	if l.shutdown != 0 {
		_ = windows.CloseHandle(l.shutdown)
		l.shutdown = 0
	}
	l.mu.Unlock()
	return nil
}

// Dial connects a client to the named pipe.
func Dial(pipePath string) (io.ReadWriteCloser, error) {
	if pipePath == "" {
		pipePath = DefaultPipeName
	}
	p, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}

	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open pipe %s: %w", pipePath, err)
	}

	return &clientConn{h: h}, nil
}

// CurrentUserSID returns the string SID of the calling thread/process user.
func CurrentUserSID() (string, error) {
	var tok windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok)
	if err != nil {
		return "", err
	}
	defer tok.Close()

	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
