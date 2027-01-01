// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// listenPipe creates the first instance of the named pipe at name with
// FILE_FLAG_FIRST_PIPE_INSTANCE (a squatter's pipe of that name fails the
// start instead of being shared) and a DACL granting only the current
// user. Each Accept connects one instance and creates the next, so the
// name exists for as long as the listener does.
func listenPipe(name string) (net.Listener, error) {
	sa, err := currentUserOnly()
	if err != nil {
		return nil, err
	}
	l := &pipeListener{name: name, sa: sa}
	h, err := l.create(true)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("pipe %s exists already (another process holds the name): %w", name, err)
		}
		return nil, fmt.Errorf("pipe %s: %w", name, err)
	}
	l.next = h
	return l, nil
}

// pipeSDDL is the security descriptor of a pipe only sid may open:
// protected (no inherited entries), one entry granting it all access.
func pipeSDDL(sid string) string { return "D:P(A;;GA;;;" + sid + ")" }

// currentUserOnly is the security attributes of pipeSDDL for this
// process's user.
func currentUserOnly() (*windows.SecurityAttributes, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL(tu.User.Sid.String()))
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa)) // nosemgrep: use-of-unsafe-block -- Sizeof only: the struct size the Win32 call reads
	return sa, nil
}

type pipeListener struct {
	name    string
	sa      *windows.SecurityAttributes
	mu      sync.Mutex
	next    windows.Handle // the instance the next Accept connects; 0 once closed
	pending *windows.Overlapped
	closed  bool
}

func (l *pipeListener) create(first bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	mode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)
	return windows.CreateNamedPipe(name, flags, mode, windows.PIPE_UNLIMITED_INSTANCES, 64<<10, 64<<10, 0, l.sa)
}

// Accept waits for a client on the current instance. The connect runs
// before the handle joins Go's poller (os.NewFile), so the poller never
// sees a completion it did not start.
func (l *pipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	h := l.next
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		l.mu.Unlock()
		return nil, err
	}
	defer windows.CloseHandle(ev) //nolint:errcheck
	ov := &windows.Overlapped{HEvent: ev}
	l.pending = ov
	l.mu.Unlock()

	err = windows.ConnectNamedPipe(h, ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
		var n uint32
		err = windows.GetOverlappedResult(h, ov, &n, false)
	}
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		err = nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending = nil
	if l.closed {
		_ = windows.CloseHandle(h)
		return nil, net.ErrClosed
	}
	if err != nil {
		return nil, err // the instance stays for the next Accept
	}
	next, cerr := l.create(false)
	if cerr != nil {
		_ = windows.CloseHandle(h)
		return nil, cerr
	}
	l.next = next
	return &pipeConn{File: os.NewFile(uintptr(h), l.name), addr: pipeAddr(l.name)}, nil
}

// Close stops a pending Accept and removes the name.
func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.pending != nil {
		_ = windows.CancelIoEx(l.next, l.pending) // Accept closes the handle
		return nil
	}
	return windows.CloseHandle(l.next)
}

// Addr is the pipe's name. allow:wrapper
func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.name) }

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

// pipeConn is one connected instance as a net.Conn. A pipe has no half
// close: the session's end closes it.
type pipeConn struct {
	*os.File
	addr pipeAddr
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.addr }
