//go:build linux

package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

func ResizeSignal() os.Signal { return syscall.SIGWINCH }

func StartBackground(executable string, args []string) (*os.Process, error) {
	cmd := exec.Command(executable, args...)
	null, e := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if e != nil {
		return nil, e
	}
	defer null.Close()
	cmd.Stdin = null
	cmd.Stdout = null
	cmd.Stderr = null
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	return cmd.Process, nil
}
func SignalPID(pid int, signal int) error { return syscall.Kill(pid, syscall.Signal(signal)) }
func SetSystemTime(t time.Time) error {
	v := syscall.NsecToTimeval(t.UnixNano())
	return syscall.Settimeofday(&v)
}
func LockManager(path string) (*os.File, error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func RootUser() bool { return os.Geteuid() == 0 }
func TerminalEcho(enabled bool) error {
	var state syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&state))); errno != 0 {
		return errno
	}
	if enabled {
		state.Lflag |= syscall.ECHO
	} else {
		state.Lflag &^= syscall.ECHO
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&state)))
	if errno != 0 {
		return errno
	}
	return nil
}

func TerminalInfo() (int, int, error) {
	var size struct{ Rows, Columns, X, Y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size)))
	if errno != 0 {
		return 0, 0, errno
	}
	return int(size.Columns), int(size.Rows), nil
}

func BindToDeviceControl(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		if iface == "" {
			return errors.New("missing bind device")
		}
		var opErr error
		if err := c.Control(func(fd uintptr) {
			opErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return opErr
	}
}

func IsLockHeldByOther(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return true, nil
	}
	return false, err
}
