//go:build !linux

package main

import (
	"errors"
	"os"
	"syscall"
	"time"
)

func ResizeSignal() os.Signal { return nil }

func StartBackground(executable string, args []string) (*os.Process, error) {
	return nil, errors.New("后台网络服务仅支持Linux")
}
func SignalPID(pid int, signal int) error { return errors.New("进程操作仅支持Linux") }
func SetSystemTime(t time.Time) error     { return errors.New("校时仅支持Linux") }
func LockManager(path string) (*os.File, error) {
	return nil, errors.New("后台网络服务仅支持Linux")
}
func RootUser() bool                  { return false }
func TerminalEcho(enabled bool) error { return errors.New("密码输入需要Linux终端") }
func TerminalInfo() (int, int, error) { return 0, 0, errors.New("交互终端需要Linux") }

func BindToDeviceControl(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("SO_BINDTODEVICE仅支持Linux")
	}
}

func IsLockHeldByOther(path string) (bool, error) {
	return false, nil
}
