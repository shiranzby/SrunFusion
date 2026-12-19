//go:build unix

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var wpaCtrlSeq uint64

func defaultWpaCtrl(ctrlDir, iface string, args []string) (string, error) {
	if iface == "" || len(args) == 0 {
		return "", StationError("wpa_control_unavailable")
	}
	sockPath := resolveWpaCtrlSocket(ctrlDir, iface)
	info, err := os.Stat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return "", StationError("wpa_control_unavailable")
	}
	seq := atomic.AddUint64(&wpaCtrlSeq, 1)
	localPath := filepath.Join(os.TempDir(), fmt.Sprintf("sf-wpa-%d-%d.sock", os.Getpid(), seq))
	_ = os.Remove(localPath)
	defer os.Remove(localPath)

	localAddr := &net.UnixAddr{Name: localPath, Net: "unixgram"}
	remoteAddr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", localAddr, remoteAddr)
	if err != nil {
		return "", StationError("wpa_control_unavailable")
	}
	defer conn.Close()
	targetUID, targetGID, hasOwner := 0, 0, false
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		targetUID, targetGID, hasOwner = int(st.Uid), int(st.Gid), true
	}
	applyWpaClientSocketPerms(localPath, targetUID, targetGID, os.Geteuid(), os.Getegid(), hasOwner, os.Chown, os.Chmod)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	payload := formatWpaCtrlCommand(args)
	if _, err := conn.Write([]byte(payload)); err != nil {
		return "", StationError("wpa_control_unavailable")
	}
	buf := make([]byte, 16384)
	n, err := conn.Read(buf)
	if err != nil {
		return "", StationError("wpa_control_unavailable")
	}
	return strings.TrimRight(string(buf[:n]), "\r\n"), nil
}
