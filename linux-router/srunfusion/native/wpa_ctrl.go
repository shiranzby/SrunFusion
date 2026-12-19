package main

import (
	"os"
	"path/filepath"
	"strings"
)

func formatWpaCtrlCommand(args []string) string {
	if len(args) == 0 {
		return ""
	}
	parts := make([]string, len(args))
	parts[0] = strings.ToUpper(args[0])
	copy(parts[1:], args[1:])
	return strings.Join(parts, " ")
}

func resolveWpaCtrlSocket(ctrlDir, iface string) string {
	if ctrlDir == "" {
		return filepath.Join("/var/run/wpa_supplicant", iface)
	}
	if info, err := os.Stat(ctrlDir); err == nil && info.Mode()&os.ModeSocket != 0 {
		return ctrlDir
	}
	return filepath.Join(ctrlDir, iface)
}

func applyWpaClientSocketPerms(
	localPath string,
	targetUID, targetGID, selfUID, selfGID int,
	hasTargetOwner bool,
	chownFn func(string, int, int) error,
	chmodFn func(string, os.FileMode) error,
) {
	if hasTargetOwner && (targetUID != selfUID || targetGID != selfGID) {
		if chownFn != nil && chownFn(localPath, targetUID, targetGID) == nil {
			_ = chmodFn(localPath, 0600)
			return
		}
		_ = chmodFn(localPath, 0666)
		return
	}
	_ = chmodFn(localPath, 0600)
}
