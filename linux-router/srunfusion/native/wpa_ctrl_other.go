//go:build !unix

package main

func defaultWpaCtrl(ctrlDir, iface string, args []string) (string, error) {
	return "", StationError("wpa_control_unavailable")
}
