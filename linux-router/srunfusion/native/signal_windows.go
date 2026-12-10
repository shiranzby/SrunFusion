//go:build windows

package main

import (
	"errors"
	"os"
)

func notifyFirewallReconcile(ch chan<- os.Signal) {}

func signalFirewallReconcile(pid int) error {
	return errors.New("reconcile-firewall signal is only supported on Unix")
}
