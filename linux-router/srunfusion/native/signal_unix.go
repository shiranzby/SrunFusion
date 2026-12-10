//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyFirewallReconcile(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGUSR1)
}

func signalFirewallReconcile(pid int) error {
	return syscall.Kill(pid, syscall.SIGUSR1)
}
