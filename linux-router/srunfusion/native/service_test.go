package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratedServiceUsesOnlyNativeExecutable(t *testing.T) {
	body := nativeInit("/root/srunfusion/SrunFusion", "/etc/srunfusion/config.json", "/var/run/srunfusion")
	for _, want := range []string{"procd_set_param command '/root/srunfusion/SrunFusion' daemon", "--config '/etc/srunfusion/config.json'", "--runtime '/var/run/srunfusion'", "term_timeout 60"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing native service parameter", want)
		}
	}
	for _, forbidden := range []string{"python", "killall", "srunfusion.py", "stop_service()"} {
		if strings.Contains(body, forbidden) {
			t.Fatal("legacy process dependency")
		}
	}
}

func TestRestoreFirstInstallationAndStopFailure(t *testing.T) {
	oldRoot, oldService, oldRuntime, oldCall := InstallRoot, ServicePath, RuntimeRoot, serviceCall
	defer func() {
		InstallRoot = oldRoot
		ServicePath = oldService
		RuntimeRoot = oldRuntime
		serviceCall = oldCall
	}()
	InstallRoot = t.TempDir()
	ServicePath = filepath.Join(InstallRoot, "init")
	RuntimeRoot = filepath.Join(InstallRoot, "runtime")
	backup := filepath.Join(InstallRoot, "backup")
	_ = WriteJSON(backup+"/flags.json", M{"install_root": InstallRoot, "service_path": ServicePath, "runtime": RuntimeRoot, "script_existed": false, "init_existed": false})
	_ = os.WriteFile(InstallRoot+"/SrunFusion", []byte("candidate"), 0700)
	_ = os.WriteFile(ServicePath, []byte("candidate init"), 0700)
	serviceCall = func(action string) (string, error) { return "", errors.New("still running") }
	if e := restoreNativeBackup(backup); e == nil {
		t.Fatal("overwrote running candidate after stop failed")
	}
	data, _ := os.ReadFile(InstallRoot + "/SrunFusion")
	if string(data) != "candidate" || Exists(backup+"/recovered.json") {
		t.Fatal("stop failure changed installation")
	}
	calls := []string{}
	serviceCall = func(action string) (string, error) { calls = append(calls, action); return "", nil }
	if e := restoreNativeBackup(backup); e != nil {
		t.Fatal(e)
	}
	if Exists(InstallRoot+"/SrunFusion") || Exists(ServicePath) || !Exists(backup+"/recovered.json") || strings.Join(calls, ",") != "stop,disable" {
		t.Fatal("first-install rollback did not restore absent state")
	}
}

func TestRestorePreservesPreviousEnabledAndRunningState(t *testing.T) {
	oldRoot, oldService, oldRuntime, oldCall := InstallRoot, ServicePath, RuntimeRoot, serviceCall
	defer func() {
		InstallRoot = oldRoot
		ServicePath = oldService
		RuntimeRoot = oldRuntime
		serviceCall = oldCall
	}()
	InstallRoot = t.TempDir()
	ServicePath = filepath.Join(InstallRoot, "init")
	RuntimeRoot = filepath.Join(InstallRoot, "runtime")
	backup := filepath.Join(InstallRoot, "backup")
	_ = WriteJSON(backup+"/flags.json", M{"install_root": InstallRoot, "service_path": ServicePath, "runtime": RuntimeRoot, "script_existed": true, "init_existed": true, "enabled": false, "running": true})
	_ = os.WriteFile(backup+"/SrunFusion", []byte("previous"), 0700)
	_ = os.WriteFile(backup+"/init", []byte("previous init"), 0700)
	_ = os.WriteFile(ServicePath, []byte("candidate init"), 0700)
	calls := []string{}
	serviceCall = func(action string) (string, error) { calls = append(calls, action); return "", nil }
	if e := restoreNativeBackup(backup); e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(InstallRoot + "/SrunFusion")
	if string(data) != "previous" || strings.Join(calls, ",") != "stop,disable,start" {
		t.Fatal("previous enabled/running state not restored")
	}
}
func TestInstalledServiceDetectedWithQuotedExecutableAndOnlyReadActions(t *testing.T) {
	root, service, run := InstallRoot, ServicePath, RunCommand
	defer func() { InstallRoot = root; ServicePath = service; RunCommand = run }()
	InstallRoot = t.TempDir()
	ServicePath = filepath.Join(InstallRoot, "init")
	target := filepath.Join(InstallRoot, "SrunFusion")
	_ = os.WriteFile(target, []byte("test executable"), 0700)
	_ = os.WriteFile(ServicePath, []byte(nativeInit(target, "/private/config", "/private/runtime")), 0700)
	calls := []string{}
	RunCommand = func(args []string, input string) (string, error) { calls = append(calls, args[1]); return "", nil }
	state := ServiceStatus("/private/config")
	if !boolean(state, "installed", false) || !boolean(state, "enabled", false) {
		t.Fatal("installed native service not recognized")
	}
	if strings.Join(calls, ",") != "enabled,status" {
		t.Fatal("status mutated service")
	}
}
func TestSnapshotReadsLiveAliasWithoutPersistingCredentials(t *testing.T) {
	oldRoot, oldSvc, oldRuntime := InstallRoot, ServicePath, RuntimeRoot
	defer func() { InstallRoot = oldRoot; ServicePath = oldSvc; RuntimeRoot = oldRuntime }()
	InstallRoot = t.TempDir()
	ServicePath = filepath.Join(InstallRoot, "missing")
	RuntimeRoot = t.TempDir()
	c := nativeFixture()
	c.Profiles[0].Alias = "宿舍"
	path := filepath.Join(t.TempDir(), "config.json")
	if e := SaveConfig(path, c); e != nil {
		t.Fatal(e)
	}
	_ = WriteJSON(RuntimeRoot+"/status.json", M{"sessions": []Session{{ID: "primary", Interface: "ppp10", Up: true}}})
	snapshot, e := PublicSnapshot(path)
	if e != nil {
		t.Fatal(e)
	}
	row := objectList(snapshot["sessions"])[0]
	if !strings.Contains(text(row, "display_name", ""), "宿舍") {
		t.Fatal("alias missing")
	}
	if _, ok := row["password"]; ok {
		t.Fatal("password in monitor")
	}
}
