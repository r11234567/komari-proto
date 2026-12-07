package pluginjob

import (
	"strings"
	"testing"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestExecTaskContractsValidateRequestsAndResults(t *testing.T) {
	offline, ok := ByName("sandbox.exec")
	if !ok || !offline.PolicyTask {
		t.Fatalf("sandbox.exec missing or not PolicyTask: %+v", offline)
	}
	netTask, ok := ByName("sandbox.execNet")
	if !ok || !netTask.PolicyTask {
		t.Fatalf("sandbox.execNet missing or not PolicyTask: %+v", netTask)
	}
	hostTask, ok := ByName("host.exec")
	if !ok || hostTask.PolicyTask {
		t.Fatalf("host.exec missing or marked PolicyTask: %+v", hostTask)
	}

	lease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: offline.Key().Ref()}}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"uname -a","timeoutSeconds":15,"networkMode":"SANDBOX_NETWORK_MODE_NONE","scratchScope":"cpu-steal-monitor","exportNames":["ipqa"]}`)); err != nil {
		t.Fatalf("valid offline sandbox request failed: %v", err)
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"curl https://example.com","networkMode":"SANDBOX_NETWORK_MODE_EGRESS"}`)); err == nil {
		t.Fatal("offline sandbox accepted egress network mode")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"   "}`)); err == nil {
		t.Fatal("accepted whitespace command")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"id","timeoutSeconds":181}`)); err == nil {
		t.Fatal("accepted excessive timeout")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"id","scratchScope":"../etc"}`)); err == nil {
		t.Fatal("offline sandbox accepted invalid scratchScope")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"id","scratchScope":"UPPER"}`)); err == nil {
		t.Fatal("offline sandbox accepted uppercase scratchScope")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"id","scratchScope":"`+strings.Repeat("a", 65)+`"}`)); err == nil {
		t.Fatal("offline sandbox accepted oversized scratchScope")
	}

	netLease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: netTask.Key().Ref()}}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"curl -s https://example.com","timeoutSeconds":180,"networkMode":"SANDBOX_NETWORK_MODE_EGRESS","exportNames":["ipqa","unlock-cache"],"scratchScope":"unlock-test"}`)); err != nil {
		t.Fatalf("valid network sandbox request failed: %v", err)
	}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"curl -s https://example.com","networkMode":"SANDBOX_NETWORK_MODE_EGRESS","exportNames":["ipqa","ipqa"]}`)); err == nil {
		t.Fatal("network sandbox accepted duplicate exportNames")
	}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"curl -s https://example.com","networkMode":"SANDBOX_NETWORK_MODE_EGRESS","exportNames":["../bad"]}`)); err == nil {
		t.Fatal("network sandbox accepted invalid export name")
	}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"curl -s https://example.com","networkMode":"SANDBOX_NETWORK_MODE_EGRESS","exportNames":["e1","e2","e3","e4","e5","e6","e7","e8","e9"]}`)); err == nil {
		t.Fatal("network sandbox accepted >8 exportNames")
	}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"uname","networkMode":"SANDBOX_NETWORK_MODE_NONE"}`)); err == nil {
		t.Fatal("network sandbox accepted NONE network mode")
	}

	hostLease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: hostTask.Key().Ref()}}
	if err := hostTask.DecodeParameters(hostLease, []byte(`{"command":"systemctl status komari-agent","timeoutSeconds":90}`)); err != nil {
		t.Fatalf("valid host exec request failed: %v", err)
	}
	if err := hostTask.DecodeParameters(hostLease, []byte(`{"command":"echo \u0000bad"}`)); err == nil {
		t.Fatal("host exec accepted NUL byte")
	}

	report := &pluginjobv1.ReportPluginJobRequest{}
	if !offline.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   0,
		Stdout:     "Linux\n",
		TimedOut:   false,
	}, true) {
		t.Fatal("rejected valid sandbox exec result")
	}
	if !offline.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   124,
		Stdout:     strings.Repeat("a", MaxExecOutputBytes),
		TimedOut:   true,
	}, true) {
		t.Fatal("rejected timed-out 128 KiB sandbox exec result")
	}
	if offline.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		Stdout:     strings.Repeat("a", MaxExecOutputBytes+1),
	}, true) {
		t.Fatal("accepted oversized sandbox exec result")
	}
	if !hostTask.SetWireResult(report, &pluginjobv1.HostExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   124,
		Stderr:     "failed\n",
		TimedOut:   true,
	}, true) {
		t.Fatal("rejected valid timed-out host exec result")
	}

	if got := NormalizeScratchScope("unlock-test"); got != "unlock-test" {
		t.Fatalf("expected valid scope unchanged, got %q", got)
	}
	if got := NormalizeScratchScope(""); got != "" {
		t.Fatalf("expected empty scope for empty input, got %q", got)
	}
	upperUnderscore := NormalizeScratchScope("Unlock_Test")
	lowerHyphen := NormalizeScratchScope("unlock-test")
	lowerUnderscore := NormalizeScratchScope("unlock_test")
	if !validExecScratchScope(upperUnderscore) || !validExecScratchScope(lowerUnderscore) {
		t.Fatalf("normalized scopes not valid: %q / %q", upperUnderscore, lowerUnderscore)
	}
	if upperUnderscore == lowerUnderscore || upperUnderscore == lowerHyphen || lowerUnderscore == lowerHyphen {
		t.Fatalf("expected collision-free normalized scopes, got %q %q %q", upperUnderscore, lowerUnderscore, lowerHyphen)
	}
	longScope := NormalizeScratchScope(strings.Repeat("My_Plugin_", 10))
	if !validExecScratchScope(longScope) || len(longScope) > 64 {
		t.Fatalf("long normalized scope invalid: %q", longScope)
	}
}
