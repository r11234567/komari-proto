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
	if err := offline.DecodeParameters(lease, []byte(`{"command":"uname -a","timeoutSeconds":15,"networkMode":"SANDBOX_NETWORK_MODE_NONE"}`)); err != nil {
		t.Fatalf("valid offline sandbox request failed: %v", err)
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"curl https://example.com","networkMode":"SANDBOX_NETWORK_MODE_EGRESS"}`)); err == nil {
		t.Fatal("offline sandbox accepted egress network mode")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"   "}`)); err == nil {
		t.Fatal("accepted whitespace command")
	}
	if err := offline.DecodeParameters(lease, []byte(`{"command":"id","timeoutSeconds":61}`)); err == nil {
		t.Fatal("accepted excessive timeout")
	}

	netLease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: netTask.Key().Ref()}}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"curl -s https://example.com","timeoutSeconds":30,"networkMode":"SANDBOX_NETWORK_MODE_EGRESS"}`)); err != nil {
		t.Fatalf("valid network sandbox request failed: %v", err)
	}
	if err := netTask.DecodeParameters(netLease, []byte(`{"command":"uname","networkMode":"SANDBOX_NETWORK_MODE_NONE"}`)); err == nil {
		t.Fatal("network sandbox accepted NONE network mode")
	}

	hostLease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: hostTask.Key().Ref()}}
	if err := hostTask.DecodeParameters(hostLease, []byte(`{"command":"systemctl status komari-agent","timeoutSeconds":20}`)); err != nil {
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
	}, true) {
		t.Fatal("rejected valid sandbox exec result")
	}
	if offline.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		Stdout:     strings.Repeat("a", MaxExecOutputBytes+1),
	}, true) {
		t.Fatal("accepted oversized sandbox exec result")
	}
	if !hostTask.SetWireResult(report, &pluginjobv1.HostExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   1,
		Stderr:     "failed\n",
	}, true) {
		t.Fatal("rejected valid host exec result")
	}
}
