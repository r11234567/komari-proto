package pluginjob

import (
	"strings"
	"testing"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTaskContractsRejectWrongPayloadAndUnboundPaths(t *testing.T) {
	cpu, _ := ByName("cpuSteal.sample")
	ipqa, _ := ByName("ipqa.readSnapshot")
	lease := &pluginjobv1.PluginLease{}
	if err := ipqa.DecodeParameters(lease, []byte(`{"path":"/etc/os-release"}`)); err == nil {
		t.Fatal("IPQA accepted a path provided by the plugin")
	}
	if err := ipqa.DecodeParameters(lease, []byte("{}")); err != nil || !ipqa.HasParameters(lease) || cpu.HasParameters(lease) {
		t.Fatalf("invalid IPQA lease parameters: %v", err)
	}
	report := &pluginjobv1.ReportPluginJobRequest{}
	if ipqa.SetResult(report, &pluginjobv1.CpuStealSampleResult{ObservedAt: timestamppb.Now(), TotalTicks: 1}) {
		t.Fatal("IPQA accepted a CPU result")
	}
	for _, snapshot := range []string{"", "[]", `{} {}`, strings.Repeat(" ", MaxSnapshotBytes) + "{}"} {
		if ipqa.SetResult(report, &pluginjobv1.IpqaReadSnapshotResult{ObservedAt: timestamppb.Now(), SnapshotJson: snapshot}) {
			t.Errorf("accepted invalid snapshot of length %d", len(snapshot))
		}
	}
	if !ipqa.SetResult(report, &pluginjobv1.IpqaReadSnapshotResult{ObservedAt: timestamppb.Now(), SnapshotJson: `{"healthy":true}`}) {
		t.Fatal("rejected a valid snapshot")
	}
	if _, ok := cpu.Result(report); ok {
		t.Fatal("CPU contract accepted an IPQA result")
	}
}

func TestMediaUnlockContractBindsGroupsAndAddressFamily(t *testing.T) {
	task, ok := ByName("mediaUnlock.probe")
	if !ok {
		t.Fatal("media unlock task is missing")
	}
	lease := &pluginjobv1.PluginLease{}
	for _, parameters := range []string{`{}`, `{"groups":[11,11]}`, `{"groups":[12]}`, `{"groups":[11],"ipMode":5}`, `{"groups":[11],"command":"example"}`} {
		if err := task.DecodeParameters(lease, []byte(parameters)); err == nil {
			t.Errorf("accepted invalid parameters: %s", parameters)
		}
	}
	if err := task.DecodeParameters(lease, []byte(`{"groups":[11],"ipMode":4}`)); err != nil {
		t.Fatal(err)
	}
	service := &pluginjobv1.MediaUnlockServiceResult{Group: 11, IpFamily: 4, Service: "Provider", Status: pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE}
	result := &pluginjobv1.MediaUnlockProbeResult{ObservedAt: timestamppb.Now(), Services: []*pluginjobv1.MediaUnlockServiceResult{service}}
	report := &pluginjobv1.ReportPluginJobRequest{}
	if !task.SetResult(report, result) || !MediaUnlockResultMatches(lease.GetMediaUnlockProbe(), result) {
		t.Fatal("rejected a matching result")
	}
	service.IpFamily = 6
	if MediaUnlockResultMatches(lease.GetMediaUnlockProbe(), result) {
		t.Fatal("accepted the wrong address family")
	}
	service.IpFamily, service.Group = 4, 0
	if MediaUnlockResultMatches(lease.GetMediaUnlockProbe(), result) {
		t.Fatal("accepted a group absent from the lease")
	}
	result.Services = append(result.Services, service)
	if task.SetResult(report, result) {
		t.Fatal("accepted a duplicate service")
	}
}
