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
