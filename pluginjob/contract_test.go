package pluginjob

import (
	"strings"
	"testing"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestVersionedEnvelopeRejectsMixedAndUnknownPayloads(t *testing.T) {
	task, _ := ByName("cpuSteal.sample")
	lease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: task.Key().Ref()}}
	if err := task.DecodeParameters(lease, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(lease)
	if err != nil {
		t.Fatal(err)
	}
	wire := new(pluginjobv1.PluginLease)
	if err := proto.Unmarshal(data, wire); err != nil || wire.TaskParameters == nil || !task.HasParameters(wire) {
		t.Fatalf("empty parameters lost presence: %v", err)
	}
	wire.Parameters = &pluginjobv1.PluginLease_CpuStealSample{CpuStealSample: &pluginjobv1.CpuStealSampleRequest{}}
	if task.HasParameters(wire) {
		t.Fatal("accepted both parameter encodings")
	}
	wire.Parameters = nil
	wire.TaskParameters = []byte{0x08, 1}
	if task.HasParameters(wire) {
		t.Fatal("accepted unknown parameter field")
	}
	wire.Grant.TaskRef.Version++
	if _, ok := ByGrant(wire.Grant); ok {
		t.Fatal("accepted unregistered task schema version")
	}
	report := new(pluginjobv1.ReportPluginJobRequest)
	sample := &pluginjobv1.CpuStealSampleResult{ObservedAt: timestamppb.Now(), TotalTicks: 15, StealTicks: 1}
	if !task.SetWireResult(report, sample, true) {
		t.Fatal("rejected valid versioned result")
	}
	if parsed, ok := task.Result(report); !ok || !proto.Equal(sample, parsed) {
		t.Fatal("result lost data during versioned round trip")
	}
	report.Result = &pluginjobv1.ReportPluginJobRequest_CpuStealSample{CpuStealSample: sample}
	if _, ok := task.Result(report); ok {
		t.Fatal("accepted both result encodings")
	}
	report.Result = nil
	report.TaskResult = make([]byte, MaxResultBytes+1)
	if _, ok := task.Result(report); ok {
		t.Fatal("accepted oversized result")
	}
	if ValidJobDiagnostic(pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED, pluginjobv1.JobError_JOB_ERROR_PROBE_FAILED) ||
		ValidJobDiagnostic(pluginjobv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED, pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED) ||
		ValidJobDiagnostic(pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED, 99) {
		t.Fatal("accepted invalid outcome and diagnostic")
	}
}

func TestIPQAArchiveReadAcceptsOnlyRequestedSubset(t *testing.T) {
	name := &pluginjobv1.IpqaArchiveKey{IpFamily: 4, Name: "2026-12-01_010000.json"}
	other := &pluginjobv1.IpqaArchiveKey{IpFamily: 6, Name: name.Name}
	request := &pluginjobv1.IpqaArchiveRequest{Operation: &pluginjobv1.IpqaArchiveRequest_Read{
		Read: &pluginjobv1.IpqaArchiveSelection{Files: []*pluginjobv1.IpqaArchiveKey{name}},
	}}
	read := &pluginjobv1.IpqaArchiveEntries{}
	result := &pluginjobv1.IpqaArchiveResult{Operation: &pluginjobv1.IpqaArchiveResult_Read{Read: read}}
	if !matchIPQAArchive(request, result) {
		t.Fatal("a rotated archive should be omitted from the result")
	}
	read.Entries = []*pluginjobv1.IpqaArchiveEntry{{Key: other}}
	if matchIPQAArchive(request, result) {
		t.Fatal("accepted an unrelated archive")
	}
}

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
