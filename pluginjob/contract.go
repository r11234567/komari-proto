// Package pluginjob defines the shared contract for trusted Agent tasks.
package pluginjob

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const MaxSnapshotBytes = 16 << 10
const MaxParameterBytes = 4 << 10
const MaxResultBytes = 64 << 10

type TaskKey struct {
	Name    string
	Version uint32
}

var taskName = regexp.MustCompile(`^[a-z][a-zA-Z0-9]{0,30}(\.[a-z][a-zA-Z0-9]{0,30})+$`)

func KeyFromRef(ref *pluginjobv1.TaskRef) (TaskKey, bool) {
	key := TaskKey{ref.GetName(), ref.GetVersion()}
	return key, ref != nil && len(key.Name) <= 96 && key.Version != 0 &&
		taskName.MatchString(key.Name) && len(ref.ProtoReflect().GetUnknown()) == 0
}

func (k TaskKey) Ref() *pluginjobv1.TaskRef {
	return &pluginjobv1.TaskRef{Name: k.Name, Version: k.Version}
}

type Task struct {
	ID        pluginjobv1.PluginTask
	Name      string
	Version   uint32
	ResultKey string
	Timeout   time.Duration
	// Local policy controls this task at the capability level.
	PolicyTask     bool
	parameterLimit int
	resultLimit    int

	parameters      protoreflect.FieldNumber
	result          protoreflect.FieldNumber
	validate        func(proto.Message) bool
	checkParameters func(proto.Message) bool
	matchResult     func(proto.Message, proto.Message) bool
	newParameters   func() proto.Message
	newResult       func() proto.Message
}

var tasks = [...]Task{
	{Name: "export.read", Version: 1, ResultKey: "response", Timeout: 10 * time.Second, PolicyTask: true,
		validate: validExportReadResult, checkParameters: validExportReadRequest,
		newParameters: func() proto.Message { return &pluginjobv1.ExportReadRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.ExportReadResult{} }},
	{Name: "tcp.probe", Version: 1, ResultKey: "response", Timeout: 12 * time.Second, PolicyTask: true,
		validate: validTCPProbeResult, checkParameters: validTCPProbeRequest,
		newParameters: func() proto.Message { return &pluginjobv1.TcpProbeRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.TcpProbeResult{} }},
	{Name: "proc.sample", Version: 1, ResultKey: "sample", Timeout: 15 * time.Second, PolicyTask: true,
		validate:        validCPU,
		checkParameters: func(value proto.Message) bool { return value.(*pluginjobv1.ProcSampleRequest).GetMetric() == "cpu" },
		newParameters:   func() proto.Message { return &pluginjobv1.ProcSampleRequest{} },
		newResult:       func() proto.Message { return &pluginjobv1.CpuStealSampleResult{} }},
	{Name: "http.probe", Version: 1, ResultKey: "response", Timeout: 35 * time.Second, PolicyTask: true,
		parameterLimit: MaxHTTPParameters, resultLimit: MaxHTTPResult,
		validate: validHTTPProbeResult, checkParameters: validHTTPProbeRequest, matchResult: matchHTTPProbe,
		newParameters: func() proto.Message { return &pluginjobv1.HttpProbeRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.HttpProbeResult{} }},
	{ID: pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE, Name: "cpuSteal.sample", Version: 1,
		ResultKey: "sample", Timeout: 15 * time.Second, parameters: 8, result: 6, validate: validCPU,
		newParameters: func() proto.Message { return &pluginjobv1.CpuStealSampleRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.CpuStealSampleResult{} }},
	{ID: pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT, Name: "ipqa.readSnapshot", Version: 1,
		ResultKey: "snapshot", Timeout: 15 * time.Second, parameters: 9, result: 7, validate: validIPQA,
		newParameters: func() proto.Message { return &pluginjobv1.IpqaReadSnapshotRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.IpqaReadSnapshotResult{} }},
	{ID: pluginjobv1.PluginTask_PLUGIN_TASK_MEDIA_UNLOCK_PROBE, Name: "mediaUnlock.probe", Version: 1,
		ResultKey: "services", Timeout: 90 * time.Second, parameters: 10, result: 8, validate: validMediaUnlock,
		checkParameters: validMediaUnlockParameters,
		matchResult: func(parameters, result proto.Message) bool {
			return MediaUnlockResultMatches(parameters.(*pluginjobv1.MediaUnlockProbeRequest), result.(*pluginjobv1.MediaUnlockProbeResult))
		},
		newParameters: func() proto.Message { return &pluginjobv1.MediaUnlockProbeRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.MediaUnlockProbeResult{} }},
	{Name: "ipqa.readArchive", Version: 1, ResultKey: "archive", Timeout: 15 * time.Second,
		validate: validIPQAArchiveResult, checkParameters: validIPQAArchiveRequest, matchResult: matchIPQAArchive,
		newParameters: func() proto.Message { return &pluginjobv1.IpqaArchiveRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.IpqaArchiveResult{} }},
	{Name: "sandbox.exec", Version: 1, ResultKey: "execution", Timeout: 185 * time.Second, PolicyTask: true,
		parameterLimit: MaxExecParameterBytes, resultLimit: MaxExecResultBytes,
		validate: validSandboxExecResult, checkParameters: validSandboxOfflineRequest,
		newParameters: func() proto.Message { return &pluginjobv1.SandboxExecRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.SandboxExecResult{} }},
	{Name: "sandbox.execNet", Version: 1, ResultKey: "execution", Timeout: 185 * time.Second, PolicyTask: true,
		parameterLimit: MaxExecParameterBytes, resultLimit: MaxExecResultBytes,
		validate: validSandboxExecResult, checkParameters: validSandboxNetworkRequest,
		newParameters: func() proto.Message { return &pluginjobv1.SandboxExecRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.SandboxExecResult{} }},
	{Name: "host.exec", Version: 1, ResultKey: "execution", Timeout: 185 * time.Second,
		parameterLimit: MaxExecParameterBytes, resultLimit: MaxExecResultBytes,
		validate: validHostExecResult, checkParameters: validHostExecRequest,
		newParameters: func() proto.Message { return &pluginjobv1.HostExecRequest{} },
		newResult:     func() proto.Message { return &pluginjobv1.HostExecResult{} }},
}

func ByID(id pluginjobv1.PluginTask) (Task, bool) {
	if id == pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED {
		return Task{}, false
	}
	for _, task := range tasks {
		if task.ID == id {
			return task, true
		}
	}
	return Task{}, false
}

// ByName resolves the original unversioned spelling to schema version 1.
// Callers selecting another version use ByKey.
func ByName(name string) (Task, bool) {
	return ByKey(TaskKey{Name: name, Version: 1})
}

func (t Task) Key() TaskKey { return TaskKey{t.Name, t.Version} }

func ByKey(key TaskKey) (Task, bool) {
	for _, task := range tasks {
		if task.Key() == key {
			return task, true
		}
	}
	return Task{}, false
}

func ByGrant(grant *pluginjobv1.PluginGrant) (Task, bool) {
	if grant.GetTaskRef() == nil {
		return ByID(grant.GetTask())
	}
	key, valid := KeyFromRef(grant.TaskRef)
	if !valid || grant.Task != pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED {
		return Task{}, false
	}
	return ByKey(key)
}

func (t Task) DecodeParameters(lease *pluginjobv1.PluginLease, input []byte) error {
	if len(input) > t.ParameterLimit() {
		return errors.New("plugin task parameters exceed the size limit")
	}
	parameters := t.newParameters()
	if err := protojson.Unmarshal(input, parameters); err != nil ||
		(t.checkParameters != nil && !t.checkParameters(parameters)) {
		return errors.New("invalid parameters for plugin task")
	}
	if lease.GetGrant().GetTaskRef() != nil {
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(parameters)
		if err != nil || len(data) > t.ParameterLimit() {
			return errors.New("plugin task parameters exceed the wire limit")
		}
		lease.Parameters, lease.TaskParameters = nil, append([]byte{}, data...)
		return nil
	}
	if t.parameters == 0 {
		return errors.New("task requires a versioned lease")
	}
	wire := lease.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.parameters)
	lease.TaskParameters = nil
	wire.Set(field, protoreflect.ValueOfMessage(parameters.ProtoReflect()))
	return nil
}

func (t Task) HasParameters(lease *pluginjobv1.PluginLease) bool {
	_, ok := t.Parameters(lease)
	return ok
}

func (t Task) Parameters(lease *pluginjobv1.PluginLease) (proto.Message, bool) {
	if lease.GetGrant().GetTaskRef() != nil {
		if lease.Parameters != nil || lease.TaskParameters == nil || len(lease.TaskParameters) > t.ParameterLimit() {
			return nil, false
		}
		value := t.newParameters()
		return value, decodeTaskMessage(lease.TaskParameters, value) &&
			(t.checkParameters == nil || t.checkParameters(value))
	}
	if lease.TaskParameters != nil || t.parameters == 0 {
		return nil, false
	}
	wire := lease.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.parameters)
	if !wire.Has(field) {
		return nil, false
	}
	value := wire.Get(field).Message()
	return value.Interface(), valuesKnown(value) && (t.checkParameters == nil || t.checkParameters(value.Interface()))
}

func (t Task) ParameterLimit() int {
	if t.parameterLimit != 0 {
		return t.parameterLimit
	}
	return MaxParameterBytes
}

func (t Task) ResultLimit() int {
	if t.resultLimit != 0 {
		return t.resultLimit
	}
	return MaxResultBytes
}

func (t Task) SetResult(report *pluginjobv1.ReportPluginJobRequest, result proto.Message) bool {
	return t.SetWireResult(report, result, false)
}

func (t Task) SetWireResult(report *pluginjobv1.ReportPluginJobRequest, result proto.Message, versioned bool) bool {
	if result == nil || !valuesKnown(result.ProtoReflect()) ||
		result.ProtoReflect().Descriptor() != t.newResult().ProtoReflect().Descriptor() || !t.validate(result) {
		return false
	}
	if versioned {
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(result)
		if err != nil || len(data) > t.ResultLimit() {
			return false
		}
		report.Result, report.TaskResult = nil, append([]byte{}, data...)
		return true
	}
	if t.result == 0 {
		return false
	}
	wire := report.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.result)
	report.TaskResult = nil
	wire.Set(field, protoreflect.ValueOfMessage(result.ProtoReflect()))
	return true
}

func (t Task) Result(report *pluginjobv1.ReportPluginJobRequest) (proto.Message, bool) {
	wire := report.ProtoReflect()
	if len(wire.GetUnknown()) != 0 {
		return nil, false
	}
	if report.TaskResult != nil {
		if report.Result != nil || len(report.TaskResult) > t.ResultLimit() {
			return nil, false
		}
		value := t.newResult()
		return value, decodeTaskMessage(report.TaskResult, value) && t.validate(value)
	}
	if t.result == 0 {
		return nil, false
	}
	field := wire.Descriptor().Fields().ByNumber(t.result)
	if !wire.Has(field) {
		return nil, false
	}
	value := wire.Get(field).Message()
	return value.Interface(), valuesKnown(value) && t.validate(value.Interface())
}

func (t Task) ResultMatches(lease *pluginjobv1.PluginLease, result proto.Message) bool {
	parameters, valid := t.Parameters(lease)
	return valid && (t.matchResult == nil || t.matchResult(parameters, result))
}

func decodeTaskMessage(data []byte, value proto.Message) bool {
	return (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(data, value) == nil && valuesKnown(value.ProtoReflect())
}

func valuesKnown(value protoreflect.Message) bool {
	if !value.IsValid() || len(value.GetUnknown()) != 0 {
		return false
	}
	known := true
	value.Range(func(field protoreflect.FieldDescriptor, fieldValue protoreflect.Value) bool {
		switch {
		case field.IsMap() && field.MapValue().Message() != nil:
			fieldValue.Map().Range(func(_ protoreflect.MapKey, item protoreflect.Value) bool {
				known = valuesKnown(item.Message())
				return known
			})
		case field.IsList() && field.Message() != nil:
			items := fieldValue.List()
			for i := 0; known && i < items.Len(); i++ {
				known = valuesKnown(items.Get(i).Message())
			}
		case field.Message() != nil && !field.IsMap():
			known = valuesKnown(fieldValue.Message())
		}
		return known
	})
	return known
}

func ValidJobDiagnostic(outcome pluginjobv1.JobOutcome, code pluginjobv1.JobError) bool {
	if outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
		return false
	}
	switch code {
	case pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED:
		return true // legacy agents and panel-generated outcomes
	case pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED, pluginjobv1.JobError_JOB_ERROR_TASK_UNSUPPORTED:
		return outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
	case pluginjobv1.JobError_JOB_ERROR_PROBE_FAILED, pluginjobv1.JobError_JOB_ERROR_INVALID_RESULT:
		return outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
	case pluginjobv1.JobError_JOB_ERROR_CANCELLED:
		return outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED
	case pluginjobv1.JobError_JOB_ERROR_DEADLINE_EXCEEDED:
		return outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED
	default:
		return false
	}
}

func validCPU(m proto.Message) bool {
	result := m.(*pluginjobv1.CpuStealSampleResult)
	return result.ObservedAt != nil && result.ObservedAt.CheckValid() == nil &&
		result.TotalTicks > 0 && result.StealTicks <= result.TotalTicks
}

func validIPQA(m proto.Message) bool {
	result := m.(*pluginjobv1.IpqaReadSnapshotResult)
	return result.ObservedAt != nil && result.ObservedAt.CheckValid() == nil &&
		ValidIPQASnapshot([]byte(result.SnapshotJson))
}

func ValidIPQASnapshot(data []byte) bool {
	if len(data) > MaxSnapshotBytes {
		return false
	}
	data = bytes.TrimSpace(data)
	return len(data) != 0 && data[0] == '{' && utf8.Valid(data) && json.Valid(data)
}
