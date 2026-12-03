// Package pluginjob defines the shared contract for trusted Agent tasks.
package pluginjob

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const MaxSnapshotBytes = 16 << 10

type Task struct {
	ID        pluginjobv1.PluginTask
	Name      string
	Version   uint32
	ResultKey string
	Timeout   time.Duration

	parameters protoreflect.FieldNumber
	result     protoreflect.FieldNumber
	validate   func(proto.Message) bool
	checkParameters func(proto.Message) bool
}

var tasks = [...]Task{
	{ID: pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE, Name: "cpuSteal.sample", Version: 1,
		ResultKey: "sample", Timeout: 15 * time.Second, parameters: 8, result: 6, validate: validCPU},
	{ID: pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT, Name: "ipqa.readSnapshot", Version: 1,
		ResultKey: "snapshot", Timeout: 15 * time.Second, parameters: 9, result: 7, validate: validIPQA},
	{ID: pluginjobv1.PluginTask_PLUGIN_TASK_MEDIA_UNLOCK_PROBE, Name: "mediaUnlock.probe", Version: 1,
		ResultKey: "services", Timeout: 90 * time.Second, parameters: 10, result: 8, validate: validMediaUnlock,
		checkParameters: validMediaUnlockParameters},
}

func ByID(id pluginjobv1.PluginTask) (Task, bool) {
	for _, task := range tasks {
		if task.ID == id {
			return task, true
		}
	}
	return Task{}, false
}

func ByName(name string) (Task, bool) {
	for _, task := range tasks {
		if task.Name == name {
			return task, true
		}
	}
	return Task{}, false
}

func (t Task) DecodeParameters(lease *pluginjobv1.PluginLease, input []byte) error {
	if len(input) > 4096 {
		return errors.New("plugin task parameters exceed the size limit")
	}
	wire := lease.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.parameters)
	parameters := wire.NewField(field).Message()
	if err := protojson.Unmarshal(input, parameters.Interface()); err != nil ||
		(t.checkParameters != nil && !t.checkParameters(parameters.Interface())) {
		return errors.New("invalid parameters for plugin task")
	}
	wire.Set(field, protoreflect.ValueOfMessage(parameters))
	return nil
}

func (t Task) HasParameters(lease *pluginjobv1.PluginLease) bool {
	wire := lease.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.parameters)
	if !wire.Has(field) {
		return false
	}
	value := wire.Get(field).Message()
	return value.IsValid() && len(value.GetUnknown()) == 0 &&
		(t.checkParameters == nil || t.checkParameters(value.Interface()))
}

func (t Task) SetResult(report *pluginjobv1.ReportPluginJobRequest, result proto.Message) bool {
	wire := report.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.result)
	if result == nil || !result.ProtoReflect().IsValid() ||
		result.ProtoReflect().Descriptor() != field.Message() || !t.validate(result) {
		return false
	}
	wire.Set(field, protoreflect.ValueOfMessage(result.ProtoReflect()))
	return true
}

func (t Task) Result(report *pluginjobv1.ReportPluginJobRequest) (proto.Message, bool) {
	wire := report.ProtoReflect()
	field := wire.Descriptor().Fields().ByNumber(t.result)
	if !wire.Has(field) || len(wire.GetUnknown()) != 0 {
		return nil, false
	}
	value := wire.Get(field).Message()
	return value.Interface(), value.IsValid() && len(value.GetUnknown()) == 0 && t.validate(value.Interface())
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
