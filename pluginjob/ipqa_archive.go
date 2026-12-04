package pluginjob

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/proto"
)

const MaxIPQAArchiveFiles = 256
const MaxIPQAArchiveSelection = 8
const MaxIPQAArchiveData = 46 << 10
const MaxIPQAAlertLine = 2048

const maxIPQAWindowSeconds = 8 * 24 * 60 * 60
const maxIPQAEpoch = 253402300799

func ValidIPQAArchiveKey(key *pluginjobv1.IpqaArchiveKey) bool {
	if key == nil || (key.IpFamily != 4 && key.IpFamily != 6) || len(key.Name) != 22 ||
		!strings.HasSuffix(key.Name, ".json") {
		return false
	}
	_, err := time.Parse("2006-01-02_150405", strings.TrimSuffix(key.Name, ".json"))
	return err == nil
}

func validIPQAArchiveRequest(value proto.Message) bool {
	request := value.(*pluginjobv1.IpqaArchiveRequest)
	switch op := request.Operation.(type) {
	case *pluginjobv1.IpqaArchiveRequest_Alerts:
		window := op.Alerts
		return window != nil && window.StartEpoch > 0 && window.EndEpoch >= window.StartEpoch &&
			window.EndEpoch <= maxIPQAEpoch && window.EndEpoch-window.StartEpoch <= maxIPQAWindowSeconds
	case *pluginjobv1.IpqaArchiveRequest_List:
		return op.List
	case *pluginjobv1.IpqaArchiveRequest_Read:
		if op.Read == nil || len(op.Read.Files) == 0 || len(op.Read.Files) > MaxIPQAArchiveSelection {
			return false
		}
		return distinctIPQAKeys(op.Read.Files)
	default:
		return false
	}
}

func distinctIPQAKeys(keys []*pluginjobv1.IpqaArchiveKey) bool {
	type identity struct {
		family uint32
		name   string
	}
	seen := make(map[identity]bool, len(keys))
	for _, key := range keys {
		if !ValidIPQAArchiveKey(key) {
			return false
		}
		id := identity{key.IpFamily, key.Name}
		if seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func validIPQAArchiveResult(value proto.Message) bool {
	result := value.(*pluginjobv1.IpqaArchiveResult)
	if result.ObservedAt == nil || result.ObservedAt.CheckValid() != nil {
		return false
	}
	switch op := result.Operation.(type) {
	case *pluginjobv1.IpqaArchiveResult_Alerts:
		if op.Alerts == nil || len(op.Alerts.Alerts) > MaxIPQAArchiveFiles ||
			(!op.Alerts.LogPresent && len(op.Alerts.Alerts) != 0) {
			return false
		}
		size := 0
		for _, line := range op.Alerts.Alerts {
			if line == nil || line.Epoch <= 0 || line.Epoch > maxIPQAEpoch || len(line.Line) == 0 ||
				len(line.Line) > MaxIPQAAlertLine || !utf8.ValidString(line.Line) ||
				strings.ContainsAny(line.Line, "\r\n\x00") || strings.Count(line.Line, "|") < 2 {
				return false
			}
			size += len(line.Line)
		}
		return size <= MaxIPQAArchiveData
	case *pluginjobv1.IpqaArchiveResult_List:
		return validIPQAEntries(op.List, MaxIPQAArchiveFiles, false)
	case *pluginjobv1.IpqaArchiveResult_Read:
		return validIPQAEntries(op.Read, MaxIPQAArchiveSelection, true)
	default:
		return false
	}
}

func validIPQAEntries(value *pluginjobv1.IpqaArchiveEntries, count int, read bool) bool {
	if value == nil || len(value.Entries) > count {
		return false
	}
	var keys []*pluginjobv1.IpqaArchiveKey
	size := 0
	for _, entry := range value.Entries {
		if entry == nil || entry.Size == 0 || entry.Size > MaxSnapshotBytes || entry.ModifiedEpoch <= 0 || entry.ModifiedEpoch > maxIPQAEpoch {
			return false
		}
		if read {
			if int(entry.Size) != len(entry.Json) || !ValidIPQASnapshot([]byte(entry.Json)) {
				return false
			}
			size += len(entry.Json)
		} else if entry.Json != "" {
			return false
		}
		keys = append(keys, entry.Key)
	}
	return size <= MaxIPQAArchiveData && distinctIPQAKeys(keys)
}

func matchIPQAArchive(parameters, response proto.Message) bool {
	request := parameters.(*pluginjobv1.IpqaArchiveRequest)
	result := response.(*pluginjobv1.IpqaArchiveResult)
	switch op := request.Operation.(type) {
	case *pluginjobv1.IpqaArchiveRequest_Alerts:
		alerts := result.GetAlerts()
		return alerts != nil && !slices.ContainsFunc(alerts.Alerts, func(alert *pluginjobv1.IpqaAlertLine) bool {
			return alert.Epoch < op.Alerts.StartEpoch || alert.Epoch > op.Alerts.EndEpoch
		})
	case *pluginjobv1.IpqaArchiveRequest_List:
		return result.GetList() != nil
	case *pluginjobv1.IpqaArchiveRequest_Read:
		read := result.GetRead()
		if read == nil || len(read.Entries) != len(op.Read.Files) {
			return false
		}
		return !slices.ContainsFunc(read.Entries, func(entry *pluginjobv1.IpqaArchiveEntry) bool {
			return !slices.ContainsFunc(op.Read.Files, func(file *pluginjobv1.IpqaArchiveKey) bool {
				return proto.Equal(file, entry.Key)
			})
		})
	default:
		return false
	}
}
