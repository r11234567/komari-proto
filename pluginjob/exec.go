package pluginjob

import (
	"strings"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	MaxExecCommandBytes   = 8 << 10
	MaxExecTimeoutSeconds = 60
	MaxExecOutputBytes    = 64 << 10
	MaxExecParameterBytes = 12 << 10
	MaxExecResultBytes    = 96 << 10
)

func validExecCommand(command string, timeoutSeconds uint32) bool {
	if len(command) == 0 || len(command) > MaxExecCommandBytes ||
		strings.ContainsRune(command, '\x00') || !utf8.ValidString(command) ||
		strings.TrimSpace(command) == "" {
		return false
	}
	return timeoutSeconds <= MaxExecTimeoutSeconds
}

func validSandboxOfflineRequest(value proto.Message) bool {
	req := value.(*pluginjobv1.SandboxExecRequest)
	return validExecCommand(req.Command, req.TimeoutSeconds) &&
		(req.NetworkMode == pluginjobv1.SandboxNetworkMode_SANDBOX_NETWORK_MODE_UNSPECIFIED ||
			req.NetworkMode == pluginjobv1.SandboxNetworkMode_SANDBOX_NETWORK_MODE_NONE)
}

func validSandboxNetworkRequest(value proto.Message) bool {
	req := value.(*pluginjobv1.SandboxExecRequest)
	return validExecCommand(req.Command, req.TimeoutSeconds) &&
		(req.NetworkMode == pluginjobv1.SandboxNetworkMode_SANDBOX_NETWORK_MODE_UNSPECIFIED ||
			req.NetworkMode == pluginjobv1.SandboxNetworkMode_SANDBOX_NETWORK_MODE_EGRESS)
}

func validHostExecRequest(value proto.Message) bool {
	req := value.(*pluginjobv1.HostExecRequest)
	return validExecCommand(req.Command, req.TimeoutSeconds)
}

func validExecOutcomeFields(observedAt *timestamppb.Timestamp, stdout, stderr string) bool {
	return observedAt != nil && observedAt.CheckValid() == nil &&
		utf8.ValidString(stdout) && utf8.ValidString(stderr) &&
		len(stdout)+len(stderr) <= MaxExecOutputBytes
}

func validSandboxExecResult(value proto.Message) bool {
	res := value.(*pluginjobv1.SandboxExecResult)
	return validExecOutcomeFields(res.ObservedAt, res.Stdout, res.Stderr)
}

func validHostExecResult(value proto.Message) bool {
	res := value.(*pluginjobv1.HostExecResult)
	return validExecOutcomeFields(res.ObservedAt, res.Stdout, res.Stderr)
}
