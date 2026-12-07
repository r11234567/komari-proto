package pluginjob

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	MaxExecCommandBytes   = 8 << 10
	MaxExecTimeoutSeconds = 180
	MaxExecOutputBytes    = 128 << 10
	MaxExecParameterBytes = 12 << 10
	MaxExecResultBytes    = 192 << 10
	MaxExecExportNames    = 8
)

func validExecCommand(command string, timeoutSeconds uint32) bool {
	if len(command) == 0 || len(command) > MaxExecCommandBytes ||
		strings.ContainsRune(command, '\x00') || !utf8.ValidString(command) ||
		strings.TrimSpace(command) == "" {
		return false
	}
	return timeoutSeconds <= MaxExecTimeoutSeconds
}

func validExecScratchScope(scope string) bool {
	if scope == "" {
		return true
	}
	if len(scope) > 64 {
		return false
	}
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLower && !isDigit {
				return false
			}
			continue
		}
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// NormalizeScratchScope maps any plugin short name into a collision-free
// identifier accepted by validExecScratchScope.
func NormalizeScratchScope(pluginID string) string {
	trimmed := strings.TrimSpace(pluginID)
	if trimmed == "" {
		return ""
	}
	if validExecScratchScope(trimmed) {
		return trimmed
	}
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-':
			b.WriteByte(c)
		default:
			b.WriteByte('-')
		}
	}
	prefix := strings.TrimLeft(b.String(), "-")
	if prefix == "" {
		prefix = "p"
	} else if c := prefix[0]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		prefix = "p-" + prefix
	}
	if len(prefix) > 48 {
		prefix = prefix[:48]
	}
	prefix = strings.TrimRight(prefix, "-")
	if prefix == "" {
		prefix = "p"
	}
	sum := sha256.Sum256([]byte(trimmed))
	return prefix + "-" + hex.EncodeToString(sum[:])[:12]
}

func validExecExportNames(names []string) bool {
	if len(names) > MaxExecExportNames {
		return false
	}
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if !ValidExportName(name) {
			return false
		}
		if _, dup := seen[name]; dup {
			return false
		}
		seen[name] = struct{}{}
	}
	return true
}

func validSandboxOfflineRequest(value proto.Message) bool {
	req := value.(*pluginjobv1.SandboxExecRequest)
	return validExecCommand(req.Command, req.TimeoutSeconds) &&
		validExecExportNames(req.ExportNames) &&
		validExecScratchScope(req.ScratchScope) &&
		(req.NetworkMode == pluginjobv1.SandboxNetworkMode_SANDBOX_NETWORK_MODE_UNSPECIFIED ||
			req.NetworkMode == pluginjobv1.SandboxNetworkMode_SANDBOX_NETWORK_MODE_NONE)
}

func validSandboxNetworkRequest(value proto.Message) bool {
	req := value.(*pluginjobv1.SandboxExecRequest)
	return validExecCommand(req.Command, req.TimeoutSeconds) &&
		validExecExportNames(req.ExportNames) &&
		validExecScratchScope(req.ScratchScope) &&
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
