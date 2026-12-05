package pluginjob

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/proto"
)

var mediaUnlockGroups = [...]string{"Globe", "Taiwan", "HongKong", "Japan", "Korea", "NorthAmerica", "SouthAmerica", "Europe", "Africa", "SouthEastAsia", "Oceania", "AI"}
var mediaUnlockRegion = regexp.MustCompile(`^[A-Z0-9_-]{0,12}$`)

func MediaUnlockGroupName(group uint32) string {
	if group >= uint32(len(mediaUnlockGroups)) {
		return ""
	}
	return mediaUnlockGroups[group]
}

func validMediaUnlockParameters(message proto.Message) bool {
	request := message.(*pluginjobv1.MediaUnlockProbeRequest)
	if (request.IpMode != 0 && request.IpMode != 4 && request.IpMode != 6) || len(request.Groups) == 0 || len(request.Groups) > len(mediaUnlockGroups) {
		return false
	}
	var seen [len(mediaUnlockGroups)]bool
	for _, group := range request.Groups {
		if MediaUnlockGroupName(group) == "" || seen[group] {
			return false
		}
		seen[group] = true
	}
	return true
}

func validMediaUnlock(message proto.Message) bool {
	result := message.(*pluginjobv1.MediaUnlockProbeResult)
	if result.ObservedAt == nil || result.ObservedAt.CheckValid() != nil || len(result.Services) == 0 || len(result.Services) > 768 {
		return false
	}
	type serviceKey struct {
		group, family     uint32
		service, subgroup string
	}
	seen := make(map[serviceKey]struct{}, len(result.Services))
	for _, service := range result.Services {
		if service == nil || len(service.ProtoReflect().GetUnknown()) != 0 || MediaUnlockGroupName(service.Group) == "" ||
			(service.IpFamily != 4 && service.IpFamily != 6) || !validMediaServiceName(service.Service) ||
			!mediaUnlockRegion.MatchString(service.Subgroup) || !mediaUnlockRegion.MatchString(service.Region) ||
			service.Status < pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE || service.Status > pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_ERROR {
			return false
		}
		key := serviceKey{service.Group, service.IpFamily, service.Service, service.Subgroup}
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

// MediaUnlockResultMatches binds results to the lease's requested groups and
// address family. In automatic mode either family may be absent.
func MediaUnlockResultMatches(request *pluginjobv1.MediaUnlockProbeRequest, result *pluginjobv1.MediaUnlockProbeResult) bool {
	if request == nil || result == nil {
		return false
	}
	for _, service := range result.Services {
		if service == nil || !slices.Contains(request.Groups, service.Group) || (request.IpMode != 0 && request.IpMode != service.IpFamily) {
			return false
		}
	}
	return true
}

func validMediaServiceName(name string) bool {
	if len(name) == 0 || len(name) > 96 || strings.TrimSpace(name) != name || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if !unicode.IsGraphic(r) || strings.ContainsRune("{}[]<>\"\\", r) {
			return false
		}
	}
	return true
}
