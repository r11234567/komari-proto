package pluginjob

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/proto"
)

const MaxHTTPExchanges = 64
const MaxHTTPBody = 8 << 10
const MaxHTTPParameters = 128 << 10
const MaxHTTPResult = 512 << 10

var probeLabel = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

var probeHostLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

const MaxExportReadBytes = 32 << 10

func ValidExportName(name string) bool { return probeLabel.MatchString(name) }

func validExportReadRequest(value proto.Message) bool {
	r := value.(*pluginjobv1.ExportReadRequest)
	return ValidExportName(r.ExportName) && r.RelativePath != "" && r.RelativePath != "." && r.RelativePath != ".." &&
		len(r.RelativePath) <= 384 && !strings.ContainsAny(r.RelativePath, "\\:") && !strings.ContainsFunc(r.RelativePath, unicode.IsControl) &&
		!path.IsAbs(r.RelativePath) && path.Clean(r.RelativePath) == r.RelativePath && !strings.HasPrefix(r.RelativePath, "../")
}

func validExportReadResult(value proto.Message) bool {
	r := value.(*pluginjobv1.ExportReadResult)
	if r.Error != "" {
		return r.Error == "unavailable" && !r.Truncated && len(r.Contents) == 0
	}
	return len(r.Contents) <= MaxExportReadBytes
}

func validTCPProbeRequest(value proto.Message) bool {
	request := value.(*pluginjobv1.TcpProbeRequest)
	if (request.Port != 80 && request.Port != 443) || (request.IpFamily != 4 && request.IpFamily != 6) || len(request.Host) > 253 {
		return false
	}
	if address, err := netip.ParseAddr(request.Host); err == nil {
		return address.Zone() == "" && address.Unmap().Is4() == (request.IpFamily == 4)
	}
	for _, label := range strings.Split(strings.TrimSuffix(request.Host, "."), ".") {
		if !probeHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validTCPProbeResult(value proto.Message) bool {
	result := value.(*pluginjobv1.TcpProbeResult)
	if result.Reachable {
		return result.Error == "" && result.LatencyMs <= 10000
	}
	switch result.Error {
	case "network", "policy", "timeout":
		return result.LatencyMs == 0
	default:
		return false
	}
}

func ValidProbeURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 || strings.ContainsFunc(raw, unicode.IsControl) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || u.Hostname() == "" ||
		(u.Scheme != "http" && u.Scheme != "https") || strings.Contains(u.Hostname(), "%") {
		return false
	}
	port := u.Port()
	return port == "" || (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443")
}

func ValidProbeHeader(key string) bool {
	switch strings.ToLower(key) {
	case "user-agent", "accept", "accept-language", "content-type":
		return true
	default:
		return false
	}
}

func validProbeHeaderValues(headers map[string]string, response bool) bool {
	seen := make(map[string]bool, len(headers))
	for k, v := range headers {
		key := strings.ToLower(k)
		if seen[key] || len(v) > 2048 || strings.ContainsFunc(v, unicode.IsControl) {
			return false
		}
		seen[key] = true
		if response {
			switch key {
			case "location", "content-type", "content-language":
			default:
				return false
			}
		} else if !ValidProbeHeader(key) {
			return false
		}
	}
	return true
}

func validHTTPProbeRequest(value proto.Message) bool {
	request := value.(*pluginjobv1.HttpProbeRequest)
	if len(request.Steps) == 0 || len(request.Steps) > MaxHTTPExchanges {
		return false
	}
	seen := make(map[string]bool, len(request.Steps))
	tokenSources := make(map[string]*pluginjobv1.HttpProbeStep)
	for _, s := range request.Steps {
		if s == nil || !probeLabel.MatchString(s.Id) || seen[s.Id] ||
			(s.Session != "" && !probeLabel.MatchString(s.Session)) ||
			(s.IpFamily != 4 && s.IpFamily != 6) || s.MaxRedirects > 5 ||
			!ValidProbeURL(s.Url) || !validProbeHeaderValues(s.Headers, false) || len(s.Body) > MaxHTTPBody {
			return false
		}
		if s.ExtractTokenField != "" {
			if s.Session == "" || !strings.HasPrefix(s.Url, "https://") || !probeLabel.MatchString(s.ExtractTokenField) {
				return false
			}
			tokenSources[s.Id] = s
		}
		if s.BearerFromStep != "" {
			previous := tokenSources[s.BearerFromStep]
			if previous == nil || previous == s || previous.Session != s.Session || previous.IpFamily != s.IpFamily ||
				!SameProbeOrigin(previous.Url, s.Url) {
				return false
			}
		}
		seen[s.Id] = true
		switch s.Method {
		case "GET", "HEAD":
			if len(s.Body) != 0 {
				return false
			}
		case "POST":
		default:
			return false
		}
	}
	return true
}

func validHTTPProbeResult(value proto.Message) bool {
	result := value.(*pluginjobv1.HttpProbeResult)
	if len(result.Items) == 0 || len(result.Items) > MaxHTTPExchanges {
		return false
	}
	seen := make(map[string]bool, len(result.Items))
	hops := 0
	for _, item := range result.Items {
		if item == nil || !probeLabel.MatchString(item.Id) || seen[item.Id] || len(item.Hops) > 6 ||
			len(item.Body) > MaxHTTPBody || (len(item.Hops) == 0 && item.Error == "") {
			return false
		}
		switch item.Error {
		case "", "network", "policy", "timeout", "budget", "redirect", "dependency":
		default:
			return false
		}
		seen[item.Id] = true
		hops += len(item.Hops)
		for _, hop := range item.Hops {
			if hop == nil || !ValidProbeURL(hop.Url) || hop.Status < 100 || hop.Status > 599 ||
				!validProbeHeaderValues(hop.Headers, true) {
				return false
			}
		}
	}
	return hops <= MaxHTTPExchanges
}

func SameProbeOrigin(first, second string) bool {
	a, err := url.Parse(first)
	if err != nil {
		return false
	}
	b, err := url.Parse(second)
	if err != nil {
		return false
	}
	port := func(u *url.URL) string {
		if value := u.Port(); value != "" {
			return value
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func matchHTTPProbe(parameters, result proto.Message) bool {
	request := parameters.(*pluginjobv1.HttpProbeRequest)
	report := result.(*pluginjobv1.HttpProbeResult)
	if len(request.Steps) != len(report.Items) {
		return false
	}
	for i, step := range request.Steps {
		item := report.Items[i]
		if item.Id != step.Id || len(item.Hops) > 1+int(step.MaxRedirects) {
			return false
		}
	}
	return true
}
