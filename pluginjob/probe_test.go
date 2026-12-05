package pluginjob

import (
	"fmt"
	"strings"
	"testing"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

func TestHTTPProbeWireBoundsAndSessionDependencies(t *testing.T) {
	task, known := ByName("http.probe")
	if !known || !task.PolicyTask {
		t.Fatal("missing policy controlled HTTP task")
	}
	lease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: task.Key().Ref()}}
	valid := `{"steps":[{"id":"auth","url":"https://test.example/auth","method":"GET","ipFamily":4,"session":"s","extractTokenField":"token"},{"id":"data","url":"https://test.example/data","method":"POST","ipFamily":4,"session":"s","bearerFromStep":"auth"}]}`
	if err := task.DecodeParameters(lease, []byte(valid)); err != nil || !task.HasParameters(lease) {
		t.Fatalf("valid dependency rejected: %v", err)
	}
	for name, invalid := range map[string]string{
		"cross origin":        strings.Replace(valid, "test.example/data", "other.example/data", 1),
		"untrusted scheme":    strings.Replace(valid, "https://", "http://", 1),
		"forward reference":   strings.Replace(valid, `"bearerFromStep":"auth"`, `"bearerFromStep":"future"`, 1),
		"missing step family": strings.Replace(valid, `"ipFamily":4,`, ``, 1),
		"unbounded body":      strings.Replace(valid, `"method":"POST",`, `"method":"POST","body":"`+strings.Repeat("YWFh", MaxHTTPBody/3+1)+`",`, 1),
		"arbitrary header":    strings.Replace(valid, `"method":"GET",`, `"method":"GET","headers":{"Authorization":"secret"},`, 1),
		"extra port":          strings.Replace(valid, "test.example/auth", "test.example:9000/auth", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := task.DecodeParameters(lease, []byte(invalid)); err == nil {
				t.Fatal("invalid HTTP probe parameters accepted")
			}
		})
	}
	step := `{"id":"i%d","url":"https://test.example","method":"GET","ipFamily":4}`
	steps := make([]string, MaxHTTPExchanges)
	for i := range steps {
		steps[i] = fmt.Sprintf(step, i)
	}
	batch := func(steps []string) []byte { return []byte(`{"steps":[` + strings.Join(steps, ",") + `]}`) }
	if err := task.DecodeParameters(lease, batch(steps)); err != nil || !task.HasParameters(lease) {
		t.Fatalf("64-step batch rejected: %v", err)
	}
	if err := task.DecodeParameters(lease, batch(append(steps, fmt.Sprintf(step, MaxHTTPExchanges)))); err == nil {
		t.Fatal("oversized step count accepted")
	}
}
