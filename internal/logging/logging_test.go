package logging

import (
	"bytes"
	stdlog "log"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	"k8s.io/klog/v2"
)

func TestRedirectsToLogrus(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.SetFormatter(&log.TextFormatter{DisableColors: true, DisableTimestamp: true})
	log.SetLevel(log.DebugLevel)
	RedirectAll()

	HCLog("vault").Warn("hclog message", "key", "value")
	klog.InfoS("klog message", "lease", "x")
	klog.V(2).Info("klog verbose")
	stdlog.Print("stdlib message")
	klog.Flush()

	out := buf.String()
	for _, want := range []string{
		`level=warning msg="hclog message" key=value logger=vault`,
		`level=info msg="klog message" lease=x`,
		`level=debug msg="klog verbose"`,
		`stdlib message`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}
}
