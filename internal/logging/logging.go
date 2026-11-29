// Package logging routes every logging facility used by this project and its
// dependencies (stdlib log, hclog, klog/logr) through logrus, so that all output
// shares the same format, level and destination.
package logging

import (
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"strings"

	"github.com/go-logr/logr"
	"github.com/hashicorp/go-hclog"
	log "github.com/sirupsen/logrus"
	"k8s.io/klog/v2"
)

// RedirectAll redirects the stdlib logger and klog (used by client-go) to logrus.
// Call it after the logrus formatter, output and level have been configured.
func RedirectAll() {
	stdlog.SetFlags(0)
	stdlog.SetOutput(stdlogWriter{})

	// klog filters by its own verbosity before handing records to the sink, so
	// derive it from the logrus level.
	verbosity := "0"
	switch {
	case log.IsLevelEnabled(log.TraceLevel):
		verbosity = "6"
	case log.IsLevelEnabled(log.DebugLevel):
		verbosity = "2"
	}
	fs := flag.NewFlagSet("klog", flag.ContinueOnError)
	klog.InitFlags(fs)
	_ = fs.Set("v", verbosity)
	klog.SetLogger(logr.New(&logrSink{entry: log.NewEntry(log.StandardLogger())}))
}

// stdlogWriter synchronously forwards stdlib log lines to logrus.
type stdlogWriter struct{}

func (stdlogWriter) Write(p []byte) (int, error) {
	log.Info(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// HCLog returns an hclog.Logger that forwards all records to logrus.
func HCLog(name string) hclog.Logger {
	logger := hclog.NewInterceptLogger(&hclog.LoggerOptions{
		Name:   name,
		Level:  hclog.Trace, // filtering is done by logrus
		Output: io.Discard,
	})
	logger.RegisterSink(hclogSink{})
	return logger
}

type hclogSink struct{}

func (hclogSink) Accept(name string, level hclog.Level, msg string, args ...interface{}) {
	entry := log.WithFields(pairsToFields(args))
	if name != "" {
		entry = entry.WithField("logger", name)
	}
	switch level {
	case hclog.Trace:
		entry.Trace(msg)
	case hclog.Debug:
		entry.Debug(msg)
	case hclog.Warn:
		entry.Warn(msg)
	case hclog.Error:
		entry.Error(msg)
	default:
		entry.Info(msg)
	}
}

// logrSink implements logr.LogSink on top of logrus.
// klog verbosity levels > 0 are logged at debug level, >= 4 at trace level.
type logrSink struct {
	entry *log.Entry
	name  string
}

func (s *logrSink) Init(logr.RuntimeInfo) {}

func (s *logrSink) Enabled(level int) bool {
	return s.entry.Logger.IsLevelEnabled(logrLevel(level))
}

func (s *logrSink) Info(level int, msg string, keysAndValues ...interface{}) {
	s.entry.WithFields(pairsToFields(keysAndValues)).Log(logrLevel(level), msg)
}

func (s *logrSink) Error(err error, msg string, keysAndValues ...interface{}) {
	s.entry.WithFields(pairsToFields(keysAndValues)).WithError(err).Error(msg)
}

func (s *logrSink) WithValues(keysAndValues ...interface{}) logr.LogSink {
	return &logrSink{entry: s.entry.WithFields(pairsToFields(keysAndValues)), name: s.name}
}

func (s *logrSink) WithName(name string) logr.LogSink {
	if s.name != "" {
		name = s.name + "." + name
	}
	return &logrSink{entry: s.entry.WithField("logger", name), name: name}
}

func logrLevel(level int) log.Level {
	switch {
	case level <= 0:
		return log.InfoLevel
	case level < 4:
		return log.DebugLevel
	default:
		return log.TraceLevel
	}
}

func pairsToFields(keysAndValues []interface{}) log.Fields {
	fields := log.Fields{}
	for i := 0; i < len(keysAndValues); i += 2 {
		key := fmt.Sprint(keysAndValues[i])
		if i+1 < len(keysAndValues) {
			fields[key] = keysAndValues[i+1]
		} else {
			fields[key] = "(MISSING)"
		}
	}
	return fields
}
