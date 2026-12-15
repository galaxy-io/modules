// Package usage sends an install's anonymous daily usage report. A Reporter
// wakes hourly: once a UTC day has ended it claims that day in the app's
// store for a short lease, so only one process reports it, builds the app's
// report and sends it. A send that fails, or a process that stops before it
// sends, leaves the lease to expire, and the next wake on any process sends
// the day. Days missed while nothing ran are not sent later.
package usage

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

// Defaults for Config.
const (
	DefaultEndpoint  = "https://t.getgalaxy.io"
	DefaultPublicKey = "phc_BPK2aTkSX5UxPYdzLaaPn43FnXaWqvscGaHZ6mXVCDDL"
	DefaultInterval  = time.Hour
	DefaultLease     = 10 * time.Minute
)

// Event is the name every product's report is sent under.
const Event = "daily_report"

// Mode is what the process does with the report.
type Mode int

// The modes. ModeLog writes the report to the log instead of sending it.
const (
	ModeOn Mode = iota
	ModeOff
	ModeLog
)

// ModeFromEnv reads USAGE_DATA. Unset or on sends the report, log writes it
// to the log instead, and any other value turns it off.
func ModeFromEnv() Mode {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("USAGE_DATA"))) {
	case "", "on":
		return ModeOn
	case "log":
		return ModeLog
	default:
		return ModeOff
	}
}

// Deployment reports how the process runs: kubernetes, container or binary.
func Deployment() string {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return "kubernetes"
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return "container"
		}
	}
	return "binary"
}

// Install is the app's one install row.
type Install struct {
	ID         string
	CreatedAt  time.Time
	ReportedOn string
}

// Store keeps the install row in the app's own datastore. ClaimDay takes the
// day until the given time, unless it is reported or another lease on it is
// still running. CompleteDay marks the day reported.
type Store interface {
	LoadInstall(ctx context.Context) (Install, error)
	ClaimDay(ctx context.Context, day string, until time.Time) (bool, error)
	CompleteDay(ctx context.Context, day string) error
}

// Day is one UTC day.
type Day struct {
	Start time.Time
	End   time.Time
}

// DayOf returns the UTC day containing t.
func DayOf(t time.Time) Day {
	start := t.UTC().Truncate(24 * time.Hour)
	return Day{Start: start, End: start.Add(24 * time.Hour)}
}

// String is the day as YYYY-MM-DD.
func (d Day) String() string { return d.Start.Format(time.DateOnly) }

// BuildFunc returns the app's report for day. It must encode to a JSON
// object, whose keys are sent beside install, day and app.
type BuildFunc func(ctx context.Context, install Install, day Day) (any, error)

// Logger is satisfied by *slog.Logger.
type Logger interface {
	Info(msg string, args ...any)
	Debug(msg string, args ...any)
}

// Config describes the process sending the report.
type Config struct {
	Product   string
	Version   string
	Process   string
	Mode      Mode
	Log       Logger
	Endpoint  string
	PublicKey string
	Client    *http.Client
	Interval  time.Duration
	Lease     time.Duration
	Now       func() time.Time
}

// App is the build and how it runs.
type App struct {
	Product       string `json:"product"`
	Version       string `json:"version"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Deployment    string `json:"deployment"`
	Process       string `json:"process"`
	InstalledDays string `json:"installed_days"`
}

// Reporter sends one app's daily report.
type Reporter struct {
	cfg   Config
	store Store
	build BuildFunc
}

// New returns a Reporter for the app described by cfg.
func New(cfg Config, store Store, build BuildFunc) *Reporter {
	if cfg.Endpoint == "" {
		cfg.Endpoint = DefaultEndpoint
	}
	if cfg.PublicKey == "" {
		cfg.PublicKey = DefaultPublicKey
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Lease <= 0 {
		cfg.Lease = DefaultLease
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Reporter{cfg: cfg, store: store, build: build}
}

// Start reports any finished day now and then every interval, until ctx is
// cancelled. It returns at once.
func (r *Reporter) Start(ctx context.Context) {
	if r.store == nil || r.build == nil || r.cfg.Mode == ModeOff {
		return
	}
	r.info("anonymous usage data is on: one report a day, set USAGE_DATA=off to turn it off",
		"event.name", "usage_data.notice")
	go func() {
		r.report(ctx)
		ticker := time.NewTicker(r.cfg.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.report(ctx)
			}
		}
	}()
}

func (r *Reporter) sendable() bool {
	return r.cfg.PublicKey != "" && r.cfg.Endpoint != "" && r.cfg.Version != "" && !strings.HasPrefix(r.cfg.Version, "dev")
}

func (r *Reporter) report(ctx context.Context) {
	if r.cfg.Mode == ModeOn && !r.sendable() {
		return
	}
	install, err := r.store.LoadInstall(ctx)
	if err != nil {
		r.skipped(err)
		return
	}
	day := DayOf(r.cfg.Now().Add(-24 * time.Hour))
	if install.ReportedOn >= day.String() || !install.CreatedAt.Before(day.End) {
		return
	}
	report, err := r.build(ctx, install, day)
	if err != nil {
		r.skipped(err)
		return
	}
	payload, err := payload(r.cfg.PublicKey, install, day, r.app(install, day), report)
	if err != nil {
		r.skipped(err)
		return
	}
	claimed, err := r.store.ClaimDay(ctx, day.String(), r.cfg.Now().Add(r.cfg.Lease))
	if err != nil || !claimed {
		r.skipped(err)
		return
	}
	if r.cfg.Mode == ModeLog {
		r.info("usage report", "event.name", "usage_data.logged", "usage_data.payload", string(payload))
	} else if err := send(ctx, r.cfg.Client, r.cfg.Endpoint, payload); err != nil {
		r.skipped(err)
		return
	}
	if err := r.store.CompleteDay(ctx, day.String()); err != nil {
		r.skipped(err)
		return
	}
	if r.cfg.Mode == ModeOn {
		r.info("usage report sent", "event.name", "usage_data.sent", "usage_data.day", day.String())
	}
}

func (r *Reporter) app(install Install, day Day) App {
	return App{
		Product:       r.cfg.Product,
		Version:       r.cfg.Version,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Deployment:    Deployment(),
		Process:       r.cfg.Process,
		InstalledDays: DaysBucket(day.End.Sub(install.CreatedAt)),
	}
}

func (r *Reporter) info(msg string, args ...any) {
	if r.cfg.Log != nil {
		r.cfg.Log.Info(msg, args...)
	}
}

func (r *Reporter) skipped(err error) {
	if r.cfg.Log == nil {
		return
	}
	args := []any{"event.name", "usage_data.skipped"}
	if err != nil {
		args = append(args, "error", err.Error())
	}
	r.cfg.Log.Debug("usage report skipped", args...)
}
