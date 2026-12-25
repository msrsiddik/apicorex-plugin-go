package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// What Core can tell a plugin back, beyond "you are still registered": the
// version of the database config an operator set for it in the gateway
// dashboard, and a command — reload or restart. The wire format is in
// PLUGIN_GUIDE.md ("Database connection from Core"); this file is the Go side
// of it, and needs no database driver. The pool itself lives in the pgdb
// subpackage, which attaches itself here through DBHook.

// DBConfig is a plugin's database connection as Core hands it out.
type DBConfig struct {
	DSN             string
	MaxOpen         int
	MaxIdle         int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
	Version         int64
}

// ErrDBNotConfigured means Core has no database connection for this plugin:
// nothing set in the dashboard, neither for it nor as the default.
var ErrDBNotConfigured = errors.New("no database connection is configured for this plugin in Core")

// FetchDBConfig asks Core for this plugin's database connection, once.
//
// It is meant to be called before Run — the pool comes before registration —
// so it authenticates with the API key rather than a plugin token. Callers
// retry; see pgdb.Open.
func (p *Plugin) FetchDBConfig(ctx context.Context) (DBConfig, error) {
	body, _ := json.Marshal(map[string]string{"api_key": p.cfg.APIKey, "plugin": p.cfg.Name})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.CoreURL+"/_core/config/db", bytes.NewReader(body))
	if err != nil {
		return DBConfig{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return DBConfig{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return DBConfig{}, ErrDBNotConfigured
	}
	if resp.StatusCode != http.StatusOK {
		// Core's error text is safe to log — it never contains the DSN.
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return DBConfig{}, fmt.Errorf("core refused database config (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var r struct {
		DSN                string `json:"dsn"`
		MaxOpen            int    `json:"max_open"`
		MaxIdle            int    `json:"max_idle"`
		ConnMaxLifetimeSec int    `json:"conn_max_lifetime_s"`
		ConnMaxIdleSec     int    `json:"conn_max_idle_s"`
		Version            int64  `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return DBConfig{}, fmt.Errorf("decode database config: %w", err)
	}
	if r.DSN == "" {
		return DBConfig{}, ErrDBNotConfigured
	}
	return DBConfig{
		DSN:             r.DSN,
		MaxOpen:         r.MaxOpen,
		MaxIdle:         r.MaxIdle,
		ConnMaxLifetime: time.Duration(r.ConnMaxLifetimeSec) * time.Second,
		ConnMaxIdleTime: time.Duration(r.ConnMaxIdleSec) * time.Second,
		Version:         r.Version,
	}, nil
}

// DB sources a plugin reports on its heartbeat.
const (
	DBSourceCore = "core"
	DBSourceEnv  = "env"
)

// DBHook is how a database pool takes part in heartbeats. pgdb.DB implements
// it; attach one with AttachDB.
type DBHook interface {
	// DBState is what the heartbeat reports: DBSourceCore with the config
	// version in use, or DBSourceEnv.
	DBState() (source string, version int64)
	// Reload fetches the config again and swaps pools, keeping the old pool
	// if the new one does not work. ErrRestartToReload means the pool cannot
	// be swapped in place.
	Reload(ctx context.Context) error
}

// ErrRestartToReload is what a DBHook returns when its pool is held by
// something that cannot be re-pointed (an ORM client built on it, say). An
// explicit reload command then restarts the plugin instead; a config change
// noticed on a heartbeat waits for the operator, since restarting on every
// save would be a surprise.
var ErrRestartToReload = errors.New("pool cannot be swapped in place; restart to apply")

// AttachDB connects a pool to the heartbeat. Call before Run.
func (p *Plugin) AttachDB(h DBHook) { p.db = h }

// Restarting reports whether Run returned because Core asked for a restart.
// main need do nothing different — returning from main lets the process
// supervisor start it again — but may want to say so in its log.
func (p *Plugin) Restarting() bool { return p.restarting.Load() }

// Stopping is done once Run has been told to end: its context is over, or
// Core asked for a restart. A handler that holds a request open on purpose (a
// long poll) should let it go then: Run waits up to five seconds for the
// requests under way, and the plugin is away for that much longer. Ordinary
// requests need not look at it; they are given that time to finish.
func (p *Plugin) Stopping() context.Context { return p.stopping }

// heartbeatReply is Core's answer to a heartbeat. An older Core sends only
// acknowledged, which leaves both of these zero: nothing to do.
type heartbeatReply struct {
	ConfigVersion   int64      `json:"config_version"`
	SettingsVersion int64      `json:"settings_version"`
	HeaderSigning   *sigAdvert `json:"header_signing"`
	AcceptShared    *bool      `json:"accept_shared_key"`
	Command         *struct {
		ID   int64  `json:"id"`
		Kind string `json:"kind"`
	} `json:"command"`
}

// reloadTimeout bounds one reload: fetching the config and checking the new
// pool. The heartbeat waits for it, so it must end well before Core starts to
// think the plugin has gone quiet.
const reloadTimeout = 20 * time.Second

// handleReply acts on what Core said. It runs on the heartbeat goroutine, so
// reloads never overlap and a slow one delays the next heartbeat rather than
// racing it.
func (p *Plugin) handleReply(ctx context.Context, r heartbeatReply) {
	p.refreshSettings(ctx, r.SettingsVersion)
	p.noticeSigning(r.HeaderSigning)
	p.noticeAcceptShared(r.AcceptShared)
	if r.Command != nil {
		p.runCommand(ctx, r.Command.ID, r.Command.Kind)
		return
	}
	if p.db == nil || r.ConfigVersion == 0 {
		return
	}
	source, running := p.db.DBState()
	if source != DBSourceCore || r.ConfigVersion == running {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, reloadTimeout)
	defer cancel()
	switch err := p.db.Reload(rctx); {
	case err == nil:
		log.Printf("[plugin] %s database config reloaded (version %d)", p.cfg.Name, r.ConfigVersion)
	case errors.Is(err, ErrRestartToReload):
		// Said once per version, not every 15 seconds.
		if p.noticedVersion != r.ConfigVersion {
			p.noticedVersion = r.ConfigVersion
			log.Printf("[plugin] %s database config changed to version %d; restart to apply", p.cfg.Name, r.ConfigVersion)
		}
	default:
		log.Printf("[plugin] %s database config version %d not applied, still on %d: %v", p.cfg.Name, r.ConfigVersion, running, err)
	}
}

func (p *Plugin) runCommand(ctx context.Context, id int64, kind string) {
	switch kind {
	case "reload":
		if p.db == nil {
			p.reportCommand(id, false, "this plugin has no database pool attached")
			return
		}
		rctx, cancel := context.WithTimeout(ctx, reloadTimeout)
		err := p.db.Reload(rctx)
		cancel()
		switch {
		case err == nil:
			_, v := p.db.DBState()
			p.reportCommand(id, true, fmt.Sprintf("reloaded, now on version %d", v))
		case errors.Is(err, ErrRestartToReload):
			p.reportCommand(id, true, "restarting to reload")
			p.restart()
		default:
			p.reportCommand(id, false, err.Error())
		}
	case "restart":
		// Reported first: once the process is gone there is nobody left to
		// say how it went, and the report is what tells Core to hold the
		// routes in maintenance until this plugin registers again.
		p.reportCommand(id, true, "restarting")
		p.restart()
	default:
		p.reportCommand(id, false, fmt.Sprintf("unknown command %q", kind))
	}
}

// restart ends Run without deregistering. Core keeps the routes and answers
// 503 while the process supervisor brings the plugin back.
func (p *Plugin) restart() {
	log.Printf("[plugin] %s restarting on Core's command", p.cfg.Name)
	p.restarting.Store(true)
	if p.stop != nil {
		p.stop()
	}
}

func (p *Plugin) reportCommand(id int64, ok bool, message string) {
	body, _ := json.Marshal(map[string]any{
		"plugin_id": p.pluginID, "plugin_token": p.pluginToken, "ok": ok, "message": message,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/_core/commands/%d/result", p.cfg.CoreURL, id), bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("[plugin] %s could not report command %d: %v", p.cfg.Name, id, err)
		return
	}
	resp.Body.Close()
}
