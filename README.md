# apicorex-plugin-go

An optional Go runtime for writing [ApiCoreX](https://github.com/msrsiddik/apicorex)
plugins: it serves the manifest and health endpoints, registers with Core,
runs the heartbeat, and reads the trusted tenant headers Core injects.

```go
p := plugin.New(plugin.Config{
    Name:          "accounting",
    Version:       "0.1.0",
    PluginAddr:    ":50055",
    PluginBaseURL: os.Getenv("PLUGIN_BASE_URL"),
    CoreURL:       os.Getenv("CORE_URL"),
    APIKey:        os.Getenv("PLUGIN_API_KEY"),
})

p.GET("/accounts", listAccounts)
p.Migration("0001", "chart of accounts", upSQL, downSQL)
p.DeclarePermissions(plugin.DeclaredPermission{Key: "accounting.view", ...})

return p.Run(ctx)
```

## Optional, and meant to stay that way

Core's plugin contract is plain HTTP. That is what lets a plugin be written in
any language, and two of ours are not Go. **This module is a convenience for the
majority case; the HTTP contract in
[PLUGIN_GUIDE.md](https://github.com/msrsiddik/apicorex/blob/main/PLUGIN_GUIDE.md)
is the normative one.** Core does not know this module exists, and nothing here
may become the only practical way to write a plugin.

Where the two ever disagree, the guide is right and this is a bug.

## Why it exists

Every plugin used to carry its own copy of this file. That was the right call
while there were three plugins in three languages — a shared module would have
served one of them. By the third Go plugin it meant the manifest contract
changing in three places, and the two existing copies had already drifted about
35% apart, so "keep them in sync" had stopped describing what was happening.

The code began as `schoolyze-server/internal/plugin`; that repo's history holds
everything before v0.1.0. `git-subtree` and `git-filter-repo` were both
unavailable on the machine where the move happened, so the files were copied
rather than replanted with their commits.

## What it gives you

| | |
|---|---|
| `New`, `Run` | Manifest + health endpoints, registration with retry, heartbeat, graceful deregister on shutdown |
| `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, `Handle` | Route registration that also records manifest metadata and OpenAPI operations |
| `Public`, `Internal`, `Static` | Routes outside the normal auth path |
| `Migration` | Per-tenant DDL, run by Identity into your own schema |
| `DeclarePermissions`, `DeclareRoles`, `DeclareFeatures` | Your RBAC and module vocabulary, offered to Identity |
| `TenantID`, `SchemaName`, `BranchID`, `UserID`, `Roles`, `Permissions`, `HasPermission` | The trusted headers, read rather than parsed at each call site |
| `RequirePermission`, feature guards | Enforcement helpers |
| `pgdb.Open`, `WithTenant`, `InTx` | A Postgres pool configured from Core's dashboard or `DATABASE_URL`, reloaded in place when the dashboard changes it (separate package — see below) |
| `Restarting` | Whether `Run` returned because Core asked for a restart |
| `Stopping` | Done once `Run` is told to end, by its context or by Core: let go of the requests you hold open on purpose |
| `DeclareSettings`, `LoadSettings`, `SettingValue` / `SettingInt` / `SettingBool` / `SettingDuration` | Settings set from Core's dashboard, the environment still winning |

## Two things worth reading before you use it

**`SchemaName(c)` is your schema, not the tenant's.** Core sends
`tenant_<slug>__<your plugin>`, a schema no other plugin's database role can
reach. Set your `search_path` from it; never build the name yourself.

**Money is an integer in the smallest currency unit.** `amount_poisha BIGINT`.
Not a float, not `NUMERIC`. See the plugin guide's Money section for why this is
a platform rule rather than a preference.

## Database: `pgdb`

```go
p := plugin.New(cfg)
db, err := pgdb.Open(ctx, p) // before p.Run
if err != nil {
    log.Fatal(err)
}
defer db.Close()

err = db.WithTenant(ctx, plugin.SchemaName(c), func(tx *sql.Tx) error {
    _, err := tx.ExecContext(ctx, `INSERT INTO notes (body) VALUES ($1)`, body)
    return err
})
```

Where it connects:

- **`DATABASE_URL` set** — that, with pool sizes from `DB_MAX_OPEN_CONNS`,
  `DB_MAX_IDLE_CONNS`, `DB_CONN_MAX_LIFETIME` and `DB_CONN_MAX_IDLE_TIME`.
  The dashboard shows the plugin as configured by its environment and cannot
  change it.
- **Otherwise** — the connection set for this plugin in Core's gateway
  dashboard. `Open` waits, retrying, until Core has one and it answers.

With config from Core, a change saved in the dashboard reaches the plugin on
its next heartbeat: `pgdb` opens the new pool, pings it, switches, and closes
the old one a minute later. If the new one does not connect it keeps the old
one and logs why, so a mistyped DSN does not take a running plugin down.

A restart sent from the dashboard makes `Run` return nil; return from `main`
and your supervisor (`restart: unless-stopped`) starts a fresh process. The
plugin stays registered on the way out and Core answers `503` until it is back.

Either way out, `Run` gives requests under way up to five seconds to finish. A
handler that holds one open on purpose, a long poll, must watch `Stopping`, or
every stop takes the whole five:

```go
ctx, cancel := context.WithTimeout(c.Request.Context(), wait)
defer cancel()
defer context.AfterFunc(p.Stopping(), cancel)()
```

Options:

- `pgdb.BeforeTx(fn)` — run something at the start of every transaction, such
  as `SELECT set_config('TimeZone', $1, true)`.
- `pgdb.WithoutHotReload()` — for a pool handed to something that keeps it, an
  ORM client built once. A reload from the dashboard then restarts the plugin
  instead, and a saved change waits for that.

Use `db.SQL()` for anything outside a transaction, per call — after a reload
the `*sql.DB` you held is the old pool. `db.DSN()` is the connection string
itself, for what cannot use a pool (`pg_dump`); it holds the password.

## The caller's address and network

`plugin.ClientIP(c)` is the caller's address — on a request whose Core
signature checked out, Core's signed `X-ApiCoreX-Client-IP` (Core knows how
many proxies stand in front of it); otherwise read from the right of
`X-Forwarded-For` (`Config.ExtraTrustedProxies`). Never `c.ClientIP()`.
`plugin.ClientASN(c)` is the network announcing it (0 when unknown), for a
lane that must limit across many addresses — an SMS sent to whoever asks —
and never for ordinary traffic: one mobile operator is one ASN.

## Attempt limits: `ratelimit`

Sliding-window limits counted in Postgres, so they hold across restarts and
replicas. A limit is (lane, key, max, window); keys are stored hashed.
`Take` records the attempt before the work is done — parallel attempts queue
on a per-key advisory lock instead of all slipping through — and refuses with
a `*ratelimit.LimitedError` (with `RetryAfter`) when any limit is full.
`Ticket.Release` gives a successful attempt back, `Reset` clears a key,
`SweepEvery` deletes expired hits.

```go
l, _ := ratelimit.New(db, "public.myplugin_rate_hits")
_ = l.Migrate(ctx)
t, err := l.Take(ctx, ratelimit.Limit{Lane: "otp_send", Key: phone, Max: 5, Window: time.Hour})
```

## Settings from the dashboard

```go
p.DeclareSettings(
    plugin.Setting{Key: "PDF_MAX_CONCURRENT", Type: plugin.SettingInt, Default: "3",
        Description: "Documents rendering at once"},
)
if err := p.LoadSettings(ctx); err != nil { // before reading any, beside pgdb.Open
    log.Fatal(err)
}
n := p.SettingInt("PDF_MAX_CONCURRENT")
```

Each declared setting appears on Core's dashboard as a typed form field. A
non-empty environment variable of the same name still wins, then the
dashboard's value, then the default. Values load at startup and are fetched
again when the heartbeat reports a new version: a setting declared `Live`
(read where it is used, or kept current with `OnSettingsChanged`) applies at
once; any other change applies when the plugin is restarted from the
dashboard. `Min`/`Max` (int, duration) and `Allowed` (string) bound a value —
Core refuses a dashboard value outside them and the getters clamp an
environment value, with a log line. `Risk: SettingRiskSecurity` with `Safer`
makes a change the unsafe way wait for a second admin on the dashboard. Settings
declared `Secret` are sealed in Core and reach the plugin only when it
presents its own key (`CORE_API_KEY`); `SetOnce` marks an encryption or
signing key the dashboard will not replace without a confirmation.

## Kill switches

```go
go p.FollowSwitches(ctx, plugin.SwitchesConfig{
    IdentityURL: p.SettingValue("IDENTITY_URL"), Key: pluginKey,
    Enforces: []string{"payments"},
})
r.POST("/pay", p.PauseGate("payments"), pay) // 503 {"code":"paused"} while paused
```

Follows Identity's kill switches by long-poll (a change arrives within about a
second). `SwitchPaused(key)` and `Switch(key)` read the last known state; before
the first answer nothing is paused, and while Identity is unreachable the last
state holds. Name in `Enforces` exactly the switches you act on — the console
shows the others as not enforced.

A plugin that keeps its own sessions (a portal's guardians, say) also ends them
on the console's mass sign-outs:

```go
OnSignOuts: func(ctx context.Context, so []plugin.SignOut) error {
    // revoke sessions issued before s.At, for each s by s.Scope:
    // everyone, tenant (s.TenantSlug), app_version (plugin.OlderVersion(v, s.Below))
    return nil
},
```

It runs once at the start and again whenever the list changes, with the whole
list, so it must be safe to repeat; an error is retried with backoff.

## Core's signed headers

Core signs the `X-ApiCoreX-*` headers it injects, and sends its public keys and
a mode (`report` or `enforce`) on register and every heartbeat. Every route you
add with `Handle`/`GET`/…/`Static` checks the signature before your handlers
run; `Internal` routes do not (Core never proxies them). In `report` mode a bad
signature is counted and logged and the request is served; in `enforce` it gets
a `401`. The counts go back to Core on the heartbeat, where the dashboard shows
them. `APICOREX_HEADER_SIGNING=enforce` in the environment enforces whatever
Core asks; nothing makes a plugin looser than Core. `SigningMode()` reports the
mode in effect. The format is in Core's `PLUGIN_GUIDE.md` ("Signed headers").

## Student and guardian accounts

Students and guardians sign in to Identity with a phone code and a device
key. Core checks their token and its DPoP proof, then lets them reach only the
routes you open to them:

```go
p.ForAccounts("/my/results")
p.GET("/my/results", plugin.RequireAccount(plugin.AccountStudent), func(c *gin.Context) {
	id := plugin.AccountID(c) // "ac_…"; no tenant headers for an account
	...
})
```

Any other route refuses an account at the gateway. `RequireAccount` checks
again in the plugin, optionally for a kind; `AccountKind` is `student` or
`guardian`. Another kind gets 403 with a code the app can say something
about: `not_student`, `not_guardian`, or `wrong_account_kind` on a route open
to more than one kind (`WrongKindResponse`). The contract is in Core's `PLUGIN_GUIDE.md` ("Student and
guardian accounts"). `RequireStepUp` works for accounts too and sends them to
`/accounts/step-up` (`AccountStepUpPath`) to confirm.

## Internal routes with named callers

`InternalFrom(method, path, callers, handler)` registers a route Core never
proxies and checks the caller before the handler runs: `"core"` (Core's
signature, body included), a plugin's name (its `X-Plugin-Key` in this
plugin's `PLUGIN_KEYS` — declare `CallerKeysSetting()`), or `"*"` for any plugin
with a key. `Caller(c)` says who it was. The shared `PLUGIN_API_KEY` is still
accepted while Core's dashboard accepts it, and counted; the counts go to Core
on the heartbeat. `APICOREX_ACCEPT_SHARED_KEY=false` refuses it regardless.

## Versioning

Pre-1.0. The shell and navigation contract are expected to change, and this
module will change with them.

### The CSP nonce

Core sends a nonce-based Content-Security-Policy (starting report-only) and
the request's nonce in `X-ApiCoreX-CSP-Nonce`. `plugin.CSPNonce(c)` returns it;
put it on every `<script>` the page writes. With templ, once per render:
`templ.WithNonce(ctx, plugin.CSPNonce(c))`, then `nonce={ templ.GetNonce(ctx) }`
on each script. Inline handlers (`onclick="…"`) never run under the policy —
attach them from a script. A ready-made page (a statically exported Next.js or
Vite app) goes out through `plugin.AddCSPNonce(html, plugin.CSPNonce(c))`,
which puts the nonce on each of its `<script>` tags. See Core's
PLUGIN_GUIDE.md, "Browser security headers".

## Sealing stored secrets (`envelope`)

`envelope` seals secrets a service keeps in its own database: a fresh data key
per value, the data key wrapped by a master key the database never holds (a
secret setting, sealed by Core). Every value is sealed for its place — pass the
table, tenant, row and field as the context — so a copy moved to another row
does not open.

```go
keys, err := envelope.FromSettings(p.SettingValue("SECRETS_MASTER_KEY"), p.SettingValue("SECRETS_MASTER_KEY_PREVIOUS"))
sealed, err := keys.Seal([]byte(secret), "myplugin:table:"+rowID+":field")
plain, err := keys.Open(sealed, "myplugin:table:"+rowID+":field")
```

Rotation: put the old key in `SECRETS_MASTER_KEY_PREVIOUS`, the new one in
`SECRETS_MASTER_KEY`, restart, and `Rewrap` stored values (only the wrapped data
key changes); then clear the previous key. `envelope.GenerateKey` makes a key.
