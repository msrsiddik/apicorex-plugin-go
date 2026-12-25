// Package plugin is an ApiCoreX plugin runtime for Go. It serves the
// manifest/health endpoints, registers with Core over HTTP, runs the heartbeat,
// and exposes header-based tenant-context helpers.
//
// **Optional.** Core's contract is plain HTTP and stays that way — that is what
// lets a plugin be written in Python or Java, and two of ours are. This module
// is a convenience for the majority case, not a requirement, and nothing in Core
// knows it exists. If it ever becomes the only practical way to write a plugin,
// something has gone wrong.
//
// It exists because the alternative had run its course. Each plugin used to
// carry its own copy of this file, which was right while there were three
// plugins in three languages; by the third Go plugin it meant the manifest
// contract changing in three places, and the two existing copies had already
// drifted ~35% apart. Copying was cheaper than sharing right up until it was
// not.
//
// The code here started as schoolyze-server/internal/plugin, whose git history
// still holds everything before v0.1.0.
package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	ginopenapi "github.com/oaswrap/spec/adapter/ginopenapi"
	"github.com/oaswrap/spec/option"
	"golang.org/x/sync/errgroup"
)

// Tenant context headers Core injects after resolving the device token.
const (
	HeaderTenantID   = "X-ApiCoreX-Tenant-ID"
	HeaderTenantSlug = "X-ApiCoreX-Tenant-Slug"
	// HeaderTenantName and HeaderBranchName are display names for a header; the
	// slugs beside them identify, and are not meant to be read by a person.
	HeaderTenantName = "X-ApiCoreX-Tenant-Name"
	HeaderSchema     = "X-ApiCoreX-Schema"
	// HeaderTenantSchema carries the tenant's base schema, for calling another
	// plugin — see tenantschema.go.
	HeaderTenantSchema = "X-ApiCoreX-Tenant-Schema"
	// HeaderNav carries the suite's merged sidebar — see nav.go.
	HeaderNav        = "X-ApiCoreX-Nav"
	HeaderBranchID   = "X-ApiCoreX-Branch-ID"
	HeaderBranchSlug = "X-ApiCoreX-Branch-Slug"
	HeaderBranchName = "X-ApiCoreX-Branch-Name"
	HeaderUserID     = "X-ApiCoreX-User-ID"
	// HeaderUserName is the acting user's name, for a panel header. Without it a
	// panel can only show the id, which is what every panel did.
	HeaderUserName    = "X-ApiCoreX-User-Name"
	HeaderUserType    = "X-ApiCoreX-User-Type"
	HeaderRoles       = "X-ApiCoreX-Roles"
	HeaderPermissions = "X-ApiCoreX-Permissions"
	// HeaderTokenHash is the sha256 of the bearer device token, injected by Core
	// so logout/branch-switch can act on the exact token row without ever seeing
	// the raw token.
	HeaderTokenHash = "X-ApiCoreX-Token-Hash"
	// HeaderForwardedHost is the hostname the browser asked for.
	//
	// Request.Host is not that: Core's proxy overwrites it with this plugin's
	// own address so the outbound request addresses us. A plugin that resolves
	// anything from a hostname — an institution from its subdomain, say — must
	// read this instead, or it reads its own address and silently resolves
	// nothing.
	HeaderForwardedHost = "X-ApiCoreX-Forwarded-Host"
	// HeaderHostPrefix names the path prefix Core removed from the URL because
	// the request arrived on a host dedicated to this plugin's surface
	// (Core's PRODUCT_HOSTS). Absent on an ordinary gateway request, which is
	// every request until a deployment configures one.
	//
	// It exists because a path rewrite cannot reach a plugin's output: the same
	// page must render "/students" on panel.example.com and "/school/students"
	// on the gateway, and only the plugin renders links.
	HeaderHostPrefix = "X-ApiCoreX-Host-Prefix"
)

// These helpers read the trusted tenant context Core injected as X-ApiCoreX-*
// headers after resolving the device token and acting user. Handlers call them
// instead of parsing tokens.
func TenantID(c *gin.Context) string   { return c.GetHeader(HeaderTenantID) }
func TenantSlug(c *gin.Context) string { return c.GetHeader(HeaderTenantSlug) }
func SchemaName(c *gin.Context) string { return c.GetHeader(HeaderSchema) }
func BranchID(c *gin.Context) string   { return c.GetHeader(HeaderBranchID) }
func BranchSlug(c *gin.Context) string { return c.GetHeader(HeaderBranchSlug) }
func UserID(c *gin.Context) string     { return c.GetHeader(HeaderUserID) }

// UserName is who the acting user is, falling back to their id.
//
// Falling back rather than rendering nothing: a blank where a name belongs
// looks broken, and an id at least identifies somebody.
// TenantName is the institution's display name, falling back to its slug.
func TenantName(c *gin.Context) string {
	if n := c.GetHeader(HeaderTenantName); n != "" {
		return n
	}
	return TenantSlug(c)
}

// BranchName is the current campus's display name, falling back to its slug.
func BranchName(c *gin.Context) string {
	if n := c.GetHeader(HeaderBranchName); n != "" {
		return n
	}
	return BranchSlug(c)
}

func UserName(c *gin.Context) string {
	if n := c.GetHeader(HeaderUserName); n != "" {
		return n
	}
	return UserID(c)
}
func UserType(c *gin.Context) string { return c.GetHeader(HeaderUserType) }

// ForwardedHost is the hostname the browser asked for, port included when it
// sent one ("abc.example.com", "abc.localhost:9999"). Callers comparing it
// against a configured domain should strip the port themselves.
//
// Empty against an older Core that does not inject it, and empty for a request
// that did not come through Core at all. Treat it as "no host information"
// rather than as a host: a caller that falls back to a scheme not needing one
// keeps working, and one that treats empty as a match resolves everybody to
// the same wrong place.
func ForwardedHost(c *gin.Context) string { return c.GetHeader(HeaderForwardedHost) }

// HostPrefix is the path prefix Core consumed for this request, or "" when it
// consumed none.
//
// A plugin rendering links should compare it against its own base path rather
// than trusting it outright — a value naming some other plugin's prefix means
// the gateway is misconfigured, and rendering links into it would send people
// to another product rather than produce a visible 404.
func HostPrefix(c *gin.Context) string { return c.GetHeader(HeaderHostPrefix) }
func TokenHash(c *gin.Context) string  { return c.GetHeader(HeaderTokenHash) }
func Roles(c *gin.Context) []string {
	v := c.GetHeader(HeaderRoles)
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// Permissions returns the caller's resolved permission list (from the verified
// token, injected by Core as X-ApiCoreX-Permissions).
func Permissions(c *gin.Context) []string {
	v := c.GetHeader(HeaderPermissions)
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// HasPermission reports whether the caller holds a permission satisfying perm,
// honoring "*" wildcards ("branch:*", "*:*"). This is a defense-in-depth check;
// Core's gateway enforces the same on the route before proxying.
func HasPermission(c *gin.Context, perm string) bool {
	for _, g := range Permissions(c) {
		if permMatch(g, perm) {
			return true
		}
	}
	return false
}

func permMatch(granted, required string) bool {
	if granted == required || granted == "*:*" {
		return true
	}
	gr, ga, ok1 := strings.Cut(granted, ":")
	rr, ra, ok2 := strings.Cut(required, ":")
	if !ok1 || !ok2 {
		return false
	}
	return (gr == "*" || gr == rr) && (ga == "*" || ga == ra)
}

// Config holds plugin runtime settings (from env in main).
type Config struct {
	Name          string
	Version       string
	CoreURL       string
	PluginAddr    string // bind addr, e.g. :50051
	PluginBaseURL string // advertised URL Core dials back
	APIKey        string
	// ExtraTrustedProxies is how many proxies stand in front of Core — a TLS
	// terminator, an ingress. Zero for the ordinary deployment, where Core is
	// the only hop between the caller and the plugin.
	//
	// It decides how far into X-Forwarded-For ClientIP reads. Counted rather
	// than listed by address, because on a container network those addresses
	// are the scheduler's to choose. Set it too high and callers all look like
	// one proxy; too low and a caller can name themselves — see clientip.go.
	ExtraTrustedProxies int
}

// Migration mirrors the manifest migration shape.
type Migration struct {
	Version string `json:"version"`
	Name    string `json:"name"`
	UpSQL   string `json:"up_sql"`
	DownSQL string `json:"down_sql"`
}

type route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Public bool   `json:"public"`
	// Accounts opens the route to students and guardians (ForAccounts).
	Accounts   bool     `json:"accounts,omitempty"`
	Permission string   `json:"permission,omitempty"` // required permission; "" = any authenticated
	Tags       []string `json:"tags,omitempty"`
}

// DomainSurface declares one of this plugin's URLs as reachable by a
// tenant's own custom domain, once one is claimed and verified in Identity
// (see apicorex-identity's CustomDomain and Core's dispatcher rewrite).
// Surface is this plugin's own name for the URL ("panel", "portal",
// "website" for Schoolyze); PathPrefix is where Core rewrites a resolved
// request to before proxying — see docs/multi-tenant-plan.md.
type DomainSurface struct {
	Surface    string `json:"surface"`
	PathPrefix string `json:"path_prefix"`

	// SessionScoped says this surface takes its tenant from the caller's
	// session rather than from a slug in the URL. See
	// DeclareSessionDomainSurface.
	SessionScoped bool `json:"session_scoped,omitempty"`
}

// Plugin wraps a real *gin.Engine plus a shadow OpenAPI router for Scalar docs.
type Plugin struct {
	cfg        Config
	engine     *gin.Engine
	spec       ginopenapi.Generator
	routes     []route
	public     map[string]bool
	accounts   map[string]bool   // paths open to accounts (account.go)
	perms      map[string]string // "METHOD path" -> required permission
	migrations []Migration
	nav        []NavItem
	// Vocabulary this plugin governs, advertised to Identity via the manifest.
	declaredPerms    []DeclaredPermission
	declaredRoles    []DeclaredRole
	declaredFeatures []DeclaredFeature
	domainSurfaces   []DomainSurface
	pluginID         string
	pluginToken      string

	// The control channel (control.go): the attached pool, and how Run is
	// stopped when Core asks for a restart.
	db             DBHook
	stop           context.CancelFunc
	restarting     atomic.Bool
	stopping       context.Context // see Stopping
	setStopping    context.CancelFunc
	noticedVersion int64
	// heartbeatEvery is 15s; tests shorten it.
	heartbeatEvery time.Duration
	// switches is the kill switches as last fetched (switches.go).
	switches switchesState

	// settings declared for the dashboard, and what LoadSettings fetched
	// (settings.go).
	settings settingsState

	// Core's header-signing keys and what verification has seen
	// (headersig.go), made on first use.
	sigOnce sync.Once
	sigs    *sigState

	// Who may call internal routes, and who has (internal_auth.go).
	internalOnce sync.Once
	internals    *internalState
}

// New creates a Plugin with its real Gin engine and shadow OpenAPI router.
func New(cfg Config) *Plugin {
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	// No proxy is trusted to name the caller, which turns off gin's own
	// X-Forwarded-For handling: c.ClientIP() reports the peer — Core — instead
	// of the leftmost value in a header the caller writes. Its default is the
	// opposite, and silently so. Read the caller with plugin.ClientIP, which
	// counts from the end of the chain that our own proxy appended to.
	if err := engine.SetTrustedProxies(nil); err != nil {
		// Only ever a malformed CIDR, and nil has none.
		log.Printf("[plugin] trusted proxies: %v", err)
	}
	engine.Use(gin.Recovery(), withTrustedHops(cfg.ExtraTrustedProxies))

	spec := ginopenapi.NewRouter(gin.New(),
		option.WithTitle(cfg.Name),
		option.WithVersion(cfg.Version),
		option.WithDisableDocs(),
		// Declare the same bearer scheme Core's Scalar UI uses, and require it
		// globally, so the merged spec's "Authorize" button applies to every
		// route this plugin registers (public routes are still callable without
		// a token — Core enforces that, this is just the docs UI affordance).
		option.WithSecurity("bearerAuth", option.SecurityHTTPBearer("Bearer")),
		option.WithGlobalSecurity("bearerAuth"),
	)
	stopping, setStopping := context.WithCancel(context.Background())
	return &Plugin{cfg: cfg, engine: engine, spec: spec, public: map[string]bool{}, accounts: map[string]bool{}, perms: map[string]string{}, heartbeatEvery: 15 * time.Second,
		stopping: stopping, setStopping: setStopping}
}

// Handler is the plugin's HTTP handler, every route included — for tests
// that drive the real routes without starting a server.
func (p *Plugin) Handler() http.Handler { return p.engine }

// Public marks a path as not requiring JWT auth.
func (p *Plugin) Public(path string) { p.public[path] = true }

// RequirePermission declares the permission a route needs. Core enforces it at
// the gateway before proxying; the plugin can also check via HasPermission for
// defense-in-depth. method is case-insensitive.
func (p *Plugin) RequirePermission(method, path, perm string) {
	p.perms[strings.ToUpper(method)+" "+path] = perm
}

// Migration declares a tenant-scoped DB migration.
func (p *Plugin) Migration(version, name, upSQL, downSQL string) {
	p.migrations = append(p.migrations, Migration{Version: version, Name: name, UpSQL: upSQL, DownSQL: downSQL})
}

// DeclaredPermission is one permission this plugin governs, advertised in the
// manifest so Identity can offer it in the role editor's permission picker.
type DeclaredPermission struct {
	Permission    string `json:"permission"`               // "resource:action", no wildcards
	Description   string `json:"description,omitempty"`    // human label for the picker
	ResourceGroup string `json:"resource_group,omitempty"` // display grouping; defaults to the resource
}

// DeclaredRole is a default role this plugin wants seeded, advertised in the
// manifest. Identity materialises it as an ordinary *tenant custom role* when
// the plugin is installed for a tenant — editable and deletable by that tenant.
type DeclaredRole struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"` // wildcards allowed here
}

// DeclarePermissions advertises the permissions this plugin enforces.
//
// Identity's own vocabulary covers only what Identity governs (users, branches,
// billing, tenant settings); a domain plugin's permissions belong to the plugin.
// Declaring them here — rather than compiling them into Identity or listing them
// in each deployment's config — keeps a permission next to the code that
// enforces it, and means a deployment automatically offers exactly the
// vocabulary of the plugins it actually runs.
//
// Declaring a permission does not enforce it: use RequirePermission to attach
// one to a route. This governs only what an operator can *grant*.
func (p *Plugin) DeclarePermissions(perms ...DeclaredPermission) {
	p.declaredPerms = append(p.declaredPerms, perms...)
}

// DeclareRoles advertises default roles to seed into each tenant that installs
// this plugin. Seeding skips any role slug the tenant already has, so a tenant's
// own edits are never overwritten by a reinstall or a plugin redeploy.
func (p *Plugin) DeclareRoles(roles ...DeclaredRole) {
	p.declaredRoles = append(p.declaredRoles, roles...)
}

// DeclareDomainSurface advertises one of this plugin's URLs as eligible for a
// tenant's own custom domain (see DomainSurface). Call once per surface —
// Schoolyze declares "panel", "portal", and "website".
//
// For a surface that reads its institution from a slug in the path. Core serves
// it by writing that slug in, so the handler sees the URL shape it already
// handles and needs no new trust. A surface behind a session needs
// DeclareSessionDomainSurface instead.
func (p *Plugin) DeclareDomainSurface(surface, pathPrefix string) {
	p.domainSurfaces = append(p.domainSurfaces, DomainSurface{Surface: surface, PathPrefix: pathPrefix})
}

// DeclareSessionDomainSurface advertises a surface whose institution comes from
// the caller's session rather than from the URL — a staff panel.
//
// Core serves it differently in both directions. It writes no slug, because a
// tenant named in the URL is not something to trust for a signed-in surface,
// and it sends HeaderHostPrefix so links render without the prefix the hostname
// replaced. In return Core takes on the check the slug used to carry: a session
// belonging to another institution than the hostname names is refused before
// the request reaches this plugin. Core is the only party holding both facts.
func (p *Plugin) DeclareSessionDomainSurface(surface, pathPrefix string) {
	p.domainSurfaces = append(p.domainSurfaces,
		DomainSurface{Surface: surface, PathPrefix: pathPrefix, SessionScoped: true})
}

// DeclaredDomainSurfaces returns the declared surfaces, so a plugin's tests can
// assert which of them are session-scoped. The distinction decides whether Core
// writes a tenant into the URL or enforces one against the session, and getting
// it backwards is not something a running system reports clearly.
func (p *Plugin) DeclaredDomainSurfaces() []DomainSurface {
	out := make([]DomainSurface, len(p.domainSurfaces))
	copy(out, p.domainSurfaces)
	return out
}

// DeclaredPermissions returns the declared permission vocabulary, so tests can
// check the roles below only grant permissions that exist. A mismatch is
// otherwise silent: Identity stores the role, Core matches nothing, and the
// holder simply cannot do what the role claims.
func (p *Plugin) DeclaredPermissions() []DeclaredPermission {
	out := make([]DeclaredPermission, len(p.declaredPerms))
	copy(out, p.declaredPerms)
	return out
}

// DeclaredRoles returns the declared role templates (see DeclaredPermissions).
func (p *Plugin) DeclaredRoles() []DeclaredRole {
	out := make([]DeclaredRole, len(p.declaredRoles))
	copy(out, p.declaredRoles)
	return out
}

// Internal registers a handler directly on the Gin engine WITHOUT adding it to
// the manifest, docs, or route metadata — Core never learns of it and never
// proxies it publicly. Used for plugin-to-plugin endpoints (e.g. Core calling
// /internal/introspect) that authenticate with the shared plugin key instead of
// a user token.
func (p *Plugin) Internal(method, path string, h gin.HandlerFunc) {
	p.engine.Handle(method, path, h)
}

// Static serves a whole subtree (a prefix and everything beneath it) with one
// handler — used for an embedded static site whose asset paths aren't known
// ahead of time. prefix is a path like "/admin".
//
// Gin and Core use different wildcard syntaxes, so the two are registered
// separately: Gin needs a named catch-all ("/admin/*filepath"), while Core's
// dispatcher prefix-matches on a trailing "/*" ("/admin/*"). The manifest
// therefore advertises "/admin/*" so Core forwards every /admin/... request
// here; the handler reads the matched tail from the "filepath" gin param.
// The route is marked public (no per-asset token) — the served app does its
// own /auth/login and calls the JSON API with the resulting token.
//
// Method "*" (not GET): the served app dispatches its own method routing
// internally (login POST, logout POST, forms, ...), so a GET-only manifest
// entry leaves Core with no route for any of those — they hit the gateway's
// generic unmatched-route response instead of ever reaching the plugin.
func (p *Plugin) Static(prefix string, h gin.HandlerFunc) {
	p.engine.Any(prefix+"/*filepath", p.verifyCore, h)
	corePattern := prefix + "/*"
	p.routes = append(p.routes, route{Method: "*", Path: corePattern})
	p.public[corePattern] = true
}

// Handle registers a Gin handler chain and records route metadata + OpenAPI
// docs. The last handler is the endpoint; any preceding ones are middleware.
//
// Per-route middleware exists for the portal lane: those routes are public at
// the gateway, so Core resolves nothing and each one must strip the spoofable
// X-ApiCoreX-* headers and verify Schoolyze's own token before the handler
// runs. Attaching that to the route keeps it impossible to add a portal route
// that forgets it.
func (p *Plugin) Handle(method, path string, chain []gin.HandlerFunc, docs ...option.OperationOption) {
	if len(chain) == 0 {
		panic("plugin: route " + method + " " + path + " has no handler")
	}
	// Core's signature is checked before anything else on the route, the
	// portal lane's own middleware included.
	p.engine.Handle(method, path, append([]gin.HandlerFunc{p.verifyCore}, chain...)...)
	p.routes = append(p.routes, route{Method: method, Path: path})
	sr := p.spec.Handle(method, path, func(*gin.Context) {})
	if len(docs) > 0 {
		sr.With(docs...)
	}
}

// GET registers a GET route. Pass middleware before the handler; documentation
// options go last.
//
// The variadic mixes handlers and doc options because Gin and the spec builder
// want them in one call; they are separated by type, so ordering within each
// group is preserved and the groups may not interleave.
func (p *Plugin) GET(path string, args ...any) {
	chain, docs := splitRouteArgs(http.MethodGet, path, args)
	p.Handle(http.MethodGet, path, chain, docs...)
}

// POST registers a POST route (see GET).
func (p *Plugin) POST(path string, args ...any) {
	chain, docs := splitRouteArgs(http.MethodPost, path, args)
	p.Handle(http.MethodPost, path, chain, docs...)
}

// PUT registers a PUT route (see GET).
func (p *Plugin) PUT(path string, args ...any) {
	chain, docs := splitRouteArgs(http.MethodPut, path, args)
	p.Handle(http.MethodPut, path, chain, docs...)
}

// PATCH registers a PATCH route (see GET).
func (p *Plugin) PATCH(path string, args ...any) {
	chain, docs := splitRouteArgs(http.MethodPatch, path, args)
	p.Handle(http.MethodPatch, path, chain, docs...)
}

// DELETE registers a DELETE route (see GET).
func (p *Plugin) DELETE(path string, args ...any) {
	chain, docs := splitRouteArgs(http.MethodDelete, path, args)
	p.Handle(http.MethodDelete, path, chain, docs...)
}

// splitRouteArgs separates handlers from documentation options.
//
// A wrong argument type panics at registration — at process start, before the
// plugin registers with Core — rather than silently dropping a middleware and
// leaving a portal route unauthenticated.
func splitRouteArgs(method, path string, args []any) ([]gin.HandlerFunc, []option.OperationOption) {
	var chain []gin.HandlerFunc
	var docs []option.OperationOption
	for _, a := range args {
		switch v := a.(type) {
		case gin.HandlerFunc:
			chain = append(chain, v)
		case func(*gin.Context):
			chain = append(chain, v)
		case option.OperationOption:
			docs = append(docs, v)
		default:
			panic(fmt.Sprintf("plugin: route %s %s got unsupported argument %T", method, path, a))
		}
	}
	return chain, docs
}

func (p *Plugin) buildManifest() map[string]any {
	routes := make([]route, len(p.routes))
	copy(routes, p.routes)
	for i := range routes {
		if p.public[routes[i].Path] {
			routes[i].Public = true
		}
		if p.accounts[routes[i].Path] {
			routes[i].Accounts = true
		}
		if perm, ok := p.perms[routes[i].Method+" "+routes[i].Path]; ok {
			routes[i].Permission = perm
		}
	}
	specJSON, err := p.spec.MarshalJSON()
	if err != nil {
		log.Printf("[plugin] openapi gen failed: %v", err)
		specJSON = []byte("{}")
	}
	publicPaths := make([]string, 0, len(p.public))
	for pp := range p.public {
		publicPaths = append(publicPaths, pp)
	}
	// Emit permissions/roles as non-nil slices: Identity decodes them as arrays,
	// and a JSON null would be an unnecessary special case there.
	declaredPerms := p.declaredPerms
	if declaredPerms == nil {
		declaredPerms = []DeclaredPermission{}
	}
	declaredRoles := p.declaredRoles
	if declaredRoles == nil {
		declaredRoles = []DeclaredRole{}
	}
	declaredFeatures := p.declaredFeatures
	if declaredFeatures == nil {
		declaredFeatures = []DeclaredFeature{}
	}
	domainSurfaces := p.domainSurfaces
	if domainSurfaces == nil {
		domainSurfaces = []DomainSurface{}
	}
	m := map[string]any{
		"name":            p.cfg.Name,
		"version":         p.cfg.Version,
		"plugin_type":     "internal",
		"routes":          routes,
		"public_paths":    publicPaths,
		"domain_surfaces": domainSurfaces,
		"migrations":      p.migrations,
		"nav":             p.nav,
		"permissions":     declaredPerms,
		"roles":           declaredRoles,
		"features":        declaredFeatures,
		"openapi_spec":    json.RawMessage(specJSON),
	}
	// Omitted rather than empty when nothing is declared, so a plugin with no
	// settings sends the manifest it always did.
	if decl := p.DeclaredSettings(); len(decl) > 0 {
		m["settings"] = decl
	}
	return m
}

// Run starts the HTTP server, registers with Core, runs heartbeat, blocks on ctx.
//
// It also returns, with a nil error, when Core asks for a restart (see
// Restarting); main returning then lets the process supervisor start a fresh
// one.
func (p *Plugin) Run(ctx context.Context) error {
	ctx, p.stop = context.WithCancel(ctx)
	defer p.stop()
	context.AfterFunc(ctx, p.setStopping)

	manifest := p.buildManifest()
	p.engine.GET("/_apicorex/manifest", func(c *gin.Context) { c.JSON(http.StatusOK, manifest) })
	p.engine.GET("/_apicorex/health", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok"}) })

	lis, err := net.Listen("tcp", p.cfg.PluginAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", p.cfg.PluginAddr, err)
	}
	baseURL := p.cfg.PluginBaseURL
	if baseURL == "" {
		baseURL = "http://" + lis.Addr().String()
	}
	srv := &http.Server{Handler: p.engine}

	g, gCtx := errgroup.WithContext(ctx)
	g.Go(func() error {
		log.Printf("[plugin] %s listening on %s (advertised %s)", p.cfg.Name, lis.Addr(), baseURL)
		if err := srv.Serve(lis); err != nil && err != http.ErrServerClosed {
			return err
		}
		return nil
	})
	if err := p.register(gCtx, baseURL); err != nil {
		srv.Close()
		return fmt.Errorf("register with core: %w", err)
	}
	log.Printf("[plugin] %s registered as %s", p.cfg.Name, p.pluginID)
	g.Go(func() error { p.heartbeat(gCtx, baseURL); return nil })
	g.Go(func() error {
		<-gCtx.Done()
		// A restart stays registered: Core holds the routes in maintenance
		// until the next process registers, where deregistering would turn
		// the gap into "no plugin handles this route".
		if !p.restarting.Load() {
			p.deregister()
		}
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sc)
	})
	return g.Wait()
}

// register retries until Core accepts the registration or ctx is cancelled.
// Backoff grows from 1s up to a 30s cap so a plugin started before Core (or
// during a long Core outage) keeps trying instead of giving up.
func (p *Plugin) register(ctx context.Context, baseURL string) error {
	body, _ := json.Marshal(map[string]string{"base_url": baseURL, "api_key": p.cfg.APIKey})
	backoff := time.Second
	const maxBackoff = 30 * time.Second
	attempt := 0
	for {
		attempt++
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.CoreURL+"/_core/register", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			var rr struct {
				PluginID      string     `json:"plugin_id"`
				PluginToken   string     `json:"plugin_token"`
				HeaderSigning *sigAdvert `json:"header_signing"`
				AcceptShared  *bool      `json:"accept_shared_key"`
			}
			err = json.NewDecoder(resp.Body).Decode(&rr)
			resp.Body.Close()
			if err != nil {
				return err
			}
			p.pluginID = rr.PluginID
			p.pluginToken = rr.PluginToken
			p.noticeSigning(rr.HeaderSigning)
			p.noticeAcceptShared(rr.AcceptShared)
			return nil
		}
		// log occasionally so a stuck plugin is visible without spamming
		if err != nil {
			if attempt%5 == 1 {
				log.Printf("[plugin] %s waiting for core at %s: %v", p.cfg.Name, p.cfg.CoreURL, err)
			}
		} else {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			log.Printf("[plugin] %s register rejected (%d): %s", p.cfg.Name, resp.StatusCode, strings.TrimSpace(string(b)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// heartbeat pings Core every 15s. If Core no longer recognizes this plugin
// (404 — e.g. Core restarted and lost its in-memory registry) or is unreachable
// for a while, the plugin re-registers so it self-heals without a restart.
func (p *Plugin) heartbeat(ctx context.Context, baseURL string) {
	t := time.NewTicker(p.heartbeatEvery)
	defer t.Stop()
	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			status, reply, err := p.sendHeartbeat(ctx)
			switch {
			case err == nil && status == http.StatusOK:
				missed = 0
				p.handleReply(ctx, reply)
			case status == http.StatusNotFound || status == http.StatusUnauthorized:
				// Core forgot us (restart) — re-register immediately.
				log.Printf("[plugin] %s heartbeat rejected (%d), re-registering", p.cfg.Name, status)
				p.reregister(ctx, baseURL)
				missed = 0
			default:
				// network error or 5xx — Core may be down/restarting.
				missed++
				if missed >= 3 {
					log.Printf("[plugin] %s missed %d heartbeats, re-registering", p.cfg.Name, missed)
					p.reregister(ctx, baseURL)
					missed = 0
				}
			}
		}
	}
}

func (p *Plugin) sendHeartbeat(ctx context.Context) (int, heartbeatReply, error) {
	msg := map[string]any{"plugin_id": p.pluginID, "plugin_token": p.pluginToken}
	if p.db != nil {
		source, version := p.db.DBState()
		msg["db_source"] = source
		if source == DBSourceCore {
			msg["db_version"] = version
		}
	}
	for k, v := range p.settingsReport() {
		msg[k] = v
	}
	for k, v := range p.signingReport() {
		msg[k] = v
	}
	for k, v := range p.internalReport() {
		msg[k] = v
	}
	body, _ := json.Marshal(msg)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.CoreURL+"/_core/heartbeat", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, heartbeatReply{}, err
	}
	defer resp.Body.Close()
	var reply heartbeatReply
	if resp.StatusCode == http.StatusOK {
		// An unreadable body is an older Core's plain acknowledgement or
		// noise; either way there is nothing to act on.
		_ = json.NewDecoder(resp.Body).Decode(&reply)
	}
	return resp.StatusCode, reply, nil
}

// reregister re-runs registration (blocking with backoff) to get a fresh
// plugin_id/token. Safe because Core evicts stale same-name entries on register.
func (p *Plugin) reregister(ctx context.Context, baseURL string) {
	if err := p.register(ctx, baseURL); err != nil {
		log.Printf("[plugin] %s re-register stopped: %v", p.cfg.Name, err)
		return
	}
	log.Printf("[plugin] %s re-registered as %s", p.cfg.Name, p.pluginID)
}

func (p *Plugin) deregister() {
	body, _ := json.Marshal(map[string]string{"plugin_id": p.pluginID, "plugin_token": p.pluginToken})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.CoreURL+"/_core/deregister", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
}
