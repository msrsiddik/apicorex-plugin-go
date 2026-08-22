package plugin

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/gin-gonic/gin"
)

// Naming the schema another plugin's tables live in.
//
// Core sends each plugin its own schema in X-ApiCoreX-Schema, so a plugin
// serving a proxied request never has to work this out — SchemaName(c) is the
// answer. This exists for the other case: one plugin calling another's
// /internal/* route, where there is no Core in the path and the caller's own
// schema name is useless to the callee.
//
// What travels between plugins is the tenant, in X-ApiCoreX-Tenant-Schema, and
// the callee derives its own schema from it.

// maxIdentifier is Postgres's identifier limit. Past it a name is silently
// truncated rather than rejected, which is how two long tenant slugs would end
// up quietly sharing one schema.
const maxIdentifier = 63

// TenantSchema returns the tenant's base schema (tenant_<slug>).
//
// Use it when calling another plugin; use SchemaName for your own queries.
func TenantSchema(c *gin.Context) string { return c.GetHeader(HeaderTenantSchema) }

// SchemaFor returns the schema a given plugin's tenant-scoped tables live in.
//
// The rule is duplicated in apicorex/internal/manifest and in
// apicorex-identity/internal/tenantschema, because Core names the schema in a
// header and Identity creates it and migrates into it, and neither shares a
// module with this one. The three must agree exactly: a disagreement means a
// plugin migrating into one schema and reading from another, with no error
// raised anywhere — just tables that are always empty. All three pin the same
// cases in tests.
func SchemaFor(tenantSchema, pluginName string) string {
	if tenantSchema == "" || pluginName == "" {
		return tenantSchema
	}
	name := tenantSchema + "__" + pluginName
	if len(name) <= maxIdentifier {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	suffix := "_" + hex.EncodeToString(sum[:])[:8]
	return name[:maxIdentifier-len(suffix)] + suffix
}
