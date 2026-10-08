# Working in this repo

`apicorex-plugin-go` — the optional Go runtime for ApiCoreX plugins. Public.
Consumed today by Schoolyze, Accounting and Identity.

## This is a library, not a service

Nothing here is deployed, so the suite's `develop → staging → main` flow does
not apply: work lands on `main` and is released by tag. What *does* apply is
harder to see and easier to break.

- **Core does not know this module exists.** The normative contract is the plain
  HTTP one in the public `PLUGIN_GUIDE.md`, which is what lets a plugin be
  written in any language — two of ours are not Go. Anything added here must be
  expressible without it.
- **Every consumer is a separate repo with its own release.** A change here is
  invisible to Docker and CI until it is tagged, because those build with
  `GOWORK=off`. A consumer's `go.work` points at this checkout, so local builds
  pass while the pipeline fails on the same commit — the failure mode to expect
  when adding a helper and the consumer's image stops building.
- **Tags are immutable once fetched.** The module proxy caches them. Re-pointing
  a published tag leaves consumers on the old content and no error anywhere;
  cut a new version instead. This has been done wrong here once.

## The database package pulls in a driver

`pgdb` imports pgx; the root package must not. A plugin with no database
imports only the root and should compile no driver — keep anything that needs
pgx inside `pgdb`, and the Core protocol it speaks (`FetchDBConfig`, the
heartbeat reply, commands) in the root, where it is plain HTTP.

## Changing the header vocabulary

The `Header*` constants are one half of a contract whose other half is
`apicorex/internal/middleware/tenant.go`. Adding a header means editing both,
and Core must also *strip* it from inbound requests — an injected header a
plugin trusts is a spoofed identity if a caller can set it. Accessors fall back
rather than returning empty: a panel that renders a blank where a name belongs
looks broken, and an id at least identifies somebody.

## Committing

Do not run `git commit` or `git push` unless the person you are working with
asks for it in that moment. Editing files freely is fine; publishing is theirs
to decide — and here publishing means a tag other repos will resolve.
