# Reference documents

Documents rendered from the code. Each has a drift test that fails when the
committed file differs from what the code renders; `make docs-generate`
rewrites them all (with the CLI references), and a second run changes
nothing. Edit the source, never the document.

| Document | Rendered from | Drift test |
|---|---|---|
| [metrics.md](metrics.md): every Prometheus metric: name, type, labels, help | metric definitions in this module and the vendored relay modules | `TestMetricsDocIsCurrent` (`cmd/tools/docs-ref`) |
| [wire.md](wire.md): gRPC services, RPCs, HTTP mappings, messages | the vendored `github.com/nfltr/nfltr/relay/proto` `.proto` files | `TestWireReferenceDocIsCurrent` (`cmd/tools/docs-ref`) |
| [architecture.md](architecture.md): binaries, what each links, the relay's services and routes | `go list -deps` of each binary, the vendored protos | `TestArchitectureDocIsCurrent` (`cmd/tools/docs-ref`) |
| [cli-commands.json](cli-commands.json): nfltr's commands (every audience), their flags and defaults and the plugin commands, for checks of docs outside this repository | the full command tree (`nfltr docs generate --json --all`), `plugin.Commands`, `retiredCommands` | `TestCLICommandsDocIsCurrent` (`cmd/nfltr`) |
| [nfltr-cli.md](nfltr-cli.md): the CLI reference | nfltr's command registry and `--help` | `TestDocsReferenceIsCurrent` (`cmd/nfltr`) |

None is published on the site.

Package `github.com/nfltr/nfltr/docs/reference` (`embed.go`) exports
cli-commands.json as `CLICommands` and nfltr-cli.md as `CLIReference`, so a
module that vendors nfltr (the site's own check) reads them offline. Package
`docs/reference/siteurls` is the CLI's table of the site pages served off
the apex; the site's build checks itself against it.

`TestSpecCitationsResolve` (`cmd/tools/docs-ref`) checks the other way:
every code citation in [docs/spec](../spec/README.md) and
[docs/e2ee.md](../e2ee.md) names a file that exists, a line within it, and
a symbol it contains.

How a document is added: a test in the package that owns the source renders
it and calls `docgen.Check` (`internal/platform/docgen`); add the package to
`DOCS_REF_PKGS` in the Makefile if it is not there, and a row here.
