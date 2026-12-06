# Development

Each Python project has its own environment and lockfile. Do not mix the lab,
companion, telemetry, controller, engine or engine-console environments.
Read the root `AGENTS.md` and the relevant component guide before changing code.

## Checks

Run the check for the component you changed:

```sh
mise run check
mise run companion-check
mise run companion-browser
mise run telemetry-check
mise run sandbox-controller-check
mise run sj-check
mise run engine-check
```

Install that component's dependencies through its `*-setup` task first.
Infrastructure checks need CFSSL/OpenSSL, not a live Azure backend.
Use temporary data and fake cluster contexts for tests; never personal credentials.

## Documentation site

The site uses VitePress with local search and bundled Straightjacket artwork.
It has no app, Azure or Pulumi dependency. Node.js 22+ is required.

```sh
npm --prefix docs ci
npm --prefix docs run check
npm --prefix docs run build
npm --prefix docs run preview -- --host 127.0.0.1 --port 4173 --strictPort
```

Open **http://127.0.0.1:4173/straightjacket/**. Preview serves the exact production
build and project subpath. For editing, use `npm --prefix docs run dev`.
Browser checks use an isolated temporary preview:

```sh
npm --prefix docs exec -- playwright install chromium
npm --prefix docs run test:browser
```

Edit Markdown under `docs/`; navigation and the theme live in `docs/.vitepress/`.
Use `npm --prefix docs run format` for the site's maintained files.
Component README links point to narrower technical references rather than
duplicating the same operational instructions.

## Publishing after review

Nothing in the local build publishes. The GitHub Actions workflow builds and
checks pull requests and pushes to `main`.

Deployment is deliberately **manual-only**: after reviewing the repository and
local site, push the approved initial snapshot, select **GitHub Actions** as the
repository's Pages source, then run **Documentation / Run workflow** on `main`
with **Publish the reviewed site** enabled. The deploy job uses the
`github-pages` environment; configure a required reviewer there for an additional
approval gate. Ordinary pushes and pull requests never deploy.

Only `docs/.vitepress/dist` is uploaded as a site artifact. No workflow applies
Pulumi, provisions Azure, reads local credentials or publishes packages.

## Keep boundaries accurate

Core capabilities must remain independent of companion consumers. Update affected
companion architecture descriptions/links in the same change; the explorer is a
reference, not proof of a deployed feature.
See [architecture maintenance](https://github.com/akingscote/straightjacket/blob/main/companions/workload/ARCHITECTURE.md).

Retain licence and attribution notices when contributing or redistributing.
[Roadmap](roadmap.md).
