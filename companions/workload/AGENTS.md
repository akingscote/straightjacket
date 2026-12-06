# Working on the companion

Follow the repository-root `AGENTS.md` as well as this file. Read `README.md`
for component ownership, `COMPANION.md` for operation, and
**[ARCHITECTURE.md](ARCHITECTURE.md)** before extending the app or its architecture
explorer.

## Keep architecture aligned

When adding, changing, renaming or removing a feature, review its architecture
impact in the same change. Update affected diagram components, relationships,
boundaries, inspector/hover text, navigation links and implementation status.
This includes changes in infrastructure, runtime telemetry and the sandbox
controller consumed by the companion. Remove obsolete diagram references when
removing a capability. Do not leave a working feature labelled as future work,
or imply that a planned/optional feature is deployed.

Use the extension checklist and source-of-truth map in `ARCHITECTURE.md`.
Preserve the original colour-coded nesting and visible implementation detail;
do not replace them with generic boxes or move all information into tooltips.
Keep interactive navigation keyboard-accessible and verify mouse, touch and
small-screen behavior when changing the canvas.

Use the separate companion environment and existing tests. Never use personal
cluster contexts or the normal companion database for browser tests. Parallel
development uses port 8001 (or another free loopback port); do not stop another
development server to claim port 8000.
