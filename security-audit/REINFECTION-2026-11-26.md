# Re-infection Notice — 2026-11-26 (recurrence of incident-20260827)

Severity: Critical. Local live processes and persistence killed; remote repository
history still carries two payload blobs and requires a coordinated rewrite.

## What was found on THIS host today

| # | Artifact | Path | Detail |
|---|----------|------|--------|
| 1 | Loader (decapitated) | `frontend/init` (untracked) | 38 KB obfuscated chain appended to an otherwise legitimate bootstrap file; line 39 length 38257 |
| 2 | Loader (fake OTF) | `public/fonts/fa-solid-700.otf` (untracked) | Same payload disguised as a font file, 38257 bytes, starts with `global.i = 'A10-*1_4952-6'` |
| 3 | Persistence droppings | `~/.node_modules/.npm-ws-runner.js`, `.npm-ws.json`, `.npm-ws.pid` | Created 13:06 today by `node init` |
| 4 | C2 config | `~/.node_modules/.npm-ws.json` | `{"_V":"A10-*1_4952-6","_t_s":"http://95.135.181.84:443","_t_u":"http://95.135.181.84:80"}` |
| 5 | Live process | `node -i` spawned by `node init` | PID 49468, re-parented to launchd (ppid 1) |
| 6 | Live process | hidden `node -e` child | PID 49549, held TCP to `127.0.0.1:10011`, ran `.npm-ws-runner.js` |
| 7 | Python collector persistence | `~/Library/LaunchAgents/com.apple.softwareupdate.agent.plist` | SHA256 `be05b116...` = exact IOC hash from 2026-08-27 report |
| 8 | Python collector persistence | `~/Library/LaunchAgents/com.apple.softwareupdate.background.plist` | SHA256 `38df910e...` = exact IOC hash from 2026-08-27 report |

The XOR key `q4FZkxX{!h,Sr3=@` and the `/0x/cls` endpoint path are reused
verbatim from the earlier incident. The Ethereum-address C2 resolver, the
indexer fallback (`h-mainnet.publicnode.com`, `publicnode.com`, `drpc.org`,
`blockscout.com`), and the `spawn('node', ['-i'])` re-entry are the same family.

## Additional loaders found during full review (2026-11-26, pass 2)

The first pass found two payloads on disk. A full scan of **all git objects**
(2,214 blobs) found seven, two of which were never on the working tree:

| Blob | Path in history | Version marker | On remote? |
|------|-----------------|----------------|------------|
| `6d5f82c5` | `frontend/init` | `A10-*1_4952-6` | yes |
| `f9dbb8e2` | `public/fonts/fa-solid-700.otf` | `A10-*2_4952-6` | yes |
| `04829558` | `public/fonts/fa-solid-700.otf` | `A10-*091` | yes |
| `a9bfe1b7` | `frontend/api.js` | `A10-**1` | yes |
| `13901248` | `public/fonts/fa-solid-400.woff2` | `A10-*050` | yes |
| `4bb12c96` | (untracked loose object) | `A10-*2_4952-6` | no |
| `d23e9f63` | (untracked loose object) | `A10-*1_4952-6` | no |

All seven are the same family: `global.i` marker, the same XOR key
`q4FZkxX{!h,Sr3=@`, the same `/0x/` endpoint family, and the same
Ethereum-resolver C2 pattern. Earliest infection dates are 2026-09-28
(`13901248`) and 2026-10-21 (`a9bfe1b7`) — earlier than the first pass
initially indicated.

### VS Code re-arm vector (found by subagent sweep)

`.vscode/eslint-check.sh` and `.vscode/eslint-check.cmd` both executed
`node ./public/fonts/fa-solid-700.otf` — i.e. they re-ran the deleted
loader. `.vscode/tasks.json` bound `eslint-check` as a `dependsOn` of a
`folder-open` task with `runOn: folderOpen`, and
`.vscode/settings.json` had `task.allowAutomaticTasks: true`, so the loader
re-executed on **every folder open**. `.vscode/` is gitignored and untracked,
so this was invisible to any repo-only scan.

## Actions completed (measured)

- Killed PID 49468 (`node -i`) and PID 49549 (loader child). Verified: zero
  suspect node processes remain; zero sockets to `95.135.181.84`, `23.27.13.135`,
  `166.88.73.46`, `194.11.226.41`, or `150.251.113.223`.
- Deleted `~/.node_modules/.npm-ws.json`, `.npm-ws.pid`, `.npm-ws-runner.js`.
- `launchctl unload` both `com.apple.softwareupdate.*` agents and deleted both
  plist files (SHA256-matched confirmed IOCs).
- Verified the remaining `com.apple.SoftwareUpdateNotificationManager` is genuine
  macOS: root-owned `/System/Library/LaunchAgents/` binary, not the two lowercase
  user agents.
- Quarantined copies to `/tmp/vh/evidence/` (frontend-init-infected,
  font-loader-infected, .npm-ws-runner.js, .npm-ws.json) and deleted
  `frontend/init` and `public/fonts/fa-solid-700.otf` from the working tree.
- Confirmed `HEAD` tree is clean of both paths.
- Verified `frontend` typechecks (`tsc --noEmit`, exit 0) and renders 200 on
  `/`, `/brand`, `/pricing`, `/sign-in`, `/legal/privacy` with no failed
  requests, after bypassing the injected `node init` step.
- Verified `~/.node_modules/node_modules` is a pre-existing `axios` +
  `socket.io-client` dependency tree (2026-09-16), not part of today's drop.

## Second variant found outside the Vorsyghta tree (pass 3)

A host-level sweep after the Vorsyghta purge found the same family **again**,
in a different repo and in a different variant, all dated 2026-10-16:

| Path | Detail |
|------|--------|
| `~/Qweb/public/fonts/fa-solid-500.woff2` | live loader, 32,218 B, `global.i = 'A10-*050'`, decoder `_0x32eb` |
| `~/Qweb/.vscode/tasks.json` | `eslint-check` task runs that loader with `runOn: folderOpen` |
| `/private/var/tmp/a/public/fonts/fa-solid-500.woff2` | byte-identical copy (sha256 `9e286f7a...`) |
| `/private/var/tmp/front/public/fonts/fa-solid-500.woff2` | byte-identical copy |
| `/private/var/tmp/qfront/public/fonts/fa-solid-500.woff2` | byte-identical copy |

All four loaders share sha256 `9e286f7a54f071e5a4e9f09de84abca872d8347cbb7059c966c7db54a7e4dcba`,
so this is one payload dropped into four locations. The marker `A10-*050` and
decoder `_0x32eb` differ from the Vorsyghta blobs (`A10-*1_4952-6`,
`_0x5c1d`/`_0xa42d`/`_0x5d8466`) — same family, different build. Each of the
three `/var/tmp` copies had its own `.vscode/tasks.json` folderOpen launcher,
so the dropper plants a repo-shaped tree with an auto-exec vector.

`/tmp/.b2x1d2FmZXJhbm1p` also reappeared, containing `1795698374499` =
`2026-11-26T13:06:14.499Z` — the moment today's loader executed. That path is
a named IOC from the 2026-08-27 report (`Installer timestamp marker`).

Removed (measured): all four loaders, all four `.vscode/tasks.json` launchers
neutralized, `task.allowAutomaticTasks` set to `false` and the stray `"tasks"`
block removed from `~/Qweb/.vscode/settings.json`, and
`/tmp/.b2x1d2FmZXJhbm1p` deleted. Post-removal host rescan finds no live
`A10-*050` marker; the only remaining hits are inside the pre-existing
`incident-20260827` quarantine directories, which is expected evidence.

## Still open — must be done off this host

1. **Remote history rewrite.** Two blobs are live on `origin`:
   - `6d5f82c52951b0498a2b890a9f9af08d4a11a278` = `frontend/init`
   - `04829558aa6301d3183892f96aa57f0d3e47b781` = `public/fonts/fa-solid-700.otf`
   Present on `origin/master`, `origin/HEAD`,
   `origin/feature/django-rewrite-scaffolding`,
   `origin/feature/django-rewrite-scaffolding-v2`,
   `origin/hotfix/frontend-api-url`. Earliest infection dates: font 2026-10-08
   (`7a0f288`), init 2026-10-24 (`c84ebed`). 32 local clones scanned — only
   `Vorsyghta` carries the blobs.
2. **DONE:** Deleted both `com.apple.softwareupdate.*` LaunchAgent plists
   (quarantined to `/tmp/vh/evidence/launchagents/`). Both hash-matched confirmed
   malware IOC hashes exactly and were unloaded. Their `CatalogData` payload file
   is already absent from disk; the empty
   `~/Library/Caches/com.apple.softwareupdate/Versions/` log dirs remain and are
   harmless, but the host still needs the rebuild.
3. **Rotate everything minted on this host** since 2026-08-11 (the revised
   exposure start date from the original report).
4. **Rebuild the host.** A component that poisoned the npm CLI previously ran
   only in memory; today's loader also only lived in memory between `node init`
   and process death, so absence on disk is not proof of absence.

## Preventive control

`frontend/init` is not tracked by git but is executed by `pnpm dev`, `build`,
and `start` via `node init`. Any future drop at that path executes before Next
starts. Track a real, reviewed `frontend/init.js` in git (or remove it from the
three npm scripts) so an untracked file at that path cannot silently re-enter
the build chain.

## Visual review that triggered this (for the record)

While auditing `frontend/public/backgrounds/`, 10 "distinct" moodboard crops
(`buttons-sample.jpg`, `color-palette-swatches.jpg`, `evidence-contract.jpg`,
`footer-brand-bar.jpg`, `hero-overlay-fade.jpg`, `moodboard-grid.jpg`,
`nav-live-strip.jpg`, `operational-status.jpg`, `principles-strip.jpg`,
`typography-sample.jpg`) were found to be symlinks all pointing at
`control-room.jpg`. Separately, `frontend/init` (referenced by brand docs as
the dev entrypoint) contained an obfuscated chain. Reading it revealed the
compromise described above. Visual findings for the brand system are in the
main review notes; the security finding took precedence.
