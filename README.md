# Lafke

Lafke records the trust decision for each dependency in `lafke.lock`, fails CI
when that state drifts, and analyzes your own source code for vulnerabilities, committed
secrets and unsafe infrastructure settings. Analysis runs locally; your source code is
never uploaded.

- **Dependency trust**: `lock` records who and what you trust, `verify` fails when it drifts.
- **Vulnerabilities**: `audit` checks dependencies against OSV and ranks findings by severity.
- **Source code**: `sast` finds vulnerabilities, secrets and unsafe infrastructure settings.
- **One report**: `security` combines all of the above; output as text, JSON, SARIF, JUnit
  or Markdown.
- **Host**: `host` checks this machine's installed software and security settings.
- **Artifacts**: `artifact` scans built binaries and packages for vulnerable dependencies.
- **Containers**: `container` and `rootfs` scan images and root file systems;
  `container` can require a cosign signature.

## Install

```sh
curl -fsSL https://lafke.sh/install | sh
# a specific version
curl -fsSL https://lafke.sh/install | sh -s -- --version v0.1.1
```

The installer supports macOS and Linux (amd64 and arm64), checks the SHA-256 of the
download, verifies its GitHub attestation, and installs to `/usr/local/bin` or, if that is
not writable, `~/.local/bin`. Set `INSTALL_DIR` to choose another directory.

Attestation verification needs the [GitHub CLI](https://cli.github.com) (`gh`), signed in
with `gh auth login`; without it the installer stops. Pass `--skip-attestation` to install
without verifying. Windows builds are published as zip archives on the
[releases page](https://github.com/lafke/lafke/releases).

Two executables work together:

- `lafke`: the command-line interface (this repository).
- `lafke-engine`: the source-code analysis engine that `lafke` starts for
  `sast`, `security`, `chain` and related commands. It is released separately, from
  [lafke/engine-releases](https://github.com/lafke/engine-releases).

The installer runs `lafke engine install` for you (`--skip-engine` leaves it out). That
command downloads the newest engine that speaks this `lafke`'s protocol, checks its
sha256 and its GitHub attestation, and keeps it in the user cache. `lafke engine update`
installs a newer one and removes the old ones, `lafke engine list` shows the published
releases that fit, and `lafke engine status` shows which engine is in use. An installed
version is not downloaded again unless you pass `--force`. Set `LAFKE_ENGINE_VERSION` to pin
a version. `lafke doctor` reports an engine that is missing or that this `lafke` cannot
use. The GitHub Action installs the engine for `sast` and `security`; its `engine-version`
input pins a release. Releases before the engine
was split out shipped it next to `lafke`, and that copy wins over installed ones;
`lafke engine update` installs the newest engine and removes that copy.

`lafke` looks for the engine in this order: `LAFKE_ENGINE`, the directory of its own
executable, the engines installed by `lafke engine install`, then `PATH`. Commands that
do not analyze source code, such as `scan`, `lock` and `verify`, work without the engine.

## Usage

```sh
lafke scan .                 # dependency trust report
lafke lock .                 # write lafke.lock
lafke verify .               # fail when the lock drifts
lafke audit .                # dependency vulnerabilities by severity
lafke sast .                 # find vulnerabilities in your source
lafke security . --format sarif
lafke host db update         # download advisories for this machine
lafke host                   # vulnerable software and risky settings
lafke host --runtime --prioritize  # what is running and listening, most urgent first
lafke artifact ./dist        # vulnerable dependencies in built files
lafke rootfs ./rootfs         # an unpacked root file system
lafke host snapshot > a.json   # later: lafke host diff a.json
lafke remediate report.json    # plan updates from a host or artifact report
```

On Windows, `lafke host` does not check for operating system vulnerabilities yet, and
reports the scan as incomplete. See [docs/host.md](docs/host.md#windows).

Run `lafke --help` for all commands, and `--offline` to skip remote lookups. A report
without findings does not show that there is no vulnerability: read what it says it
could not check.
Exit code 0 means success, 1 a trust violation or finding, 2 an operational error.
[`examples/`](examples/) walks the lock, update and verify loop for each package manager.

### Source analysis details

Use `lafke engine info` for the selected executable or
`lafke engine info --format json` for one JSON object. It gives the absolute
`path`, lowercase hex `sha256`, engine `version`, `protocol` and `build`
(null on older engines). The CLI hashes the file before and after running
`version` and fails if the digests differ. Inspection runs the selected
executable, so use a trusted path. Existing `engine status` output is unchanged.

The engine reports `build.revision` (full Git commit), `dirty` (including
nonignored untracked files), Rust target `os` and `arch`, Cargo `profile`
family and boolean `research`, `rulepack_tool` and `release_rulepacks`.
Unknown revision or working tree state is null. A dirty build can differ
from its commit. Neither these claims nor a local hash verifies distribution
provenance. Verify an attestation separately.

Use `lafke sast . --analysis-output ../analysis.json` or the same flag with
`security`. The separate JSON file preserves engine findings and evidence in
their original order, before imports, exceptions and policy changes. It can
contain sensitive paths and findings. Keep it outside the scanned tree.

The CLI adds `outcome` to the separate analysis file. Read it alongside
the original `status` and findings. Older CLI reports can omit it.

| Outcome | Source analysis |
| --- | --- |
| `complete` | Finished without a reported gap or incomplete marker |
| `partial` | Reported gaps without a stop or incomplete marker |
| `incomplete` | Budget or other stop, or a `sast:analysis-incomplete` or `sast:secrets-unchecked` finding |
| `timeout`, `cancelled` | Cooperative deadline or cancellation, even with a stop marker |
| `failed` | Source invocation or response validation failed. Only `status` and `outcome` are written, both `failed` |
| `unknown` | Legacy results without evidence of incompleteness |

A process killed externally may leave no report. Use a fresh output path
and check process exit separately. Errors outside source analysis can
still fail the command. Count marker findings separately from file states.
`progress.source_files_processed` counts visits including skips, and
`discovered_files` can itself be partial after a stop. Their ratio is
undefined for zero discoveries. It does not measure semantic coverage.
Function lowering gaps, SSA projection and unknown memory effects require
separate research instrumentation. The public report makes no estimate
for missing measurements and does not expose the Research API.

Check `status` first. A `finished` run can still exclude files. A `partial` run
has gaps, such as unresolved calls or imports. The CLI warns on stderr and
counts file entries marked `incomplete` even when no finding describes the gap.
Inspect `coverage.files` and
the unresolved references in `coverage`, work counters in `progress`, stage
times in microseconds in `stage_us`, `parser_bytes` and optional `process_memory`
in KiB. Gaps alone do not change severity or exception rules. Unsuppressed
`sast:analysis-incomplete` findings still cause exit 2.

Set `--analysis-timeout-ms` or `--max-project-work` for cooperative limits.
Omitting a limit leaves it unlimited. Zero allows no work of that kind.
A `stopped` run writes available findings and exits 2 even with `--no-fail`.
See `progress.stop` for the stage and reason. Older engines provide only
`status: legacy` and findings. They cannot enforce limits, so requesting
one with an older engine returns an error.

Use `--sarif-output results.sarif` with `sast` or `security` to save the final
report alongside the usual output. The GitHub Action uses this flag when
available to generate both reports in one scan. It publishes available SARIF
even when the scan fails, preserving the original failure.

### In CI

```yaml
- uses: lafke/lafke@v0.1.0
  with:
    command: security
```

A [pre-commit](https://pre-commit.com) hook is provided in
[`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml).

## Uninstall

```sh
lafke uninstall
```

This removes the `lafke` executable, the `lafke-engine` next to it, the engines
downloaded by `lafke engine install`, the response cache and the host advisory database. `--dry-run` lists what would go, `--yes` skips the prompt, `--keep-cache`
keeps the cache. Project files such as `lafke.lock` are never touched.

## Documentation

- [Trust model](docs/trust-model.md) and [threat model](docs/threat-model.md)
- [Host scanning](docs/host.md): what `lafke host` checks and does not check
- [Artifact scanning](docs/artifact.md): what `lafke artifact` reads and reports
- [Container scanning](docs/container.md): `lafke container` and `lafke rootfs`
- [Lockfile format](docs/lockfile.md) and [specification](docs/specification.md)
- [Privacy](docs/privacy.md): what leaves your machine, and what does not
- [Enterprise](docs/enterprise.md)

## Development

```sh
go vet ./...
go test ./...
```

Building this repository gives you the CLI only. The engine lives in a separate,
private repository; tests that need it are skipped unless `LAFKE_ENGINE` points to a
`lafke-engine` executable; `lafke engine install` fetches a released one.
`go run ./scripts/package <goos> <goarch> <version>` builds the CLI release archive.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and
[SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Apache-2.0. See [LICENSE](LICENSE).

For stricter Engine provenance, pass `--require-release-workflow` to
`lafke engine install` or `lafke engine update`. This downloads even a cached
version and checks the manifest, archive and executable with both `--repo` and
`--signer-workflow lafke/engine-releases/.github/workflows/release.yml`.
Use a GitHub CLI that lists this flag in `gh attestation verify --help`.
Unsupported versions and signer mismatches stop installation. This option
conflicts with `--skip-attestation`. Offline analysis is unchanged.
