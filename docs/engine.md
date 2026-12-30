# Analysis engine and source analysis

Source analysis runs in a separate executable, `lafke-engine`, which `lafke` starts for
`sast`, `security`, `chain` and related commands. It is released on its own schedule from
[lafke/engine-releases](https://github.com/lafke/engine-releases). Commands that do not
analyze source code, such as `scan`, `lock` and `verify`, work without it.

The `engine info` command, the analysis output and limit flags, `--sarif-output` and
`--require-release-workflow` need Lafke v0.2.0 or later.

## Install and manage

The install script runs `lafke engine install` for you (`--skip-engine` leaves it out).
That command downloads the newest engine that speaks this `lafke`'s protocol, checks its
SHA-256 and its GitHub attestation with `gh`, and keeps it in the user cache.

| Command | What it does |
| --- | --- |
| `lafke engine install` | Installs an engine. An installed version is not downloaded again without `--force`. `--version` selects a release. |
| `lafke engine update` | Installs the newest compatible engine and removes older ones |
| `lafke engine list` | Lists the published releases that speak this `lafke`'s protocol |
| `lafke engine status` | Shows the engine in use and the installed ones |
| `lafke engine info` | Inspects the selected executable |

Set `LAFKE_ENGINE_VERSION` to pin an installed version. `lafke doctor` reports an engine
that is missing or that this `lafke` cannot use. The GitHub Action installs the engine for
`sast` and `security`; its `engine-version` input pins a release.

## Which engine is used

`lafke` looks for the engine in this order:

1. `LAFKE_ENGINE`
2. with `LAFKE_ENGINE_VERSION` set, that installed version and nothing else
3. the directory of the `lafke` executable
4. the engines installed by `lafke engine install`
5. `PATH`

Releases from before the engine was split out shipped it next to `lafke`, and that copy
wins over installed ones. `lafke engine update` installs the newest engine and removes it.

The CLI and the engine speak a versioned protocol. `lafke engine install` selects only
engines with the same protocol version as the CLI.

## Stricter provenance

Pass `--require-release-workflow` to `lafke engine install` or `lafke engine update`. This
downloads even a cached version and checks the manifest, archive and executable with both
`--repo lafke/engine-releases` and
`--signer-workflow lafke/engine-releases/.github/workflows/release.yml`. Use a GitHub CLI
that lists `--signer-workflow` in `gh attestation verify --help`. Unsupported versions and
signer mismatches stop the installation. The option conflicts with `--skip-attestation`.
Offline analysis is unchanged.

## Inspect the engine build

`lafke engine info` describes the selected executable, and
`lafke engine info --format json` prints one JSON object: the absolute `path`, lowercase
hex `sha256`, engine `version`, `protocol` and `build` (null on older engines). The CLI
hashes the file before and after running `version` and fails if the digests differ.
Inspection runs the selected executable, so use a trusted path.

The engine reports `build.revision` (full Git commit), `dirty` (including nonignored
untracked files), Rust target `os` and `arch`, Cargo `profile` family and boolean
`research`, `rulepack_tool` and `release_rulepacks`. Unknown revision or working tree
state is null. A dirty build can differ from its commit. Neither these claims nor a local
hash verifies distribution provenance. Verify an attestation separately.

## Analysis output

Use `lafke sast . --analysis-output ../analysis.json`, or the same flag with `security`.
The separate JSON file preserves engine findings and evidence in their original order,
before imports, exceptions and policy changes. It can contain sensitive paths and
findings. Keep it outside the scanned tree.

The CLI adds `outcome` to this file. Read it alongside the original `status` and findings.
Reports from older CLIs can omit it.

| Outcome | Source analysis |
| --- | --- |
| `complete` | Finished without a reported gap or incomplete marker |
| `partial` | Reported gaps without a stop or incomplete marker |
| `incomplete` | Budget or other stop, or a `sast:analysis-incomplete` or `sast:secrets-unchecked` finding |
| `timeout`, `cancelled` | Cooperative deadline or cancellation, even with a stop marker |
| `failed` | Source invocation or response validation failed. Only `status` and `outcome` are written, both `failed` |
| `unknown` | Legacy results without evidence of incompleteness |

A process killed externally may leave no report. Use a fresh output path and check the
process exit separately. Errors outside source analysis can still fail the command.

Check `status` first. A `finished` run can still exclude files. A `partial` run has gaps,
such as unresolved calls or imports. The CLI warns on stderr and counts file entries
marked `incomplete` even when no finding describes the gap. Inspect `coverage.files` and
the unresolved references in `coverage`, work counters in `progress`, stage times in
microseconds in `stage_us`, `parser_bytes` and optional `process_memory` in KiB. Gaps
alone do not change severity or exception rules. Unsuppressed `sast:analysis-incomplete`
findings still cause exit 2.

When third-party input coverage has gaps, the CLI reports counts by reason on
stderr without printing paths. Inspect `coverage.libraries` for rejected and
over-budget counts and per-input parser states. Library inputs are separate
from the project file count. Older engines may omit this accounting.

Count marker findings separately from file states. `progress.source_files_processed`
counts visits including skips, and `discovered_files` can itself be partial after a stop.
Their ratio is undefined for zero discoveries and does not measure semantic coverage.
Function lowering gaps, SSA projection and unknown memory effects require separate
research instrumentation. The public report makes no estimate for missing measurements and
does not expose the Research API.

## Limits

Set `--analysis-timeout-ms` or `--max-project-work` for cooperative limits. Omitting a
limit leaves it unlimited. Zero allows no work of that kind. A `stopped` run writes the
available findings and exits 2 even with `--no-fail`. See `progress.stop` for the stage
and reason. Older engines provide only `status: legacy` and findings. They cannot enforce
limits, so requesting one with an older engine returns an error.

## SARIF alongside the usual output

Use `--sarif-output results.sarif` with `sast` or `security` to save the final report as
SARIF in the same run. The GitHub Action uses this flag when available. It publishes
available SARIF even when the scan fails, preserving the original failure.
