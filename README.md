# Lafke

Lafke is a command-line security scanner that also records why you trust your
dependencies. It writes that state to `lafke.lock` and fails CI when it changes, so a new
publisher, a different digest or a new install script gets reviewed even if no advisory
exists for it.

- **Dependency trust**: record digests, vulnerabilities and, where the registry provides
  them, provenance, signatures, ownership and capabilities. Detect drift from that record.
- **Local source analysis**: follow untrusted input across functions and files, find
  possible secrets and check infrastructure files. Your code is analyzed on your machine.
- **One report**: `lafke security` ranks dependency, source, secret and infrastructure
  findings by severity.

## Quick start

### macOS and Linux

You need `curl` and the [GitHub CLI](https://cli.github.com) (`gh`), signed in with
`gh auth login`. The installer uses `gh` to verify the GitHub attestation of what it
downloads, and stops if it cannot. amd64 and arm64 are supported.

```sh
curl -fsSL https://lafke.sh/install | sh
```

This installs `lafke` and its source analysis engine. It uses `/usr/local/bin`, or
`~/.local/bin` if that is not writable; set `INSTALL_DIR` to choose another directory. If
the installer says the directory is not on your `PATH`, add it.

Then scan a project:

```sh
cd your-project
lafke security
```

No configuration or `lafke.lock` is needed. A report looks like this:

```text
4 findings (1 high, 1 medium, 2 low)

[high] sast:js/command-injection  OS command injection (CWE-78)
  subject  app.js#<module>/child_process.exec
  at       app.js:2
    app.js:2  untrusted data: request query
    app.js:2  reaches child_process.exec (CWE-78)
  ...
findings at or above high: 1
```

The command exits with status 1 here because a finding is `high` or above. See
[Reading results](#reading-results).

### Windows

You need the [GitHub CLI](https://cli.github.com) (`gh`), signed in with `gh auth login`.
amd64 and arm64 are supported. Run this in PowerShell:

```powershell
irm https://lafke.sh/install.ps1 | iex
```

This installs `lafke` and its source analysis engine into
`%LOCALAPPDATA%\Programs\lafke`; set `$env:INSTALL_DIR` to choose another directory. If
the installer says the directory is not on your `PATH`, run the command it prints.

To install a specific version, verify the engine more strictly or manage engine versions,
see [installation](https://lafke.dev/docs/installation) and
[analysis engine](docs/engine.md).

## What Lafke checks

| Goal | Commands | Finds |
| --- | --- | --- |
| Dependency security and trust | `audit`, `scan`, `lock`, `verify`, `diff` | Known vulnerabilities, reported malicious packages, policy violations, trust drift |
| Source, secrets and infrastructure | `sast`, `security` | Injection and other data-flow flaws, possible credentials, unsafe Dockerfile, Kubernetes, Compose, Terraform and GitHub Actions settings |
| Host security | `host` | Vulnerable installed software and risky settings on this machine |
| Artifacts and containers | `artifact`, `container`, `rootfs` | Vulnerable components in built files, images and root file systems |
| Reports and remediation | `--format`, `sbom`, `vex`, `remediate` | Reports, SBOM and VEX documents, update plans |

`lafke --help` lists every command.

### Source analysis languages

Go, JavaScript and TypeScript, Python, Java, Kotlin, C#, PHP and Ruby.

### Dependency lockfiles

This is a separate list from the source analysis languages. `requirements.txt` and
`pom.xml` are not read.

| Ecosystem | Files read |
| --- | --- |
| JavaScript | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `deno.lock` |
| Python | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock` |
| Go, Rust | `go.mod` and `go.sum`, `Cargo.lock` |
| JVM, .NET | `gradle.lockfile`, `packages.lock.json` |
| PHP, Ruby | `composer.lock`, `Gemfile.lock` |
| Swift, Objective-C, C and C++ | `Package.resolved`, `Podfile.lock`, `conan.lock` |
| R, Julia, Haskell | `renv.lock`, `Manifest.toml`, `cabal.project.freeze` |
| Dart, Elixir | `pubspec.lock`, `mix.lock` |

Reading a lockfile does not mean every check applies to it:

- CocoaPods, Conan and Deno's JSR and URL dependencies are tracked for drift, but their
  vulnerabilities are not looked up.
- Packages that cannot be shown to come from a public registry are not sent for lookup
  and stay `unknown`.
- Provenance and signature evidence is collected for npm registry packages and PyPI only.

See the [trust model](docs/trust-model.md#evidence-lafke-records).

## Usage

Commands take a project directory and default to the current one.

### Scan a whole project

```sh
lafke security
lafke security . --host            # include this machine
```

Needs the analysis engine. Source analysis is offline; dependency lookups use the network
unless you pass `--offline`, which leaves vulnerabilities unchecked.

### Record dependency trust and detect changes

```sh
lafke lock      # write lafke.lock; commit it
lafke verify    # exit 1 if the trust state has drifted
lafke diff      # show what changed
lafke scan      # exit 1 on current policy violations, even recorded ones
```

`lafke.lock` does not replace your package manager's lockfile. That file fixes which
versions are installed; `lafke.lock` records what was known about each of them when you
accepted it. Keep both.

`lock` writes the file but exits 1 if any dependency is `untrusted` or `unknown`, which
includes every dependency under `--offline`. Review them, or pass `--no-fail` to record
the state anyway. None of these commands needs the engine. [`examples/`](examples/) walks
through the lock, update and verify loop.

### Scan source code

```sh
lafke sast
```

Needs the analysis engine, and works offline. A file that cannot be analyzed is reported,
and the command exits 2, so an unfinished analysis does not pass.

### Check this machine

```sh
lafke host db update        # download advisories
lafke host                  # installed software and security settings
lafke host --runtime        # also what is running and listening (Linux only)
```

Scanning uses no network and no engine. Run `db update` first, or the report says the
checks could not run. Some feeds are large, and on macOS the download is several hundred
megabytes. See [host scanning](docs/host.md).

### Check built files

```sh
lafke host db update --source libraries
lafke artifact ./dist
```

Reads binaries and packages without running them. A file without an embedded dependency
list is reported as unchecked. See [artifact scanning](docs/artifact.md).

### Scan a container image or root file system

`lafke container` has two scanners:

| | Default (`--scanner trivy`) | `--scanner native` |
| --- | --- | --- |
| Needs | [Trivy](https://trivy.dev) and its databases, installed separately | Advisories from `lafke host db update` |
| Signature verification | No | Yes, for registry images |

```sh
# Default scanner: runs Trivy
lafke container nginx:latest --network allow-all

# Native scanner: a saved image, no network during the scan
docker save alpine:3.22 -o image.tar
lafke host db update --source alpine:v3.22 --source eol
lafke container --scanner native --archive image.tar

# Native scanner: an unpacked Linux root file system
lafke rootfs ./rootfs
```

Download the advisories for the distribution inside the image. A registry image needs
`--network allow-all` with either scanner. See
[container scanning](docs/container.md) for private images and cosign signatures.

### Get JSON or SARIF

```sh
lafke audit --format json
lafke security --format sarif --output results.sarif
lafke sbom export > bom.cdx.json    # needs lafke.lock
```

`--format` takes `text`, `json`, `sarif`, `junit` or `markdown`. JSON Schemas are in
[`schemas/`](schemas/). `scan --format json` prints the lock document. Reports can contain
paths, code locations and installed software, so check them before sharing.

## Reading results

| Exit status | Meaning |
| --- | --- |
| 0 | No finding at or above the threshold, or no trust drift |
| 1 | Findings at or above the threshold, a policy violation or trust drift |
| 2 | An operational error, or a required check that did not finish |

`security`, `sast`, `audit`, `host`, `artifact`, `container` and `rootfs` use `--fail-on`
(default `high`): lower findings are reported without failing the command. `--no-fail`
ignores findings, but not operational errors or unfinished scans.

A report without findings does not show that the software is safe. Also read what was not
checked:

- **Unchecked**: unsupported or not requested, such as `dependencies-unchecked`.
- **Incomplete**: a check that should have run could not, such as `scan-incomplete`.
- **Failed**: the command could not do its work.

`trusted` means that a dependency passed the active policy, not that it is harmless. Use
`lafke explain <package>` to see the evidence, and `lafke accept` to accept a reviewed
finding until a date.

## CI/CD

### GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write   # upload SARIF
  pull-requests: write     # comment the report on pull requests
  # actions: read          # also required for SARIF upload in private repositories

jobs:
  lafke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: lafke/lafke@v0.2.0
        with:
          command: security
          sarif: "true"
```

- `command` defaults to `all`, which runs `scan`, `diff` and `verify` and needs a
  committed `lafke.lock`. `security` needs no lockfile, and does not check trust drift.
- `sarif: "true"` uploads to code scanning, which private repositories need GitHub Code
  Security for. With `command: sast` or `security` the SARIF holds that report; with any
  other command it holds `audit` findings, not drift.
- `comment` defaults to `true`; set it to `"false"` to drop `pull-requests: write`.
- Pull requests from forks get a read-only token, so the upload and comment fail without
  failing the job.
- The step fails with status 1 for both findings and operational errors. Read the log to
  tell them apart.

All inputs and outputs are in [`action.yml`](action.yml) and the
[CI integration guide](https://lafke.dev/docs/ci-integration).

### pre-commit

```yaml
repos:
  - repo: https://github.com/lafke/lafke
    rev: v0.2.0
    hooks:
      - id: lafke-verify
      - id: lafke-audit
```

The [pre-commit](https://pre-commit.com) hooks check dependencies only. They run when a
lockfile or `lafke.lock` is staged, and look packages up online unless you add
`args: [--offline]`.

On other CI systems, install Lafke and run the command you need; the exit status is the
result.

## Offline signatures

Release statements, audit chains and pinned package attestations support
`mldsa87-p384`. Both signatures must verify. Existing Ed25519 pins select
legacy verification only. See [key generation and migration](docs/trust-model.md#offline-signing-keys).
GitHub provenance verification for downloads remains unchanged.

## Privacy and limitations

Source analysis does not upload your code. That does not mean every command stays
offline:

| Activity | Network use |
| --- | --- |
| `sast` | None |
| Dependency checks (`scan`, `lock`, `verify`, `audit`, `security`, ...) | By default, public package names and versions go to OSV and package registries |
| `host db update` | Downloads public advisory feeds; sends no software inventory |
| `host`, `artifact`, `rootfs` scans | None |
| Installer, `engine install` | Downloads from GitHub |
| Opt-in features such as `--prioritize` on `audit`, `--scorecard`, live HTTP or cloud checks, publishing and the control plane | Contact the services you select, and can send findings or other data |

The default network mode is `public-only`. `--offline` skips remote lookups, so evidence
that needs them is `unknown` or unchecked, not clean. See [privacy](docs/privacy.md).

Known limits:

- Windows operating system vulnerabilities are not checked. `lafke host` reports the scan
  as incomplete on Windows.
- Runtime exposure (`host --runtime`) works on Linux only.
- Advisory coverage differs between operating systems; see
  [host scanning](docs/host.md#what-is-checked).
- Source analysis does not model every language feature, and can report false positives.
  See the [threat model](docs/threat-model.md#does-not-protect-against).

## Documentation

**Get started**

- [Getting started](https://lafke.dev/docs/getting-started) and
  [installation](https://lafke.dev/docs/installation)
- [Commands](https://lafke.dev/docs/commands)
- [Examples for each package manager](examples/)

**Scan**

- [Analysis engine and source analysis](docs/engine.md)
- [Host](docs/host.md), [artifacts](docs/artifact.md) and
  [containers](docs/container.md)
- [Vulnerability data sources](docs/data-sources.md)

**Understand trust and data**

- [Trust model](docs/trust-model.md) and [threat model](docs/threat-model.md)
- [Lockfile](docs/lockfile.md) and [specification](docs/specification.md)
- [Privacy](docs/privacy.md)

**Operate**

- [CI integration](https://lafke.dev/docs/ci-integration)
- [Enterprise deployment](docs/enterprise.md)

## Uninstall

```sh
lafke uninstall --dry-run   # list what would be removed
lafke uninstall
```

This removes the executables, downloaded engines, caches and advisory database. It does
not touch project files such as `lafke.lock`.

## Contributing

This repository holds the CLI. With the Go version in [`go.mod`](go.mod):

```sh
go build ./cmd/lafke
go test ./...
```

The analysis engine's source is private. Tests that need it are skipped unless
`LAFKE_ENGINE` points to a `lafke-engine` executable, such as one downloaded by
`lafke engine install`. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull
request.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), which also
explains how to verify a release.

## License

Apache-2.0. See [LICENSE](LICENSE).
