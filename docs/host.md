# Host scanning

`lafke host` checks the machine it runs on: installed software against security
advisories, and a set of security settings. It does not need `lafke-engine`.

```sh
lafke host db update            # download advisories (the only step that uses the network)
lafke host                      # vulnerabilities and settings
lafke host --vulnerabilities
lafke host --misconfigurations
lafke host --offline --format json
lafke host --format sarif --fail-on critical
lafke host --prioritize
lafke security . --host         # add the machine to a project report
```

`lafke security` scans the machine only with `--host`. An incomplete host check then
fails `security` with status 2, as it fails `host`, even with `--no-fail`.

## Privacy and safety

| Behavior | Detail |
|---|---|
| Network during a scan | None, with or without `--offline`. |
| Network during `db update` | Downloads of public feeds. Which ones follows from the operating system. No installed package name, version or host name is sent. |
| Writes | Only the advisory database, in the user cache under `lafke/host-db`. |
| Privileges | None required, none requested. What cannot be read is reported as not checked. |
| Changes | No package is installed, updated or removed, and no setting is changed. |
| Programs run | Version commands of installed tools and read-only system queries, with a reduced environment that carries no secrets. |
| Other machines | Never contacted or scanned. |

Reports list installed software and security settings. Treat them as sensitive before
you share or upload them.

## Reading a report

| Finding | Meaning |
|---|---|
| `known-vulnerability:<id>` | An advisory applies to an installed version. `advisory` holds the ids, versions, CVSS, EPSS, KEV, evidence, source and data date. |
| `host:undetermined:<id>` | The vendor has not decided whether the version is affected. |
| `host:kernel-not-running` | An installed kernel that is not running lacks fixes. |
| `host:config:<name>` | A risky setting. This is not a CVE. |
| `host:end-of-life` | The release is no longer supported. |
| `host:security-update-missing` | A newer macOS security release exists. |
| `host:database-stale` | The data is more than 7 days old. |
| `host:unchecked` | A part that is not supported. It says nothing about safety. |
| `host:scan-incomplete` | A check that should have run could not, for example without data. The result is unknown. |

The report's `scan.status` is `complete`, `partial` (something is unsupported) or
`failed` (something could not be checked). Do not read a report without findings as
clean unless the status is `complete`. JSON reports follow
[`host-report.schema.json`](../schemas/host-report.schema.json).

## Runtime exposure (Linux)

`lafke host --runtime` also reads `/proc`: running processes, their executables and
mapped libraries, listening sockets, systemd units and container IDs. Each
vulnerability finding then carries what was observed about its component:

| State | Meaning |
|---|---|
| `running` | a process runs or has loaded a file of the component (or it is the running kernel) |
| `not-observed` | every process was readable and none used it at that moment |
| `unknown` | some processes could not be read, or the component's files are not known |

None of these says more than it observed:

- `running` does not mean the vulnerable code runs or can be attacked.
- `not-observed` does not mean safe. The program may start later, or be started on
  demand.
- A listener's scope (`loopback`, `all-interfaces`, `address`) is its bind address.
  Whether a firewall or router lets anyone reach it is not checked, and nothing is
  sent to any port.
- Without root, other users' processes cannot be read; the scan says how many.
- Processes in another mount namespace (containers) are not attributed to host
  packages.
- `restartPending` means a process still maps a file that was replaced, so an update
  has not taken effect there.

Command lines and environments are never read. With `--prioritize`, a running
component and a listener beyond loopback raise a finding's score; the severity is
unchanged and nothing observed lowers a score. macOS and Windows are not supported
yet and are reported as unchecked.

| Exit status | Meaning |
|---|---|
| 0 | No unaccepted finding at or above `--fail-on` (default `high`). Parts may be unchecked. |
| 1 | Findings at or above `--fail-on`. `--no-fail` turns this off. |
| 2 | An operational error, or a `host:scan-incomplete` finding. `--no-fail` does not turn this off. |

To accept a finding, pass an exceptions file with `--exceptions`. `lafke host` does
not look for one by itself. Entries match the finding id and subject, such as
`known-vulnerability:CVE-2026-0001` and `host:deb:openssl`.

`--prioritize` orders findings by severity, KEV listing, EPSS and fix availability, in
text or JSON. It does not know whether vulnerable code is reachable.

## Changes over time

```bash
lafke host snapshot > before.json          # add --runtime to record listeners
lafke host diff before.json                # against this machine now
lafke host diff before.json after.json     # two snapshots
lafke host --new-only --since before.json  # only what before.json did not have
```

A snapshot is the scan result with the list of installed software. It describes the
machine in detail, so keep it private.

`host diff` says why something is different:

| Finding that is gone | Meaning |
|---|---|
| `fixed` | The software changed version. |
| `removed` | The software is no longer installed. |
| `advisory-changed` | The same version is installed; the advisory data no longer reports it. |
| `resolved` | A setting is no longer reported. |
| `unverified` | The later scan could not look: the software list, the advisory data or a check is missing. |

New findings carry a cause: `installed`, `updated`, `advisory`, `setting`, or `checked`
when the advisory data was not there before. The diff also lists software changes,
listeners that appeared or went away (when both snapshots used `--runtime`), and
changes in what could be checked. `--new-only` still exits 2 when a check could not run.

## SBOM

```bash
lafke host --format cyclonedx > host.cdx.json
lafke host --format spdx > host.spdx.json
```

The documents list what the scan observed: name, version, package URL and the
matched vulnerabilities. They state no dependency relationships that were not
observed, and a component that could not be detected is absent, so check the scan
status before treating a document as complete.

Licenses are recorded for rpm and apk packages, as the package database states them.
Debian's packages state theirs only in free-form copyright files, so none is listed for
them. Dependencies between operating system packages are not listed.

## VEX

A VEX document can accept a finding only when Lafke can establish who wrote it. The
author named inside the file is not evidence.

```bash
lafke host --vex vendor.openvex.json --vex-trust vex-trust.yaml
lafke host --vex local.openvex.json --vex-unsigned-author "Example Team"
```

`--vex` applies an OpenVEX or CycloneDX VEX file. It works with `lafke host`,
`artifact`, `rootfs` and `container --scanner native`.

### Signed documents

The trust file binds each author to the signer that author's documents must carry:

```yaml
schema: 1
# trustedRoot: trusted_root.json   # for keyless signatures without TUF access
issuers:
  - author: Example Vendor
    publicKey: vendor.pub          # a PEM public key, such as cosign.pub
    products: ["pkg:deb/debian/"]  # optional: what this issuer may speak about
    maxAgeDays: 365                # optional: ignore older statements
  - author: Example Project
    identity: https://github.com/example/project/.github/workflows/vex.yml@refs/heads/main
    oidcIssuer: https://token.actions.githubusercontent.com
```

The signature is read from a file beside the document:

| File | Made with | Signer |
|---|---|---|
| `<document>.sigstore.json` | `cosign sign-blob --bundle <document>.sigstore.json <document>` | public key or keyless identity |
| `<document>.sig` | `cosign sign-blob --key cosign.key --new-bundle-format=false --output-signature <document>.sig <document>` | public key |

- Keyless signatures need a certificate timestamp and a transparency log entry, and
  match the identity and OIDC issuer exactly. The trusted root comes from Sigstore's TUF
  repository, which needs the network, or from `trustedRoot`, which does not.
- Public key signatures are verified against the key alone. No transparency log is
  consulted, so a revoked key has to be removed from the trust file.
- A signature that does not verify for the author's signer stops the scan with an error.
  In-toto attestations of a VEX document are not read.

### Unsigned documents

`--vex-unsigned-author` accepts unsigned documents of one author on your authority. The
report records them as `unsigned-local`. It does not excuse a bad signature from an
author in the trust file.

Both settings come from the command line only. Nothing in a scanned project can grant trust.

### When a finding is accepted

The finding stays in the report, marked suppressed, only when all of this holds:

- the document is verified or accepted as above, and within the issuer's limits
- the statement names one of the finding's CVE or advisory IDs
- it names the package URL of every installed package behind the finding, with the
  exact version; qualifiers such as `arch` must match
- the status is `fixed`, or `not_affected` with a justification

A newer statement replaces an older one. Applied statements with the same date that
disagree leave the finding open. Every other statement is shown on the finding with the
reason it was not applied, and changes nothing about `--fail-on`. Each shown statement
records the author, verification method, signer, document digest and statement date.

## Remediation plan

```bash
lafke host --runtime --format json > report.json
lafke remediate report.json            # or --format json
```

For a report from `host`, `artifact`, `rootfs` or `container --scanner native`,
`remediate` groups the findings by software and orders the actions:

- the lowest version that contains every recorded fix, and what remains after it
- what to do when no fix is recorded
- end-of-support and settings findings
- whether something seen running needs a restart (needs `--runtime`)
- what the scan could not assess

It changes nothing on the machine, and it does not analyze which other software
depends on what you update.

## What is checked

### Operating system packages

| System | Inventory | Advisories | Notes |
|---|---|---|---|
| Debian | dpkg | Debian CVEs in OSV | bookworm and later, including unfixed ones. For bullseye and older, only the fixes Debian published while it supported them; the report says so. sid is not covered. |
| Ubuntu | dpkg | Ubuntu CVEs in OSV | Includes fixes published only for Ubuntu Pro. |
| Alpine | apk | Alpine secdb | Lists fixed vulnerabilities only, not open ones, so the scan is `partial`. |
| Rocky Linux | rpm | Errata in OSV and in the repositories, and the CVE Tracker | The repository errata (BaseOS, AppStream, CRB, x86_64) include advisories OSV lacks. The tracker adds CVEs under investigation. Rocky Linux publishes no list of confirmed unfixed vulnerabilities, so the scan is `partial`. |
| AlmaLinux | rpm | Errata in OSV, and Red Hat's unfixed list | What Red Hat lists for its own build is reported as potentially affected, never as confirmed. Releases 8 and 9 only. |
| Arch Linux | pacman | None | The tracker states no license for its data, so packages are reported as not checked. |
| RHEL | rpm | Errata in OSV, and what Red Hat lists as unfixed: OVAL for releases 8 and 9, CSAF VEX from 10 | Includes unfixed and under investigation. Extended update support streams are not used. |
| openSUSE Leap, Tumbleweed | rpm | openSUSE advisories in OSV, and SUSE's OVAL | OVAL adds the fixes Leap takes from SUSE Linux Enterprise, and what SUSE lists as affected with no released fix. |
| Fedora, SUSE Linux Enterprise, others | rpm or none | None | Packages are listed and reported as not checked. |
| Windows | Installed updates and software | None | Software is inventoried. Operating system vulnerabilities are not checked, and the scan is reported as incomplete: see [data sources](data-sources.md#microsoft-update-data). |
| macOS | Homebrew, applications | Apple's records in the CVE List | Operating system only. See below. |

- Only the running kernel is evaluated vulnerability by vulnerability. Each other
  installed kernel version that lacks fixes is one `host:kernel-not-running` finding
  (`low`) listing them: nothing of it runs now, and it would if it were booted. Which
  kernel boots next is not determined. A running kernel older than an installed fixed
  one asks for a reboot.
- A container runs its host's kernel, so there no package is the running kernel and the
  running kernel is not checked.
- Packages from third-party repositories are not matched against distribution
  advisories. Without apt indexes (`/var/lib/apt/lists`), which many container images
  remove, they cannot be told apart and the report says so.

### What a finding claims

| `advisory.status` | ID prefix | Meaning | Severity |
|---|---|---|---|
| `fixed` | `known-vulnerability:` | Affected; a fixed version exists. | As rated |
| `open` | `known-vulnerability:` | Affected; the vendor lists no fix. The detail says when it is deferred or will not be fixed. | As rated |
| `under_investigation` | `host:under-investigation:` | The vendor has not decided. | `info` |
| `potential` | `host:potential:` | Another vendor's data suggests it. | `info` |
| `unknown` | `host:undetermined:` | The records do not settle it. | `info` |

Ubuntu's OSV export does not say whether an entry with no fix is still awaiting triage,
and Debian's does not separate undetermined entries. Lafke reports both as `open` and
the detail says so.

Only `fixed` and `open` state that the system is affected, and only those reach a
`--fail-on` threshold above `info`. No finding for a CVE does not mean the system is
unaffected: read `scan.checks` and each dataset's `coverage`.

A CVE record can contradict itself: a version range with no lower bound beside a
description that names features "of 3.14 and later". Lafke reports the releases before
the feature as `unknown`, with that reason, and settles for neither statement.
CVE-2026-5713 on Python 3.12 is one such record: Debian lists only Python 3.14, and Red
Hat lists 3.9 to 3.12 as deferred.

For rpm systems, unfixed lists name other packages than errata do. An erratum whose fix is
installed settles its CVE. Red Hat fixes each minor release separately, so a build of
`el9_7` that has the `el9_7` fix is not reported for being older than the `el9_8` one.
Unfixed kernel entries apply to the running kernel only.

### Developer tools and runtimes

Node.js, npm, pnpm, Yarn, Bun, Deno, Python, Go, Rust, Java, Ruby, PHP, .NET, Git,
OpenSSH, OpenSSL, Docker, GitHub CLI, kubectl and Terraform are listed when found on
`PATH` or in common version manager directories.

| Installed from | Matched against |
|---|---|
| The system package manager | The distribution's advisories |
| Upstream or a version manager: Node.js, npm, pnpm, Yarn, Bun, Deno, Go, .NET runtimes | Upstream advisories |
| Upstream or a version manager: Python, PHP, OpenSSL, Git | The project's own CVE records, with the `cve` feed. Without it they are not checked. |
| Upstream or a version manager: everything else in the list | Nothing. Reported as not checked. |

Homebrew packages, macOS applications and Windows applications are not matched.
Project dependencies are not part of a host scan; use `lafke audit`.

### Settings

| Check | Linux | macOS | Windows |
|---|---|---|---|
| Firewall | ufw, firewalld | Application firewall | Firewall profiles |
| Disk encryption | dm-crypt | FileVault | BitLocker |
| Security updates | apt unattended-upgrades, pending reboot | Software Update settings | Windows Update settings |
| Platform protections | | SIP, Gatekeeper | UAC, Remote Desktop |
| SSH server settings | yes | when Remote Login is on | when OpenSSH Server is configured |
| SSH key and system file permissions | yes | yes | no |
| Listening services, Docker API | yes | listening services | listening services |

### Windows

**Windows operating system vulnerabilities are not checked.** Lafke reads the installed
updates and software, but no [Microsoft update data](data-sources.md#microsoft-update-data),
so a Windows scan is incomplete and exits with status 2, and no finding about the system
means nothing about whether it is patched. Windows applications are not matched either.
Developer tools are, as described above.

The inventory and settings are read with Windows PowerShell, using only the modules in
the directory Windows ships them in. A command that does not answer in 20 seconds is
reported as not checked or failed.

A listening port is listed as information, not as a vulnerability. Some checks need
rights the user does not have; they are reported as not checked.

## The advisory database

```sh
lafke host db update                      # the feeds for this system
lafke host db update --source kev         # one feed
lafke host db status
lafke host db rollback ubuntu:24.04       # the copy the last update replaced
lafke host db clear
```

`db update` refuses to run in offline mode. A feed that fails keeps its previous copy.
The previous copy is also kept when the new one has lost more than half of 100 or more
entries, or its publisher now dates it over a day earlier; `--accept-shrink` takes it.

| Stored | What it means |
|---|---|
| One current and one previous copy per feed | `db rollback` swaps them. |
| A SHA-256 of each copy | A damaged file is detected. It does not prove who published it. |
| `ETag` and `Last-Modified` of each download | An unchanged feed is not read again. Feeds from NVD and Rocky Linux are always read. |

One process updates the database at a time. A second one fails at once; scans keep
reading while an update runs.

Lafke downloads each feed directly from its publisher and does not redistribute it.

[Vulnerability data sources](data-sources.md) lists each feed, its license and what
may be done with it. A source without stated terms for its data is held: it is not
fetched, and what it would cover is reported as not checked.

This product uses data from the NVD but is not endorsed or certified by the NVD. EPSS
scores are from [FIRST](https://www.first.org/epss/).

### CVE List (macOS and upstream installs)

`lafke host db update` downloads the newest
[CVE List V5](https://github.com/CVEProject/cvelistV5) release on macOS, and elsewhere
with `--source cve`. The download is several hundred megabytes, needs about 1.5 GB of
free temporary space, and keeps only the records that Apple, OpenSSL, the Python Software
Foundation, the PHP Group, the git project and the OpenJS Foundation (for Node.js)
publish as CVE Numbering Authorities. The
[CVE terms of use](https://www.cve.org/legal/termsofuse) permit use and redistribution
with attribution. CVE is a registered trademark of The MITRE Corporation.

Node.js installs are matched against the project's advisory index, which can lag the
CVE records the project publishes. With this feed loaded, lafke adds the ones the index
does not list. Without it the scan says that the newest may be missed.

Lafke never requests a page from Apple: its
[website terms](https://www.apple.com/legal/internet-services/terms/site.html) restrict
automated access.

| Case on macOS | Result |
|---|---|
| A record names a fixed version of the running major release | Compared with it. |
| Fixed only in an older release, published before the running major shipped | Not affected. |
| Fixed only in another release line | `host:undetermined:macos-release-line`, with a count. |
| Fixed by a Rapid Security Response of the running version | Undetermined. |

Apple's records name no build numbers or architectures, so neither narrows a result. A
security release that fixes no CVE is not in this data.

## Accuracy

`scripts/hosteval` holds labelled cases, each with the vendor page it was written
from, independent cases labelled from feeds lafke does not match against, and a
comparison with the Debian security tracker:

```sh
db="${XDG_CACHE_HOME:-$HOME/.cache}/lafke/host-db"
go run ./scripts/hosteval
go run ./scripts/hosteval -db "$db"
curl -o tracker.json https://security-tracker.debian.org/tracker/data/json
go run ./scripts/hosteval -independent scripts/hosteval/independent.json -db "$db" -tracker tracker.json
go run ./scripts/hosteval -independent scripts/hosteval/heldout.json -db "$db"
go run ./scripts/hosteval -independent scripts/hosteval/fresh.json -db "$db"
lafke host --vulnerabilities --format json --no-fail --output host.json
go run ./scripts/hosteval -report host.json -tracker tracker.json
```

Measured on 2026-12-28 on a Debian 13 x86_64 container with 4 CPUs.

| Cases | Result |
|---|---|
| 75 cases against their own records | TP 29, FP 0, TN 36, FN 0, unknown 10, of which 2 are Arch and 4 are Windows cases whose sources are held |
| 73 of them against downloaded data | TP 29, FP 0, TN 35, FN 0, unknown 9 |

Independent cases take twenty source packages and up to eight CVEs of each, chosen by
position in the sorted list and not by what lafke answers. A fixed version yields two
cases: that version, and one that sorts just before it.

| Area | Cases | TP | FP | TN | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| RHEL 9, fixed (Red Hat Security Data API) | 100 | 50 | 0 | 50 | 0 | 1.000 | 1.000 |
| RHEL 9, unfixed (the same) | 39 | 19 | 0 | 20 | 0 | 1.000 | 1.000 |
| Ubuntu 24.04, fixed (Ubuntu CVE API) | 98 | 47 | 0 | 49 | 2 | 1.000 | 0.959 |
| Ubuntu 24.04, unfixed (the same) | 22 | 2 | 0 | 20 | 0 | 1.000 | 1.000 |
| Debian 12 and 13, fixed (security tracker) | 232 | 116 | 0 | 116 | 0 | 1.000 | 1.000 |
| Debian 12 and 13, unfixed (the same) | 132 | 88 | 0 | 44 | 0 | 1.000 | 1.000 |

- The first run had 5 false positives on RHEL: a build with the fix of its own minor
  release was compared with the fix of a later one. That was fixed, so the RHEL fixed
  row is no longer a test lafke had not seen.
- Both Ubuntu misses install a version older than the release shipped with, which the
  OSV export does not list.
- Two further cases are CVEs Debian marks undetermined; lafke reported both as open.
- The RHEL and Ubuntu feeds are the vendor's own, as is the data lafke reads; they are
  separate publications, not separate judgments.

The Debian tracker comparison of this system's packages, kernel excluded, covers 14474
pairs: TP 834, FP 10, TN 13562, FN 68. All 68 misses are entries without a CVE; all 10
false positives are entries the tracker marks undetermined.

These numbers show agreement with vendor data on these inputs. They do not measure how
complete that data is.

### Held-out cases

`heldout.json` holds 1207 decided cases from publications lafke does not match against,
or other ones than above: the Red Hat Security Data API, the Ubuntu CVE API, AlmaLinux's
`errata.json`, Rocky Linux's Apollo API, SUSE's CSAF VEX, the secfixes of Alpine's
APKBUILDs, and GitHub's advisories for the language ecosystems. They were collected once
(`-collect-heldout`) and have not been changed since.

| Run | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| First, the held-out result | 549 | 7 | 584 | 67 | 0.987 | 0.891 | 0.937 | 0.012 |
| After the three fixes it led to; no longer held out | 603 | 4 | 587 | 13 | 0.993 | 0.979 | 0.986 | 0.007 |
| Current code | 605 | 2 | 589 | 11 | 0.997 | 0.982 | 0.989 | 0.003 |

No case was answered unknown. Five more cases, which Ubuntu marks as needing triage,
have no label; lafke reported all five as affected.

The fixes were: fixed builds are read from SUSE's OVAL (openSUSE recall was 0.117), Rocky
Linux's repository errata are read as well as OSV, and a record that names a fixed version
now outranks one that names no version at all. Current code also applies Rocky Linux's
fixes to every package of the same source build, and reads Go's custom version ranges. The
13 differences left:

| Cases | Cause |
|---|---|
| 8 openSUSE | The case's version, such as `3.0.6-0.1`, sorts after the backports build `3.0.6-bp160.1.1` under rpm's rules. |
| 2 openSUSE | The case was labelled from SUSE's CSAF, which lists the package as known affected; SUSE's OVAL names a fixed build. |
| 1 Java | The collector built a wrong older version from the range `= 2.0.0`. |
| 1 Alpine | The collector took the first of two builds the secfixes list for the CVE. |
| 1 AlmaLinux | AlmaLinux's two publications contradict each other. |

### A later set

`fresh.json` holds 1117 cases from older publication years of the same kinds of source,
collected with `-collect-fresh` and committed before lafke was run on them.

| Cases | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| 1114 decided | 572 | 2 | 539 | 1 | 0.997 | 0.998 | 0.997 | 0.004 |

No case was answered unknown. Three more cases, which Ubuntu marks as needing triage,
have no label; lafke reported all three as affected.

| Difference | Cause |
|---|---|
| 1 false positive, Go | The Go database and GitHub's advisory name different fixed versions. Lafke reports it. |
| 1 false positive, openSUSE | SUSE's OVAL and CSAF name an earlier fixed build than its update advisory. Lafke reports it. |
| 1 miss, NuGet | The case was collected from an advisory GitHub had withdrawn. |

Neither set covers inventory: each case hands lafke a package and a version. Running and
installed kernels and end-of-life releases are covered by tests, not by these cases.

There are no cases for Arch Linux, Fedora, Windows or macOS, and nothing was measured on
a real macOS or Windows machine.

### Time and memory

| Measurement | Wall time | Peak resident memory |
|---|---|---|
| `lafke host`, 598 components, 7 runs | 0.77 s (0.75 to 0.80) | 73 to 78 MiB for lafke itself; about 250 MiB sampled over the whole process tree |
| `lafke rootfs`, a small RHEL 9 tree (61 components), one run | 0.9 s | 37 MiB |
| `lafke container`, `redhat/ubi9` from the registry, one run | 6.2 s | 192 MiB |

`lafke host db update`, from the network, one run each on a 4-CPU machine with other load:

| Source | First run | Unchanged | Peak resident memory |
|---|---|---|---|
| Ubuntu 24.04 | 54 s | 1.4 s | 139 MiB |
| Debian trixie | 6.7 s | 0.3 s | 114 MiB |
| Alpine 3.20 | 2.0 s | 1.0 s | 41 MiB |
| openSUSE Leap 16.0 | 25 s | 2.1 s | 122 MiB |
| RHEL 10 | 118 s | 1.5 s | 74 MiB |
| AlmaLinux 10 | 101 s | 0.8 s | 65 MiB |
| Rocky Linux 9, always read again | 31 s | 30 s | 147 MiB |

### Compared with other scanners

The cases of `fresh.json` were also given to other scanners as CycloneDX documents, one
per distribution release or ecosystem. A tool is scored only on the inputs it could read
in this form, so the rows cover different cases and are compared with lafke on the same
ones.

| Tool | Cases | TP | FP | TN | FN | F1 | lafke F1 on the same cases | Not comparable |
|---|---|---|---|---|---|---|---|---|
| Trivy 0.77.0 | 736 | 348 | 3 | 353 | 32 | 0.952 | 0.996 | RHEL 10, AlmaLinux, Rocky Linux |
| Grype 0.124.0 | 970 | 479 | 29 | 452 | 10 | 0.961 | 0.998 | openSUSE |
| OSV-Scanner 2.8.1 | 514 | 250 | 7 | 254 | 3 | 0.980 | 0.996 | RHEL, AlmaLinux, Rocky Linux, openSUSE |

The labels come from the vendors and advisory databases, so a difference is a
disagreement with those publications, which each tool may read differently by design.
Trivy names openSUSE findings by advisory; they were mapped to CVEs with SUSE's own list.


Measured on 2026-12-28 with Trivy 0.77.0 (database of 2026-12-27 19:05 UTC), Grype
0.124.0 (2026-12-27 06:18 UTC) and lafke data downloaded on 2026-12-28, each image
pinned by digest, `linux/amd64`, with the CVE List downloaded for lafke. The counts are distinct CVE IDs. They show agreement
between tools, not correctness. "Possible" is what lafke reports at severity info as
under investigation or potentially affected.

| Image | Digest | lafke | lafke possible | Trivy | Grype |
|---|---|---|---|---|---|
| `debian:12` | `b67460dbc208` | 109 | 0 | 108 | 107 |
| `debian:13` | `db311a288aef` | 119 | 0 | 118 | 118 |
| `ubuntu:24.04` | `541f4bc68ba6` | 44 | 0 | 35 | 42 |
| `alpine:3.20` | `d9e853e87e55` | 1 | 0 | 1 | 3 |
| `almalinux:9` | `02df05719ef2` | 89 | 394 | 80 | 467 |
| `almalinux:10` | `ccf217024b3d` | 96 | 273 | 82 | 348 |
| `rockylinux:9` | `033038638088` | 69 | 9 | 69 | 453 |
| `redhat/ubi9` | `2d21cd0f4df6` | 379 | 8 | 387 | 379 |
| `redhat/ubi10` | `ed981255cbea` | 263 | 8 | 0 | 263 |
| `opensuse/leap:16.0` | `709fcfbedc4c` | 80 | 0 | 0 | 0 |
| `fedora:latest` | `a7d72ba2745b` | 0, not checked | 0 | 0 | 47 |
| `python:3.12-slim` | `df5f432edede` | 140 | 1 | 124 | 139 |
| `node:20-alpine` | `fb4cd12c85ee` | 129 | 0 | 105 | 166 |

| Difference | Cause |
|---|---|
| `almalinux:9`, Grype only | Red Hat lists them unfixed and AlmaLinux publishes no statement: lafke lists them as possible. 2 are absent. |
| `almalinux:9` 9 and `almalinux:10` 13 only in lafke | Fixes in AlmaLinux advisories, such as `curl-minimal` in ALSA-2026:100686 |
| `rockylinux:9`, 384 only in Grype | Unfixed by Red Hat's data, which lafke does not apply to Rocky Linux |
| `redhat/ubi9`, 8 only in Trivy | lafke lists them as under investigation |
| `opensuse/leap:16.0`, 80 only in lafke | Neither tool reported anything for this image, so these have no second opinion |
| `debian`, `python`, 1 only in lafke | CVE-2025-8941, undetermined in Debian's tracker: a lafke false positive |
| `ubuntu:24.04`, 1 only in Trivy, 2 only in lafke | A fix in a pocket the OSV export lacks; two entries OSV lists as open |
| `node:20-alpine`, 37 only in Grype | 21 Node.js records name only later release lines, 15 OpenSSL CVEs have no entry in Alpine's secfixes, and 1 names a bundled library. Node.js 20 is past its end of life, which lafke reports. |

| Across the 13 images, one run each | Wall time | Peak resident memory |
|---|---|---|
| lafke | 1.9 to 5.9 s | 41 to 198 MiB |
| Trivy | 1.5 to 5.4 s | 112 to 196 MiB |
| Grype | 32 to 75 s | 193 to 259 MiB |

Operating system package counts agree with Syft 1.58.0 on all 13 images, once Syft's
`gpg-pubkey` entries are set aside.

CVE-2026-5713 on `python:3.12-slim`, whose CVE record gives a range that its own
description contradicts, is now reported as undetermined rather than affected.

Built files, compared with OSV-Scanner 2.8.1 as well:

| File | lafke | Trivy | Grype | OSV-Scanner |
|---|---|---|---|---|
| Go binary with three old modules | 29 | 28 | 3 | 29 |
| `log4j-core-2.14.1.jar` | 8 | 8 | 8 | 8 |
| `Django-4.2.6` wheel | 53 | 0 | 0 | 53 |
| `requests-2.30.0` wheel | 4 | 0 | 0 | 4 |
| `lodash-4.17.20.tgz` | 4 | 0 | 0 | 0 |

A zero in this table is a format the tool did not read in the mode used (`trivy rootfs`,
`grype file:`, `osv-scanner scan source --x-plugins artifact`). govulncheck reported
28 of the Go binary's 29 IDs, and found vulnerable symbols for 2 entries; lafke does not
analyze reachability in binaries.
