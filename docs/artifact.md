# Artifact scanning

`lafke artifact <file or directory>` identifies the software inside built files and
matches it against the local advisory database.

```sh
lafke host db update --source libraries   # advisories for language ecosystems
lafke artifact ./dist/server
lafke artifact ./dist/app.jar --format json
lafke artifact ./dist/ --offline
lafke artifact ./dist/package.whl --format cyclonedx
```

Output formats: `text`, `json` ([`artifact-report.schema.json`](../schemas/artifact-report.schema.json)),
`sarif`, `junit`, `markdown`, `cyclonedx` (1.6) and `spdx` (2.3). Exit status is 1
for findings at or above `--fail-on`, and 2 when something that should have been read
could not, or nothing was recognized. `--exceptions` accepts findings as for `lafke host`.

## What is identified

| Input | Read from | Components |
|---|---|---|
| Go binary | embedded build information | toolchain standard library and modules |
| Rust binary | the [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) section | crates, without build dependencies |
| JAR, WAR, EAR | `META-INF/maven`, nested archives, the manifest | Maven packages; other JARs are listed as unevaluated |
| wheel, installed Python packages | `METADATA`, `PKG-INFO` | PyPI packages |
| npm package archive, `node_modules` | `package.json` | the package and what is bundled with it |
| .NET | `*.deps.json`, and the `.nuspec` at the top of a `.nupkg` | NuGet packages; a `.nupkg` lists itself, not its dependency ranges |
| installed gems, Composer | gem specification names, `installed.json` | gems, Composer packages |
| zip and tar.gz archives | the above, and programs inside them | |

Nothing is inferred. A binary without an embedded dependency list is reported as
unchecked. A lockfile is not read here; use `lafke audit` for source trees. The
declared dependencies of an npm archive are version ranges, not what gets installed,
so they are not listed.

Licenses are the ones package metadata declares. Go and Rust binaries do not carry
their dependencies' licenses.

## Binary protections

ELF, PE and Mach-O files report what their headers ask for. Values are `yes`, `no`,
`partial` or `unknown`.

| Format | Properties |
|---|---|
| ELF | `nx`, `pie`, `relro`, `stackCanary`, `fortify`, `rpath`, `runpath` |
| PE | `aslr`, `highEntropyVA`, `nx`, `controlFlowGuard`, `signed` |
| Mach-O | `nx`, `pie`, `stackCanary`, `signed` |

Whether the running system enforces these, or adds protections of its own, is not
checked. `signed` means a signature is present, not that it verifies. `stackCanary`
and `fortify` come from symbol names and say nothing about each function. `relro`,
`stackCanary` and `fortify` are not reported for Go binaries.

## Safety

Inputs are untrusted. Nothing is executed, no external command is run, and no archive
is extracted to a path. Large archive entries are held in temporary files that are
removed. Symbolic links are not followed inside a directory. A scan stops at 500,000
files, 512 MiB for one archive entry, 4 GiB of decompressed data, four levels of
nesting and 8 MiB of package metadata, and reports that it did not finish.

## Limits

- A statically linked or vendored C library leaves no record and is not detected.
- Java classes copied into another JAR (shading) are found only if their Maven
  metadata was copied too.
- Matching shows that a vulnerable version is present, not that its vulnerable code is used.
