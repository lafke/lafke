# Container and root file system scanning

`lafke container` scans an image; `lafke rootfs` scans an unpacked Linux root file
system.

```sh
lafke host db update --source debian:trixie --source libraries --source eol
lafke container --archive image.tar --scanner native
lafke container ./oci-layout --archive --scanner native --format cyclonedx
lafke container nginx:latest --scanner native --network allow-all --platform linux/arm64
lafke rootfs ./rootfs --format json
```

## Two analyses

| | `--scanner trivy` (default) | `--scanner native` |
|---|---|---|
| Needs | an installed Trivy and its database | nothing; advisories from `lafke host db update` |
| Input | registry image, image archive | registry image, image archive, OCI layout |
| Output | findings | findings, scan coverage, CycloneDX and SPDX |

The default is unchanged, so existing pipelines behave as before. `lafke rootfs`
always uses the native analysis.

## Input

- Archives written by `docker save` and OCI image archives, plain, gzip or zstd.
- OCI image layout directories.
- Public registry images over the OCI distribution API, with `--network allow-all`.
  Credentials are not read, so private images cannot be pulled.

Every manifest, configuration and layer is checked against its digest. Layers are
applied with whiteouts and opaque whiteouts into an index over one temporary file;
nothing is written under a path the image chose, and nothing in it is run. Symbolic
links resolve inside the image. From a multi-platform image one platform is
analyzed, this machine's architecture unless `--platform` says otherwise; the others
are listed as unchecked.

## What is checked

| Area | Detail |
|---|---|
| OS packages | dpkg (also the distroless `status.d` layout), apk, pacman, rpm in SQLite format |
| Runtimes | upstream Python, Node.js, Go, PHP and Java installs, from their version files |
| Language packages | as in [artifact scanning](artifact.md); files an OS package owns are left to the distribution's advisories |
| End of life | distribution and runtime releases |
| Configuration | root as the default user, credential-like environment variables and build history, an exposed SSH port |
| Permissions | empty passwords, setuid and setgid programs, world-writable files |
| Secrets | with the lafke engine installed: files of the final image, and separately (`:removed-layer`) files that a later layer removed or replaced |

Secret values are never printed. A secret found only in an earlier layer is not
visible to the running container, but anyone who has the image can read it.

## Limits

- rpm databases in Berkeley DB or ndb format (such as RHEL 8, openSUSE Leap) are
  not read and make the scan incomplete.
- AlmaLinux, Rocky, RHEL, openSUSE and Alpine advisories list fixed vulnerabilities
  only, so unfixed ones are not reported.
- The kernel is the container host's and is not judged.
- Software copied into an image without package metadata, such as a compiled C
  library, is not detected.
- Image signatures are not verified here.
