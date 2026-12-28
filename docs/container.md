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
- Registry images over the OCI distribution API, with `--network allow-all`. Without
  `--registry-auth` the pull is anonymous.

Every manifest, configuration and layer is checked against its digest. Layers are
applied with whiteouts and opaque whiteouts into an index over one temporary file;
nothing is written under a path the image chose, and nothing in it is run. Symbolic
links resolve inside the image. From a multi-platform image one platform is
analyzed, this machine's architecture unless `--platform` says otherwise; the others
are listed as unchecked.

### Private images

```sh
lafke container ghcr.io/owner/app:1.0 --scanner native --network allow-all --registry-auth
```

With `--registry-auth`, lafke reads the login `docker login` stored for the image's
registry from `config.json` in `$DOCKER_CONFIG` or `~/.docker`: a `credHelpers` entry,
then `credsStore`, then `auths`. It runs the named `docker-credential-*` program from
`PATH` with `get`, only when the registry asks for authorization. It changes nothing.

The login is sent over HTTPS to that registry and to the token service its challenge
names, as Docker does. It is dropped when a redirect leaves the host, and no error or
report contains it. Podman's `auth.json` is not read.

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

- rpm databases in Berkeley DB format (such as RHEL 8 and Amazon Linux 2) are
  not read and make the scan incomplete. SQLite and ndb (openSUSE) are read.
- A report with no findings does not show that the image has no vulnerabilities.
  Read the scan's status, checks and each data source's coverage.
- Unfixed vulnerabilities are covered as far as each source publishes them
  ([host scanning](host.md#what-a-finding-claims)): Alpine not at all, and for Rocky
  only the CVEs it lists as under investigation.
- The kernel is the container host's and is not judged.
- Software copied into an image without package metadata, such as a compiled C
  library, is not detected.
- The trivy analysis does not verify image signatures.

## Image signatures

The native analysis of a registry image can require a cosign signature:

```sh
lafke container ghcr.io/owner/app@sha256:<digest> --scanner native --network allow-all \
  --signature-key cosign.pub
lafke container gcr.io/distroless/static-debian12 --scanner native --network allow-all \
  --signature-identity keyless@distroless.iam.gserviceaccount.com \
  --signature-issuer https://accounts.google.com
```

| Point | Behavior |
|---|---|
| What is verified | the digest the reference resolved to: the index of a multi-platform image. The analyzed platform is reached from it by digest. |
| Formats | a Sigstore bundle attached as an OCI referrer (cosign 3), and the `sha256-<digest>.sig` tag (cosign 2) |
| Signer | a PEM public key, or an exact certificate identity and its OIDC issuer |
| Keyless requirements | a certificate chain to the Sigstore trusted root, a certificate timestamp and a transparency log entry |
| Trusted root | `--trusted-root <file>`, or fetched from the public Sigstore instance through TUF |
| Outcome | the `image-signature` check names the digest, method and signer. A missing signature and one that does not verify are both a critical `image:signature-unverified` finding, and the check says which. |
| Attestations | the predicate types of bundles the same signer signed for this digest are listed. Their content is not evaluated, and `.att` tags are not read. |

Verification needs the registry, so it is not available with `--archive` or
`--offline`. Without a digest in the reference, the tag may point to another image
tomorrow: deploy the digest the report names. Notary signatures are not read.

### Requiring attestations

`--require-attestation slsa` (or `spdx`, `cyclonedx`, or a predicate type URL; repeatable)
also requires an attestation of that kind, bound to the digest and signed by the signer
the signature flags name. Without one the scan reports `image:attestation-missing` at
critical severity. Its check says which of these holds:

| Check says | Meaning |
|---|---|
| no such attestation is stored | no bundle with that predicate type is attached to the digest |
| names another subject | a stored statement is about something else, such as another image |
| no signature by the required signer verifies | the statement names this digest; its signature is invalid or another signer's |
| signed by the required signer | verified; predicate content not evaluated |

The statement must be an in-toto `Statement` (v1 or v0.1) with a predicate type, in a
DSSE envelope. The builder, source and materials inside it are not judged, so this is
not a SLSA level verification and states no policy result about the provenance. Only
the digest the reference resolved to is looked up: for a multi-platform image that is
the index, so an attestation attached to one platform manifest is found only when the
reference names that manifest's digest. A registry that pages the referrers list is
read for its first page only, so a later entry counts as not stored.
