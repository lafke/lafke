# Vulnerability data sources

Which data `lafke host`, `artifact`, `rootfs` and `container` read, and on what terms.
The terms were read on 2026-12-28. This is a record of what each publisher states, not
legal advice.

`lafke host db update` is the only step that downloads anything. Each machine downloads
directly from the publisher. Lafke ships no vulnerability data and republishes none.

## Policy

| Class | Meaning |
|---|---|
| Allowed | A stated license or term permits fetching, keeping, using and redistributing with attribution. Fetched by default. |
| Conditional | Permitted under a restriction Lafke keeps: local use only, nothing redistributed. Fetched by default. |
| Held | No terms for the data were found. Not fetched, and a copy on disk is not read. No option enables it. |

A held or missing source never reads as a clean result: the scan reports the check as
failed or unchecked. The license of a project's software is not taken as the license of
its data.

## Sources

| Source | Publisher | Class | Data license | Where it is stated |
|---|---|---|---|---|
| Debian, from OSV | Debian; converted by OSV.dev | Allowed | CC BY 4.0 (conversion) | [OSV data license](https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md) |
| Ubuntu, from OSV | Canonical | Allowed | CC BY-SA 4.0 | [OSV data sources](https://google.github.io/osv.dev/data/) |
| Alpine secdb | Alpine Linux | Allowed | CC BY-SA 4.0 | [license.txt](https://secdb.alpinelinux.org/license.txt) |
| AlmaLinux errata, from OSV | AlmaLinux OS Foundation | Allowed | MIT | [OSV data sources](https://google.github.io/osv.dev/data/) |
| Rocky Linux errata, from OSV | RESF | Allowed | CC BY 4.0 | [errata.rockylinux.org](https://errata.rockylinux.org/); OSV lists it as BSD |
| Rocky Linux repository errata (`updateinfo.xml`) | RESF | Allowed | CC BY 4.0 | The `rights` element of each entry in the file |
| Rocky Linux CVE Tracker API | RESF | Allowed | CC BY 4.0 | [errata.rockylinux.org](https://errata.rockylinux.org/). About 100 requests a minute; read 100 rows at a time |
| Red Hat OVAL, including unpatched | Red Hat | Allowed | CC BY 4.0 | [Security data](https://access.redhat.com/security/data) |
| Red Hat advisories, from OSV | Red Hat | Allowed | CC BY 4.0 | [Security data](https://access.redhat.com/security/data) |
| openSUSE advisories, from OSV | SUSE | Allowed | CC BY 4.0 | [OSV data sources](https://google.github.io/osv.dev/data/) |
| SUSE OVAL, fixed builds and affected without a fix | SUSE | Allowed | CC BY 4.0 | [LICENSE](https://ftp.suse.com/pub/projects/security/oval/LICENSE) beside the files, [SUSE OVAL](https://www.suse.com/support/security/oval/) |
| Red Hat CSAF VEX, release 10 and later | Red Hat | Allowed | CC BY 4.0 | [Security data](https://access.redhat.com/security/data) |
| Arch security tracker | Arch Linux | **Held** | None stated | [security.archlinux.org](https://security.archlinux.org/), [terms](https://terms.archlinux.org/) |
| MSRC CVRF API and CSAF files | Microsoft | **Held** | None stated; [Microsoft APIs Terms of Use](https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use) | [Below](#microsoft-update-data) |
| CVE List V5 | CVE Program | Allowed | CVE terms of use | [cve.org](https://www.cve.org/legal/termsofuse) |
| Node.js security-wg | Node.js | Allowed | MIT | [LICENSE.md](https://github.com/nodejs/security-wg/blob/main/LICENSE.md) |
| Go vulnerability database, from OSV | Go team | Allowed | CC BY 4.0 | [OSV data sources](https://google.github.io/osv.dev/data/) |
| OSV queries (npm, pnpm, Yarn, Bun, Deno) | GitHub Advisory Database through OSV.dev | Allowed | CC BY 4.0 | [OSV data sources](https://google.github.io/osv.dev/data/) |
| OSV language ecosystems | OSV.dev | Allowed | Per database: CC BY 4.0, CC0 1.0, MIT, Apache 2.0 | [OSV data sources](https://google.github.io/osv.dev/data/) |
| .NET release metadata | .NET Foundation | Allowed | MIT | [LICENSE.TXT](https://github.com/dotnet/core/blob/main/LICENSE.TXT) |
| CISA KEV | CISA | Allowed | CC0 1.0 | [license.txt](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) |
| FIRST EPSS | FIRST, Empirical Security | Conditional | Free to use, attribution requested | [EPSS FAQ](https://www.first.org/epss/faq) |
| NVD data feeds | NIST | Allowed | US government data; [terms of use](https://nvd.nist.gov/developers/terms-of-use) | Same |
| endoflife.date | endoflife.date contributors | Allowed | MIT | [LICENSE](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE) |

The Ubuntu data is read from OSV's `Ubuntu/all.zip`, about 1 GB. The smaller export
per release was last built in October 2024. An OSV export whose `Last-Modified` date
is more than 30 days old is reported as a gap of its dataset, so a scan that used it
is not complete.

### Conditions that apply

| Source | Automated download and local storage | Commercial use | Redistribution | Attribution and limits |
|---|---|---|---|---|
| CC BY, CC BY-SA, MIT, Apache 2.0, CC0 sources | Permitted; published as downloads or APIs | Permitted | Permitted under the same license; CC BY-SA requires the same license for adaptations | Attribution, except CC0. Reports carry `license` and `attribution` for each dataset. |
| CVE List V5 | Permitted | Permitted | Permitted with the CVE notice | CVE is a trademark of The MITRE Corporation. |
| EPSS | Published as a daily download | Not excluded | No grant found | "EPSS scores are from FIRST." |
| NVD | Permitted | Permitted | US government work | "This product uses the NVD API but is not endorsed or certified by the NVD." Lafke reads the data feeds, not the API. |

### Update frequency and statuses

Read on 2026-12-28. "Not stated" means the publisher's pages read for this record name no
schedule.

| Source | Published how often | Statuses Lafke reads | Not verified |
|---|---|---|---|
| Debian, from OSV | Not stated | Fixed, open | Whether Debian itself agrees to the license OSV states for its conversion |
| Ubuntu, from OSV | Not stated | Fixed, open, priority | |
| Alpine secdb | Not stated | Fixed only | |
| AlmaLinux, Rocky Linux, Red Hat errata, from OSV | Not stated | Fixed only | |
| Rocky Linux repository errata | With each repository compose | Fixed only | |
| Rocky Linux tracker | Not stated | Under investigation | |
| Red Hat OVAL and CSAF VEX | Not stated | Affected, will not fix, fix deferred, out of support, under investigation | |
| openSUSE errata, from OSV | Not stated | Fixed only | |
| SUSE OVAL | [Once a day](https://ftp.suse.com/pub/projects/security/oval/README) | Fixed, affected without a fix | |
| CVE List V5 | Continuous releases | Affected and unaffected ranges | |
| EPSS | Daily | Score and percentile | Redistribution |
| CISA KEV | As entries are added | Listed | |
| NVD feeds | Not stated | CVSS | |

Third-party content: advisories link to pages under their own licenses. Lafke stores
identifiers, package names, versions, ratings and scores, and does not fetch those links.

Open questions:

- The Debian security tracker states no license. Lafke does not fetch it; it reads the
  OSV conversion, whose publisher states CC BY 4.0.

## Microsoft update data

Lafke neither downloads nor reads it, so Windows operating system vulnerabilities are not
checked. `lafke host` says so and reports the scan as incomplete; it never reports such a
system as free of vulnerabilities. Asking for the source with `--source msrc` is refused:
an opt-in would not grant the permission that is missing.

| Where it was looked for | What it says (read 2026-12-28) |
|---|---|
| [CVRF API](https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json) and its documents | No license or terms of use; a warranty disclaimer only. |
| [Announcement of keyless access](https://www.microsoft.com/en-us/msrc/blog/2021/02/continuing-to-listen-good-news-about-the-security-update-guide-api) | The data is "public information more freely available". No terms. |
| [CSAF files](https://msrc.microsoft.com/csaf/provider-metadata.json) | Marked TLP:WHITE, which says how information may be shared and grants no license. The provider does not allow aggregators to mirror them. |
| [Sample code repository](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API) | MIT, for the code. |
| [Microsoft APIs Terms of Use](https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use), section 3(b) | Among what is not allowed: using data obtained through the APIs "to identify, exploit or publicly disclose any potential security vulnerabilities", and redistributing it. Whether these terms cover the CVRF API is not stated. |

A copy downloaded by an earlier version stays in the database directory, unread, until
`lafke host db clear`.

## Unfixed vulnerabilities not covered

| System | What is missing | Why |
|---|---|---|
| Alpine | Everything without a fix | The [Alpine Security Tracker](https://security.alpinelinux.org/) serves JSON-LD that would support matching by CPE, and states no license for its data. It is held. |
| Fedora | Everything | No terms for the update data were found. Packages are listed and not checked. |
| Windows | The operating system | No license for [Microsoft's data](#microsoft-update-data). |
| Rocky Linux | Confirmed unfixed | The tracker lists under investigation and not shipped. Not shipped is not read: it does not mean unaffected. |
| SUSE Linux Enterprise | Everything | Not implemented. |

## What the choice of source costs

| Change | Effect |
|---|---|
| Debian from OSV instead of the tracker export | Entries without a CVE (`TEMP-` identifiers) are gone, and entries Debian has not determined read as open. |
| Arch held | Arch Linux packages are listed and not checked. |
