# facts-trivy-sbom

facts-trivy-sbom writes, for every host of a
[facts-inventory](https://github.com/zinrai/facts-inventory), a
[CycloneDX](https://cyclonedx.org/) SBOM that
[Trivy](https://trivy.dev/) finds the host's vulnerabilities in, without
reaching the host. It does not run Trivy.

It covers the hosts whose packages dpkg or rpm keeps: an SBOM is made from
the packages [hostfacts-dpkg](https://github.com/zinrai/hostfacts-dpkg) or
[hostfacts-rpm](https://github.com/zinrai/hostfacts-rpm) listed and the OS
[hostfacts](https://github.com/zinrai/hostfacts) read. Of the systems that
use rpm, AlmaLinux and Rocky Linux: for those Trivy found in an SBOM what it
finds in the system itself. Not Red Hat Enterprise Linux, whose packages
Trivy matches by the repositories they came from, which the records do not
hold, and not Fedora, in which Trivy found nothing either way.

The files are made for Trivy and were checked with Trivy 0.77.0 alone.
Another scanner reads them as the CycloneDX they are; what it finds in
them is not known.

## Requirements

- Linux on amd64
- A facts-inventory it can reach over HTTP

## Installation

Download a package or the binary from
[Releases](https://github.com/zinrai/facts-trivy-sbom/releases).

## Usage

Write the SBOM of every host, and scan one:
```bash
$ facts-trivy-sbom -inventory http://127.0.0.1:8080 -out sbom
wrote the SBOM of 5000 hosts to sbom
$ trivy sbom sbom/web-tokyo-004.49aa8190fd8dbc735c9448ada6657e3d.cdx.json
```

Print the version:
```bash
$ facts-trivy-sbom -version
```

- `-inventory URL` (required): the facts-inventory to read from.
- `-out DIR` (required): one file per host, `HOST.MACHINE_ID.cdx.json`. DIR
  must not exist, so that the SBOM of a host that is gone never stays among
  the new ones.

### Hosts that get no SBOM

A host gets an SBOM when the inventory has its `os` of hostfacts and one
record of its packages, a `dpkg` of hostfacts-dpkg or an `rpm` of
hostfacts-rpm, each of `kind_version` 1 and the latter holding a list of
packages; for an `rpm`, when its OS is one of those above too. Any other
host gets none, rather than one without packages or under a name Trivy
does not know, which Trivy would report as a host without vulnerabilities:
a host with an `os` and no record of its packages, one with both a `dpkg`
and an `rpm`, one whose source package cannot be read. Such hosts are
named, each with what is wrong, and the run fails after the SBOMs of the
others are written: a host that is not named was written.

## What an SBOM holds

- The host: its name, and its `machine_id` as the serial number.
- The OS: `id` and `version_id` of the `os` record, the id under the name
  Trivy has for it (`alma` for `almalinux`).
- Of a `dpkg`, every package whose status is `install ok installed`, with
  its package URL and, as the properties Trivy matches by, its source
  package and version: Debian tracks vulnerabilities by source package.
- Of an `rpm`, every package, with its package URL and, as Trivy's
  properties, its source package, read from the file name of the source
  rpm, and the module stream it came from.

## License

This project is licensed under the [MIT License](./LICENSE).
