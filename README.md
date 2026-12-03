# facts-trivy-sbom

facts-trivy-sbom writes, for every host of a
[facts-inventory](https://github.com/zinrai/facts-inventory), a
[CycloneDX](https://cyclonedx.org/) SBOM that
[Trivy](https://trivy.dev/) finds the host's vulnerabilities in, without
reaching the host. It does not run Trivy.

It covers the hosts whose packages are Debian's: an SBOM is made from the
packages [hostfacts-dpkg](https://github.com/zinrai/hostfacts-dpkg) listed
and the OS [hostfacts](https://github.com/zinrai/hostfacts) read.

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

A host gets an SBOM when the inventory has both its `dpkg` of
hostfacts-dpkg and its `os` of hostfacts, each of `kind_version` 1, and
the `dpkg` holds a list of packages. Any other host gets none, rather than
one without packages, which Trivy would report as a host without
vulnerabilities. Such hosts are named, each with what is wrong, and the run
fails after the SBOMs of the others are written.

## What an SBOM holds

- The host: its name, and its `machine_id` as the serial number.
- The OS: `id` and `version_id` of the `os` record.
- Every package whose status is `install ok installed`, with its package
  URL and, as the properties Trivy matches by, its source package and
  version: Debian tracks vulnerabilities by source package.

## License

This project is licensed under the [MIT License](./LICENSE).
