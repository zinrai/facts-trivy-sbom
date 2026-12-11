package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	hostA = "0123456789abcdef0123456789abcdef"
	hostB = "fedcba9876543210fedcba9876543210"
)

var bookworm = system{ID: "debian", VersionID: "12"}

func TestPackageNamesItsSourceForTheScanner(t *testing.T) {
	b := mustSBOM(t, dpkg(hostA, `{"name":"libssl3","architecture":"amd64","version":"3.0.15-1~deb12u1","status":"install ok installed","source_name":"openssl","source_version":"3.0.15-1~deb12u1"}`), bookworm)

	c := b.Components[1]
	if c.PURL != "pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12" {
		t.Errorf("purl = %s", c.PURL)
	}
	if got := properties(c); got["aquasecurity:trivy:SrcName"] != "openssl" || got["aquasecurity:trivy:SrcVersion"] != "3.0.15-1~deb12u1" {
		t.Errorf("properties = %v, want the source openssl 3.0.15-1~deb12u1", got)
	}
}

func TestEpochIsAQualifierNotPartOfTheVersion(t *testing.T) {
	b := mustSBOM(t, dpkg(hostA, `{"name":"vim-tiny","architecture":"amd64","version":"2:9.0.1378-2","status":"install ok installed","source_name":"vim","source_version":"2:9.0.1378-2"}`), bookworm)

	c := b.Components[1]
	if c.PURL != "pkg:deb/debian/vim-tiny@9.0.1378-2?arch=amd64&distro=debian-12&epoch=2" {
		t.Errorf("purl = %s", c.PURL)
	}
	if got := properties(c); got["aquasecurity:trivy:SrcVersion"] != "9.0.1378-2" || got["aquasecurity:trivy:SrcEpoch"] != "2" {
		t.Errorf("properties = %v, want the source version 9.0.1378-2 of epoch 2", got)
	}
}

func TestOnlyInstalledPackagesAreListed(t *testing.T) {
	b := mustSBOM(t, dpkg(hostA,
		`{"name":"bash","architecture":"amd64","version":"5.2","status":"install ok installed","source_name":"bash","source_version":"5.2"}`,
		`{"name":"exim4","architecture":"all","version":"4.96","status":"deinstall ok config-files","source_name":"exim4","source_version":"4.96"}`), bookworm)

	if len(b.Components) != 2 || b.Components[0].Type != "operating-system" || b.Components[1].Name != "bash" {
		t.Errorf("components = %+v, want the OS and bash", b.Components)
	}
}

func TestRecordWithoutAListOfPackagesGivesNoSBOM(t *testing.T) {
	for _, data := range []string{`{}`, `{"packages":"bash"}`, `{"installed":[{"name":"bash"}]}`} {
		r := record{KindVersion: 1, Host: "node01", MachineID: hostA, Data: json.RawMessage(data)}
		if _, err := dpkgSBOM(r, bookworm); err == nil {
			t.Errorf("data %s gave an SBOM, which a scanner would report as a host without vulnerabilities", data)
		}
	}
}

func mustSBOM(t *testing.T, packages record, s system) sbom {
	t.Helper()
	b, err := dpkgSBOM(packages, s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dpkg(machineID string, packages ...string) record {
	return record{KindVersion: 1, Host: "node01", MachineID: machineID, GeneratedAt: "2026-12-01T00:00:00Z",
		Data: json.RawMessage(`{"packages":[` + strings.Join(packages, ",") + `]}`)}
}

func properties(c component) map[string]string {
	got := map[string]string{}
	for _, p := range c.Properties {
		got[p.Name] = p.Value
	}
	return got
}
