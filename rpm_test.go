package main

import (
	"encoding/json"
	"strings"
	"testing"
)

var alma8 = system{ID: "almalinux", VersionID: "8.10"}

// The package URLs and properties are those Trivy 0.77 writes itself for
// these packages of an AlmaLinux 8 image.
func TestRPMPackageIsNamedAsTrivyNamesIt(t *testing.T) {
	b := mustRPMSBOM(t, rpm(hostA, `{"name":"bash","version":"4.4.20","release":"6.el8_10","architecture":"x86_64","source_rpm":"bash-4.4.20-6.el8_10.src.rpm"}`), alma8)

	c := b.Components[1]
	if b.Components[0].Name != "alma" || b.Components[0].Version != "8.10" {
		t.Errorf("os = %+v, want alma 8.10", b.Components[0])
	}
	if c.Version != "4.4.20-6.el8_10" || c.PURL != "pkg:rpm/alma/bash@4.4.20-6.el8_10?arch=x86_64&distro=alma-8.10" {
		t.Errorf("version = %s, purl = %s", c.Version, c.PURL)
	}
	if got := properties(c); got["aquasecurity:trivy:SrcName"] != "bash" || got["aquasecurity:trivy:SrcVersion"] != "4.4.20" || got["aquasecurity:trivy:SrcRelease"] != "6.el8_10" {
		t.Errorf("properties = %v, want the source bash 4.4.20 6.el8_10", got)
	}
}

// openssl-libs comes from the source package openssl; its epoch is the
// source's too.
func TestRPMPackageWithAnEpochCarriesItInEveryPlaceTrivyReadsItFrom(t *testing.T) {
	b := mustRPMSBOM(t, rpm(hostA, `{"name":"openssl-libs","epoch":"1","version":"1.1.1k","release":"18.el8_6","architecture":"x86_64","source_rpm":"openssl-1.1.1k-18.el8_6.src.rpm"}`), alma8)

	c := b.Components[1]
	if c.Version != "1:1.1.1k-18.el8_6" || c.PURL != "pkg:rpm/alma/openssl-libs@1.1.1k-18.el8_6?arch=x86_64&distro=alma-8.10&epoch=1" {
		t.Errorf("version = %s, purl = %s", c.Version, c.PURL)
	}
	if got := properties(c); got["aquasecurity:trivy:SrcName"] != "openssl" || got["aquasecurity:trivy:SrcEpoch"] != "1" {
		t.Errorf("properties = %v, want the source openssl of epoch 1", got)
	}
}

// Without its module stream a package is matched to the advisories of the
// stream that is not a module.
func TestRPMPackageFromAModuleNamesItsStream(t *testing.T) {
	b := mustRPMSBOM(t, rpm(hostA, `{"name":"npm","epoch":"1","version":"10.8.2","release":"1.20.20.2.1.module_el8.10.0+4165+3f200bda","architecture":"x86_64","source_rpm":"nodejs-20.20.2-1.module_el8.10.0+4165+3f200bda.src.rpm","modularity_label":"nodejs:20:8100020260415210249:9edba152"}`), alma8)

	c := b.Components[1]
	if !strings.HasPrefix(c.PURL, "pkg:rpm/alma/npm@10.8.2-1.20.20.2.1.module_el8.10.0%2B4165%2B3f200bda?") || !strings.Contains(c.PURL, "modularitylabel=nodejs%3A20%3A8100020260415210249%3A9edba152") {
		t.Errorf("purl = %s", c.PURL)
	}
	if got := properties(c); got["aquasecurity:trivy:Modularitylabel"] != "nodejs:20:8100020260415210249:9edba152" || got["aquasecurity:trivy:SrcName"] != "nodejs" || got["aquasecurity:trivy:SrcRelease"] != "1.module_el8.10.0+4165+3f200bda" {
		t.Errorf("properties = %v, want the stream and the source nodejs", got)
	}
}

// gpg-pubkey has no architecture and no source package.
func TestRPMPackageWithoutASourceIsListedWithoutOne(t *testing.T) {
	b := mustRPMSBOM(t, rpm(hostA, `{"name":"gpg-pubkey","version":"3abb34f8","release":"5ffd890e"}`), alma8)

	c := b.Components[1]
	if c.PURL != "pkg:rpm/alma/gpg-pubkey@3abb34f8-5ffd890e?distro=alma-8.10" || len(c.Properties) != 0 {
		t.Errorf("purl = %s with properties %v", c.PURL, c.Properties)
	}
}

func TestSourceRPMOfAnotherShapeGivesNoSBOM(t *testing.T) {
	for _, file := range []string{"bash", "bash.src.rpm", "bash-4.4.20.src.rpm", "bash-4.4.20-6.el8_10"} {
		r := rpm(hostA, `{"name":"bash","version":"4.4.20","release":"6.el8_10","architecture":"x86_64","source_rpm":"`+file+`"}`)
		if _, err := rpmSBOM(r, alma8); err == nil {
			t.Errorf("source_rpm %s gave an SBOM, in which bash is matched to no source", file)
		}
	}
}

func TestRPMRecordWithoutAListOfPackagesGivesNoSBOM(t *testing.T) {
	for _, data := range []string{`{}`, `{"packages":"bash"}`} {
		r := record{KindVersion: 1, Host: "node01", MachineID: hostA, Data: json.RawMessage(data)}
		if _, err := rpmSBOM(r, alma8); err == nil {
			t.Errorf("data %s gave an SBOM, which a scanner would report as a host without vulnerabilities", data)
		}
	}
}

func mustRPMSBOM(t *testing.T, packages record, s system) sbom {
	t.Helper()
	b, err := rpmSBOM(packages, s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rpm(machineID string, packages ...string) record {
	return record{KindVersion: 1, Host: "node01", MachineID: machineID, GeneratedAt: "2026-12-01T00:00:00Z",
		Data: json.RawMessage(`{"packages":[` + strings.Join(packages, ",") + `]}`)}
}
