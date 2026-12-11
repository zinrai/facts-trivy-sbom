package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// sbom is a CycloneDX SBOM of one host, as far as Trivy
// reads it: the OS and the installed packages.
type sbom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`

	host, machineID string
}

type metadata struct {
	Timestamp string    `json:"timestamp"`
	Component component `json:"component"`
}

type component struct {
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

const installed = "install ok installed"

// newSBOM describes the host of a record of packages and its OS, by the
// name Trivy has for the OS, without the packages yet.
func newSBOM(packages record, osName, osVersion string) sbom {
	id := packages.MachineID
	return sbom{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		// A machine_id is 32 hexadecimal digits, which a UUID is too.
		SerialNumber: "urn:uuid:" + strings.Join([]string{id[:8], id[8:12], id[12:16], id[16:20], id[20:]}, "-"),
		Version:      1,
		Metadata: metadata{
			Timestamp: packages.GeneratedAt,
			// platform, not device: Trivy refuses an SBOM about a device.
			Component: component{Type: "platform", Name: packages.Host},
		},
		Components: []component{{Type: "operating-system", Name: osName, Version: osVersion}},
		host:       packages.Host,
		machineID:  id,
	}
}

// dpkgSBOM describes a host from its dpkg record and its OS. The id of
// its os-release is the name Trivy has for it: debian, ubuntu.
func dpkgSBOM(packages record, s system) (sbom, error) {
	var data struct {
		Packages *[]pkg `json:"packages"`
	}
	// The inventory checked the record against its schema only as far as
	// data being an object. No SBOM, not one without packages, when they
	// are not a list: a scanner would report the host as clean.
	if err := json.Unmarshal(packages.Data, &data); err != nil || data.Packages == nil {
		return sbom{}, errors.New("its dpkg record has no list of packages")
	}
	b := newSBOM(packages, s.ID, s.VersionID)
	for _, p := range *data.Packages {
		// Only what is installed: a removed package whose configuration
		// files remain is listed by dpkg and runs nothing.
		if p.Status == installed {
			b.Components = append(b.Components, packageComponent(p, s))
		}
	}
	return b, nil
}

// packageComponent names a package the way Trivy finds its
// vulnerabilities. Its source package too, as Trivy's properties: Debian
// tracks vulnerabilities by source package, a package URL names only the
// binary one, and without them libssl3 is not matched to openssl.
func packageComponent(p pkg, s system) component {
	epoch, version := splitEpoch(p.Version)
	sourceEpoch, sourceVersion := splitEpoch(p.SourceVersion)
	q := url.Values{}
	q.Set("arch", p.Architecture)
	q.Set("distro", s.ID+"-"+s.VersionID)
	c := component{
		Type:    "library",
		Name:    p.Name,
		Version: p.Version,
		PURL:    "pkg:deb/" + url.PathEscape(s.ID) + "/" + url.PathEscape(p.Name) + "@" + url.PathEscape(version) + "?" + q.Encode(),
		Properties: []property{
			{"aquasecurity:trivy:SrcName", p.SourceName},
			{"aquasecurity:trivy:SrcVersion", sourceVersion},
		},
	}
	// The epoch as a qualifier, not in the version: a colon there is read
	// as part of the package URL's scheme by some parsers.
	if epoch != "" {
		c.PURL += "&epoch=" + epoch
	}
	if sourceEpoch != "" {
		c.Properties = append(c.Properties, property{"aquasecurity:trivy:SrcEpoch", sourceEpoch})
	}
	return c
}

// splitEpoch splits "2:9.0.1378-2" into "2" and "9.0.1378-2".
func splitEpoch(version string) (string, string) {
	epoch, rest, found := strings.Cut(version, ":")
	if !found {
		return "", version
	}
	return epoch, rest
}
