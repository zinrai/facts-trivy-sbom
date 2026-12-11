package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// rpmPkg is one of the packages of hostfacts-rpm's rpm.
type rpmPkg struct {
	Name            string `json:"name"`
	Epoch           string `json:"epoch"`
	Version         string `json:"version"`
	Release         string `json:"release"`
	Architecture    string `json:"architecture"`
	SourceRPM       string `json:"source_rpm"`
	ModularityLabel string `json:"modularity_label"`
}

// trivyNames are the names Trivy has for the systems whose rpm packages
// it was seen to find the vulnerabilities of from an SBOM of this tool, by
// the id of their os-release. Not every system that uses rpm: under a
// name Trivy does not know, it reports a host as without vulnerabilities.
// Not rhel: Trivy matches its packages by the repositories they came
// from, which the rpm record does not hold.
var trivyNames = map[string]string{
	"almalinux": "alma",
	"rocky":     "rocky",
}

// rpmSBOM describes a host from its rpm record and its OS.
func rpmSBOM(packages record, s system) (sbom, error) {
	osName, known := trivyNames[s.ID]
	if !known {
		return sbom{}, fmt.Errorf("its os is %q, and the name Trivy has for it is not known to this tool", s.ID)
	}
	var data struct {
		Packages *[]rpmPkg `json:"packages"`
	}
	// As for dpkg: no SBOM, not one without packages.
	if err := json.Unmarshal(packages.Data, &data); err != nil || data.Packages == nil {
		return sbom{}, errors.New("its rpm record has no list of packages")
	}
	b := newSBOM(packages, osName, s.VersionID)
	for _, p := range *data.Packages {
		c, err := rpmComponent(p, osName, s.VersionID)
		if err != nil {
			return sbom{}, err
		}
		b.Components = append(b.Components, c)
	}
	return b, nil
}

// rpmComponent names a package the way Trivy writes it for an rpm system
// itself: the package URL with its qualifiers, and the source package and
// the module stream as Trivy's properties.
func rpmComponent(p rpmPkg, osName, osVersion string) (component, error) {
	version := p.Version + "-" + p.Release
	q := url.Values{}
	q.Set("distro", osName+"-"+osVersion)
	c := component{Type: "library", Name: p.Name, Version: version}
	// A key has no architecture, and no source package.
	if p.Architecture != "" {
		q.Set("arch", p.Architecture)
	}
	if p.Epoch != "" {
		q.Set("epoch", p.Epoch)
		c.Version = p.Epoch + ":" + version
		c.Properties = append(c.Properties, property{"aquasecurity:trivy:SrcEpoch", p.Epoch})
	}
	if p.ModularityLabel != "" {
		q.Set("modularitylabel", p.ModularityLabel)
		c.Properties = append(c.Properties, property{"aquasecurity:trivy:Modularitylabel", p.ModularityLabel})
	}
	// A plus escaped, as Trivy writes it: the release of a package from a
	// module has several.
	c.PURL = "pkg:rpm/" + osName + "/" + url.PathEscape(p.Name) + "@" + strings.ReplaceAll(url.PathEscape(version), "+", "%2B") + "?" + q.Encode()
	if p.SourceRPM == "" {
		return c, nil
	}
	name, sourceVersion, release, err := splitSourceRPM(p.SourceRPM)
	if err != nil {
		return component{}, fmt.Errorf("its package %s: %w", p.Name, err)
	}
	c.Properties = append(c.Properties,
		property{"aquasecurity:trivy:SrcName", name},
		property{"aquasecurity:trivy:SrcVersion", sourceVersion},
		property{"aquasecurity:trivy:SrcRelease", release})
	return c, nil
}

// splitSourceRPM splits "openssl-3.2.2-6.el9_5.1.src.rpm" into openssl,
// 3.2.2 and 6.el9_5.1. From the end: a name holds hyphens, a version and
// a release do not. A file name of another shape gives no SBOM: without
// its source a package is not matched to what is known of it.
func splitSourceRPM(file string) (name, version, release string, err error) {
	bad := fmt.Errorf("source_rpm %q is not NAME-VERSION-RELEASE.src.rpm", file)
	nvr, isRPM := strings.CutSuffix(file, ".rpm")
	dot := strings.LastIndex(nvr, ".")
	if !isRPM || dot < 0 {
		return "", "", "", bad
	}
	parts := strings.Split(nvr[:dot], "-")
	if len(parts) < 3 {
		return "", "", "", bad
	}
	n := len(parts)
	return strings.Join(parts[:n-2], "-"), parts[n-2], parts[n-1], nil
}
