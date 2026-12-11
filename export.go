package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// packageKind is a kind of record that tells the packages of a host, and
// how its SBOM is made.
type packageKind struct {
	producer, kind string
	sbom           func(packages record, s system) (sbom, error)
}

var packageKinds = []packageKind{
	{"hostfacts-dpkg", "dpkg", dpkgSBOM},
	{"hostfacts-rpm", "rpm", rpmSBOM},
}

// exported is a run of export: what was written, and the hosts that got
// no SBOM, each with what is wrong.
type exported struct {
	dir     string
	systems map[string]system
	// files is the SBOM of every host a record of packages was read of,
	// by its machine_id: empty for a host that got none.
	files   map[string]string
	without []string
}

// export writes the SBOM of every host that has both records it is made
// of, as this tool reads them. The other hosts are named, each with what
// is wrong, and fail the run, after the rest are written: one broken host
// must not hide the others from a scan, and must not pass for scanned.
func export(ctx context.Context, inv inventory, dir string) error {
	systems, err := inv.systems(ctx)
	if err != nil {
		return err
	}
	e := exported{dir: dir, systems: systems, files: map[string]string{}}
	for _, k := range packageKinds {
		// The records of every host, one at a time: the packages of
		// thousands of hosts do not fit in memory.
		err := inv.eachRecord(ctx, "/api/records?producer="+k.producer+"&kind="+k.kind, func(r record) error {
			return e.add(k, r)
		})
		if err != nil {
			return err
		}
	}
	e.nameHostsWithoutPackages()
	fmt.Printf("wrote the SBOM of %d hosts to %s\n", e.written(), dir)
	if len(e.without) > 0 {
		// In one order whatever the inventory's: the list is compared
		// between runs.
		slices.Sort(e.without)
		return fmt.Errorf("%d hosts got no SBOM: %s", len(e.without), strings.Join(e.without, "; "))
	}
	return nil
}

// add writes the SBOM of the host of a record of packages, or names the
// host.
func (e *exported) add(k packageKind, packages record) error {
	if file, read := e.files[packages.MachineID]; read {
		return e.second(k, packages, file)
	}
	b, err := hostSBOM(k, packages, e.systems)
	if err != nil {
		e.files[packages.MachineID] = ""
		e.name(packages.Host, packages.MachineID, err.Error())
		return nil
	}
	file := sbomFile(e.dir, b)
	e.files[packages.MachineID] = file
	return writeSBOM(file, b)
}

// second is a record of packages of a host another was read of. One SBOM
// tells the packages of one of them: the host gets none, not one a
// scanner would take for all it has.
func (e *exported) second(k packageKind, packages record, file string) error {
	if file == "" {
		return nil
	}
	e.files[packages.MachineID] = ""
	e.name(packages.Host, packages.MachineID, fmt.Sprintf("it has a %s record beside another of its packages, and an SBOM tells one of them", k.kind))
	return os.Remove(file)
}

// nameHostsWithoutPackages names the hosts whose os is known and whose
// packages no record tells: a host without an SBOM is not one without
// vulnerabilities, and whoever runs the scan is told which those are.
func (e *exported) nameHostsWithoutPackages() {
	for machineID, s := range e.systems {
		if _, read := e.files[machineID]; !read {
			e.name(s.host, machineID, "it has no record of its packages, a dpkg of hostfacts-dpkg or an rpm of hostfacts-rpm")
		}
	}
}

func (e *exported) name(host, machineID, wrong string) {
	e.without = append(e.without, fmt.Sprintf("%s (%s): %s", host, machineID, wrong))
}

func (e *exported) written() int {
	n := 0
	for _, file := range e.files {
		if file != "" {
			n++
		}
	}
	return n
}

// hostSBOM describes the host of a record of packages, or tells why it
// cannot.
func hostSBOM(k packageKind, packages record, systems map[string]system) (sbom, error) {
	if packages.KindVersion != knownVersion {
		return sbom{}, fmt.Errorf("its %s record has kind_version %d, and %d is the one known", k.kind, packages.KindVersion, knownVersion)
	}
	s, ok := systems[packages.MachineID]
	if !ok {
		return sbom{}, fmt.Errorf("it has no os record of hostfacts with kind_version %d", knownVersion)
	}
	return k.sbom(packages, s)
}

// sbomFile is where the SBOM of a host is written: under the host name
// and the machine_id. The name, as a scanner reports its findings by the
// file; the machine_id too, as two hosts may have one name.
func sbomFile(dir string, b sbom) string {
	return filepath.Join(dir, strings.ReplaceAll(b.host, string(filepath.Separator), "_")+"."+b.machineID+".cdx.json")
}

func writeSBOM(file string, b sbom) error {
	text, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(text, '\n'), 0o644)
}
