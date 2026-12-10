package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// export writes the SBOM of every host that has both records it is made
// of, as this tool reads them. The other hosts are named, each with what
// is wrong, and fail the run, after the rest are written: one broken host
// must not hide the others from a scan, and must not pass for scanned.
func export(ctx context.Context, inv inventory, dir string) error {
	systems, err := inv.systems(ctx)
	if err != nil {
		return err
	}
	var without []string
	written := 0
	// The dpkg record of every host, one at a time: the packages of
	// thousands of hosts do not fit in memory.
	err = inv.eachRecord(ctx, "/api/records?producer=hostfacts-dpkg&kind=dpkg", func(r record) error {
		b, err := hostSBOM(r, systems)
		if err != nil {
			without = append(without, fmt.Sprintf("%s (%s): %v", r.Host, r.MachineID, err))
			return nil
		}
		written++
		return writeSBOM(dir, b)
	})
	if err != nil {
		return err
	}
	fmt.Printf("wrote the SBOM of %d hosts to %s\n", written, dir)
	if len(without) > 0 {
		return fmt.Errorf("%d hosts got no SBOM: %s", len(without), strings.Join(without, "; "))
	}
	return nil
}

// hostSBOM describes the host of a dpkg record, or tells why it cannot.
func hostSBOM(packages record, systems map[string]system) (sbom, error) {
	if packages.KindVersion != knownVersion {
		return sbom{}, fmt.Errorf("its dpkg record has kind_version %d, and %d is the one known", packages.KindVersion, knownVersion)
	}
	s, ok := systems[packages.MachineID]
	if !ok {
		return sbom{}, fmt.Errorf("it has no os record of hostfacts with kind_version %d", knownVersion)
	}
	return newSBOM(packages, s)
}

// writeSBOM writes the SBOM under the host name and the machine_id. The
// name, as a scanner reports its findings by the file; the machine_id too,
// as two hosts may have one name.
func writeSBOM(dir string, b sbom) error {
	text, err := json.Marshal(b)
	if err != nil {
		return err
	}
	name := strings.ReplaceAll(b.host, string(filepath.Separator), "_") + "." + b.machineID + ".cdx.json"
	return os.WriteFile(filepath.Join(dir, name), append(text, '\n'), 0o644)
}
