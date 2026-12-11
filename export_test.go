package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostWithoutItsOSFailsTheRunAfterTheOthersAreWritten(t *testing.T) {
	inv := fakeInventory(t, map[string]string{
		"producer=hostfacts&kind=os":        osLine(hostA, 1),
		"producer=hostfacts-dpkg&kind=dpkg": line(hostB, "b") + line(hostA, "a"),
	})
	dir := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	err := export(context.Background(), inv, dir)

	if err == nil || !strings.Contains(err.Error(), hostB) {
		t.Errorf("error = %v, want one that names %s", err, hostB)
	}
	if _, err := os.Stat(filepath.Join(dir, "a."+hostA+".cdx.json")); err != nil {
		t.Errorf("the SBOM of %s was not written: %v", hostA, err)
	}
}

func TestRecordOfAKindVersionNotKnownGivesNoSBOM(t *testing.T) {
	for name, records := range map[string]map[string]string{
		"dpkg": {"producer=hostfacts&kind=os": osLine(hostA, 1), "producer=hostfacts-dpkg&kind=dpkg": dpkgLine(hostA, "a", 2)},
		"os":   {"producer=hostfacts&kind=os": osLine(hostA, 2), "producer=hostfacts-dpkg&kind=dpkg": dpkgLine(hostA, "a", 1)},
	} {
		dir := filepath.Join(t.TempDir(), "out")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}

		err := export(context.Background(), fakeInventory(t, records), dir)

		written, _ := os.ReadDir(dir)
		if err == nil || !strings.Contains(err.Error(), hostA) || len(written) != 0 {
			t.Errorf("%s of kind_version 2: error = %v with %d files written, want an error that names the host and no SBOM", name, err, len(written))
		}
	}
}

// A host without an SBOM is not a host without vulnerabilities: whoever
// runs the scan must be told which hosts it did not cover.
func TestHostWithoutARecordOfItsPackagesIsNamed(t *testing.T) {
	inv := fakeInventory(t, map[string]string{
		"producer=hostfacts&kind=os":        osLine(hostA, 1) + osLine(hostB, 1),
		"producer=hostfacts-dpkg&kind=dpkg": line(hostA, "a"),
	})

	written, err := exportInto(t, inv)

	if err == nil || !strings.Contains(err.Error(), hostB) || strings.Contains(err.Error(), hostA) || len(written) != 1 {
		t.Errorf("error = %v with %d files written, want one that names %s alone and the SBOM of the other", err, len(written), hostB)
	}
}

func TestHostOfAnRPMRecordGetsAnSBOM(t *testing.T) {
	inv := fakeInventory(t, map[string]string{
		"producer=hostfacts&kind=os":      osLineOf(hostA, "almalinux", "9.6"),
		"producer=hostfacts-rpm&kind=rpm": line(hostA, "a"),
	})

	written, err := exportInto(t, inv)

	if err != nil || len(written) != 1 {
		t.Errorf("error = %v with %d files written, want the SBOM of the host", err, len(written))
	}
}

// Under a name Trivy does not know, it reports a host as without
// vulnerabilities.
func TestRPMHostOfAnOSTrivysNameIsNotKnownOfGetsNoSBOM(t *testing.T) {
	inv := fakeInventory(t, map[string]string{
		"producer=hostfacts&kind=os":      osLineOf(hostA, "rhel", "9.6"),
		"producer=hostfacts-rpm&kind=rpm": line(hostA, "a"),
	})

	written, err := exportInto(t, inv)

	if err == nil || !strings.Contains(err.Error(), hostA) || len(written) != 0 {
		t.Errorf("error = %v with %d files written, want one that names the host and no SBOM", err, len(written))
	}
}

// One SBOM tells the packages of one record: that of dpkg alone would
// pass for all the host has.
func TestHostWithADpkgAndAnRPMRecordGetsNoSBOM(t *testing.T) {
	inv := fakeInventory(t, map[string]string{
		"producer=hostfacts&kind=os":        osLine(hostA, 1),
		"producer=hostfacts-dpkg&kind=dpkg": line(hostA, "a"),
		"producer=hostfacts-rpm&kind=rpm":   line(hostA, "a"),
	})

	written, err := exportInto(t, inv)

	if err == nil || !strings.Contains(err.Error(), hostA) || len(written) != 0 {
		t.Errorf("error = %v with %d files written, want one that names the host and no SBOM", err, len(written))
	}
}

func exportInto(t *testing.T, inv inventory) ([]os.DirEntry, error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	err := export(context.Background(), inv, dir)
	written, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	return written, err
}

func line(machineID, host string) string {
	return dpkgLine(machineID, host, 1)
}

func dpkgLine(machineID, host string, kindVersion int) string {
	return fmt.Sprintf(`{"kind_version":%d,"host":%q,"machine_id":%q,"generated_at":"2026-12-01T00:00:00Z","data":{"packages":[]}}`+"\n", kindVersion, host, machineID)
}

func osLine(machineID string, kindVersion int) string {
	return fmt.Sprintf(`{"kind_version":%d,"host":"a","machine_id":%q,"generated_at":"2026-12-01T00:00:00Z","data":{"id":"debian","version_id":"12"}}`+"\n", kindVersion, machineID)
}

func osLineOf(machineID, id, versionID string) string {
	return fmt.Sprintf(`{"kind_version":1,"host":"a","machine_id":%q,"generated_at":"2026-12-01T00:00:00Z","data":{"id":%q,"version_id":%q}}`+"\n", machineID, id, versionID)
}

// fakeInventory answers /api/records by its query, and nothing for a
// query it was given no records for, as facts-inventory does for a kind
// no host has.
func fakeInventory(t *testing.T, byQuery map[string]string) inventory {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/records" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(byQuery[r.URL.RawQuery]))
	}))
	t.Cleanup(fake.Close)
	return inventory{base: fake.URL, client: fake.Client()}
}
