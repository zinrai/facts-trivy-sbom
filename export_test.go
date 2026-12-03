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

func line(machineID, host string) string {
	return dpkgLine(machineID, host, 1)
}

func dpkgLine(machineID, host string, kindVersion int) string {
	return fmt.Sprintf(`{"kind_version":%d,"host":%q,"machine_id":%q,"generated_at":"2026-12-01T00:00:00Z","data":{"packages":[]}}`+"\n", kindVersion, host, machineID)
}

func osLine(machineID string, kindVersion int) string {
	return fmt.Sprintf(`{"kind_version":%d,"host":"a","machine_id":%q,"generated_at":"2026-12-01T00:00:00Z","data":{"id":"debian","version_id":"12"}}`+"\n", kindVersion, machineID)
}

// fakeInventory answers /api/records by its query.
func fakeInventory(t *testing.T, byQuery map[string]string) inventory {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := byQuery[r.URL.RawQuery]
		if !ok || r.URL.Path != "/api/records" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(fake.Close)
	return inventory{base: fake.URL, client: fake.Client()}
}
