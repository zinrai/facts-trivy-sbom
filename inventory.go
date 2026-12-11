package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// inventory is the facts-inventory the records are read from.
type inventory struct {
	base   string
	client *http.Client
}

// record is a record of a producer this tool knows the data of. Data is
// read by what the caller asked for: an os of hostfacts, a dpkg of
// hostfacts-dpkg or an rpm of hostfacts-rpm.
type record struct {
	KindVersion int             `json:"kind_version"`
	Host        string          `json:"host"`
	MachineID   string          `json:"machine_id"`
	GeneratedAt string          `json:"generated_at"`
	Data        json.RawMessage `json:"data"`
}

// system is the data of hostfacts' os, as far as an SBOM names it, and
// the name of its host: a host without packages is told by it.
type system struct {
	ID        string `json:"id"`
	VersionID string `json:"version_id"`

	host string
}

// pkg is one of the packages of hostfacts-dpkg's dpkg.
type pkg struct {
	Name          string `json:"name"`
	Architecture  string `json:"architecture"`
	Version       string `json:"version"`
	Status        string `json:"status"`
	SourceName    string `json:"source_name"`
	SourceVersion string `json:"source_version"`
}

// knownVersion is the kind_version of os, of dpkg and of rpm whose data
// this tool reads. A record of another is not read as if it were this one: packages
// under another name would give an SBOM without them, which a scanner
// reports as a host without vulnerabilities.
const knownVersion = 1

// systems returns the OS of every host by its machine_id, of the records
// whose kind_version is known.
func (inv inventory) systems(ctx context.Context) (map[string]system, error) {
	systems := map[string]system{}
	err := inv.eachRecord(ctx, "/api/records?producer=hostfacts&kind=os", func(r record) error {
		if r.KindVersion != knownVersion {
			return nil
		}
		s := system{host: r.Host}
		if err := json.Unmarshal(r.Data, &s); err != nil {
			return err
		}
		systems[r.MachineID] = s
		return nil
	})
	return systems, err
}

func (inv inventory) eachRecord(ctx context.Context, path string, f func(record) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, inv.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := inv.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s: %s", path, resp.Status, strings.TrimSpace(string(said)))
	}
	dec := json.NewDecoder(resp.Body)
	for dec.More() {
		var r record
		if err := dec.Decode(&r); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := f(r); err != nil {
			return err
		}
	}
	// A body cut short by a failure of the inventory ends in an error of
	// the connection, which More reports as no more: ask the decoder.
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%s: the response ended early: %v", path, err)
	}
	return nil
}
