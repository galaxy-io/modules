package datastore

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
)

// KeysFromDir reads the keys in dir: one base64-encoded AES key per file,
// named by its id. Names starting with "." are skipped, so a mounted
// Kubernetes Secret, whose keys are links into a hidden ..data directory,
// reads as just its keys.
func KeysFromDir(dir string) (map[string][]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("secret/datastore: keys: %w", err)
	}
	defer func() { _ = root.Close() }()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("secret/datastore: keys: %w", err)
	}
	keys := map[string][]byte{}
	for _, e := range entries {
		id := e.Name()
		if strings.HasPrefix(id, ".") {
			continue
		}
		// root follows the links a mounted Secret is made of, but none that
		// leads out of dir. A key that cannot be inspected, such as a broken
		// link, is an error: skipping it would leave its rows unreadable.
		info, err := root.Stat(id)
		if err != nil {
			return nil, fmt.Errorf("secret/datastore: key %q: %w", id, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		raw, err := root.ReadFile(id)
		if err != nil {
			return nil, fmt.Errorf("secret/datastore: key %q: %w", id, err)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("secret/datastore: key %q must be base64: %w", id, err)
		}
		keys[id] = key
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("secret/datastore: no keys in %s", dir)
	}
	return keys, nil
}
