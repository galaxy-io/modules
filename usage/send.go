package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
)

const sendTimeout = 10 * time.Second

type event struct {
	APIKey     string                     `json:"api_key"`
	Event      string                     `json:"event"`
	DistinctID string                     `json:"distinct_id"`
	UUID       string                     `json:"uuid"`
	Timestamp  string                     `json:"timestamp"`
	Properties map[string]json.RawMessage `json:"properties"`
}

func payload(key string, install Install, day Day, app App, report any) ([]byte, error) {
	encoded, err := json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("usage: encode report: %w", err)
	}
	properties := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &properties); err != nil {
		return nil, fmt.Errorf("usage: report is not a JSON object: %w", err)
	}
	fixed := map[string]any{
		"install":                 install.ID,
		"day":                     day.String(),
		"app":                     app,
		"$process_person_profile": false,
		"$geoip_disable":          true,
	}
	for name, value := range fixed {
		if _, taken := properties[name]; taken {
			return nil, fmt.Errorf("usage: report sets reserved property %q", name)
		}
		if properties[name], err = json.Marshal(value); err != nil {
			return nil, fmt.Errorf("usage: encode %s: %w", name, err)
		}
	}
	body, err := json.MarshalIndent(event{ // #nosec G117 -- the PostHog project key is public and can only send events
		APIKey:     key,
		Event:      Event,
		DistinctID: install.ID,
		UUID:       uuid.NewSHA1(uuid.NameSpaceURL, []byte(Event+"/"+app.Product+"/"+install.ID+"/"+day.String())).String(),
		Timestamp:  day.End.Add(-time.Second).Format(time.RFC3339),
		Properties: properties,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("usage: encode event: %w", err)
	}
	return body, nil
}

func send(ctx context.Context, client *http.Client, endpoint string, payload []byte) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/i/v0/e/", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("usage: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("usage: send: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("usage: send: status %d", resp.StatusCode)
	}
	return nil
}
