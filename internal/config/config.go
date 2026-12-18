// Package config loads tenantgate's declarative configuration.
//
// Everything that varies per installation (tenants, upstream model servers,
// prices) lives in one JSON file so the same container image can be promoted
// unchanged from a SaaS cluster to a customer VPC or an air-gapped site.
// Secrets are never stored in the file: upstream API keys are referenced by
// environment-variable name and tenant keys are stored only as SHA-256 hashes.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	Tenants   []Tenant         `json:"tenants"`
	Upstreams []Upstream       `json:"upstreams"`
	Pricing   map[string]Price `json:"pricing"`
}

type Tenant struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	KeySHA256        []string `json:"key_sha256"`     // hex SHA-256 of each valid API key (supports rotation)
	AllowedModels    []string `json:"allowed_models"` // "*" allows every routed model
	RequestsPerMin   int      `json:"requests_per_minute"`
	MonthlyBudgetUSD float64  `json:"monthly_budget_usd"` // 0 = unlimited
}

type Upstream struct {
	Name      string   `json:"name"`
	BaseURL   string   `json:"base_url"`    // OpenAI-compatible, e.g. http://vllm:8000
	APIKeyEnv string   `json:"api_key_env"` // optional env var holding the upstream key
	Models    []string `json:"models"`
	Priority  int      `json:"priority"` // lower is tried first
	TimeoutMS int      `json:"timeout_ms"`
}

// Price is USD per 1,000 tokens.
type Price struct {
	InputPer1K  float64 `json:"input_per_1k"`
	OutputPer1K float64 `json:"output_per_1k"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- config path is operator-supplied
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &c, c.Validate()
}

func (c *Config) Validate() error {
	var errs []error
	seen := map[string]bool{}
	for _, t := range c.Tenants {
		if t.ID == "" {
			errs = append(errs, errors.New("tenant with empty id"))
		}
		if seen[t.ID] {
			errs = append(errs, fmt.Errorf("duplicate tenant id %q", t.ID))
		}
		seen[t.ID] = true
		if len(t.KeySHA256) == 0 {
			errs = append(errs, fmt.Errorf("tenant %q has no keys", t.ID))
		}
		for _, h := range t.KeySHA256 {
			if len(h) != 64 {
				errs = append(errs, fmt.Errorf("tenant %q: key_sha256 must be 64 hex chars", t.ID))
			}
		}
		if t.RequestsPerMin < 0 || t.MonthlyBudgetUSD < 0 {
			errs = append(errs, fmt.Errorf("tenant %q: negative limit", t.ID))
		}
	}
	if len(c.Upstreams) == 0 {
		errs = append(errs, errors.New("at least one upstream is required"))
	}
	for _, u := range c.Upstreams {
		if u.Name == "" || u.BaseURL == "" || len(u.Models) == 0 {
			errs = append(errs, fmt.Errorf("upstream %q needs name, base_url and models", u.Name))
		}
	}
	return errors.Join(errs...)
}
