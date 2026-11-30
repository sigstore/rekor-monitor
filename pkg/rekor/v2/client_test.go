// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package v2

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

func newSigningConfig(t *testing.T, rekorLogs ...root.Service) *root.SigningConfig {
	t.Helper()
	signingConfig, err := root.NewSigningConfig(root.SigningConfigMediaType02, nil, nil, rekorLogs, root.ServiceConfiguration{}, nil, root.ServiceConfiguration{})
	if err != nil {
		t.Fatalf("creating signing config: %v", err)
	}
	return signingConfig
}

func TestReadSigningConfigs(t *testing.T) {
	signingConfigJSON := func(url string, version int) []byte {
		return []byte(`{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json",` +
			`"rekorTlogUrls":[{"url":"` + url + `","majorApiVersion":` + strconv.Itoa(version) +
			`,"validFor":{"start":"2025-01-01T00:00:00Z"},"operator":"example"}],"rekorTlogConfig":{"selector":"ANY"}}`)
	}
	v2JSON := signingConfigJSON("https://log2025-1.rekor.example.dev", 2)
	v1JSON := signingConfigJSON("https://rekor.example.dev", 1)
	notFound := errors.New("target not found")
	tests := []struct {
		name       string
		targets    map[string][]byte
		wantURLs   []string
		wantErrFor []string
	}{
		{"both targets", map[string][]byte{SigningConfigRekorV2Target: v2JSON, signingConfigTarget: v1JSON}, []string{"https://log2025-1.rekor.example.dev", "https://rekor.example.dev"}, nil},
		{"only the default target", map[string][]byte{signingConfigTarget: v1JSON}, []string{"https://rekor.example.dev"}, []string{SigningConfigRekorV2Target}},
		{"only the v2 target", map[string][]byte{SigningConfigRekorV2Target: v2JSON}, []string{"https://log2025-1.rekor.example.dev"}, []string{signingConfigTarget}},
		{"v2 target does not parse", map[string][]byte{SigningConfigRekorV2Target: []byte("{"), signingConfigTarget: v1JSON}, []string{"https://rekor.example.dev"}, []string{"error parsing " + SigningConfigRekorV2Target}},
		{"neither target", map[string][]byte{}, nil, []string{SigningConfigRekorV2Target, signingConfigTarget}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getTarget := func(target string) ([]byte, error) {
				if b, ok := tt.targets[target]; ok {
					return b, nil
				}
				return nil, notFound
			}
			configs, err := readSigningConfigs(getTarget)
			var gotURLs []string
			for _, c := range configs {
				gotURLs = append(gotURLs, c.RekorLogURLs()[0].URL)
			}
			if !slices.Equal(gotURLs, tt.wantURLs) {
				t.Errorf("configs = %v, want %v", gotURLs, tt.wantURLs)
			}
			if len(tt.wantErrFor) == 0 && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			for _, want := range tt.wantErrFor {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("error %v does not name %q", err, want)
				}
			}
		})
	}
}

func TestSelectSigningConfig(t *testing.T) {
	v1Log := root.Service{URL: "https://rekor.example.dev", MajorAPIVersion: 1}
	v2Shard := root.Service{URL: "https://log2025-1.rekor.example.dev", MajorAPIVersion: 2}
	v2Config := newSigningConfig(t, v2Shard)
	v1Config := newSigningConfig(t, v1Log)
	mixedConfig := newSigningConfig(t, v2Shard, v1Log)

	tests := []struct {
		name        string
		configs     []*root.SigningConfig
		serverURL   string
		wantConfig  *root.SigningConfig
		wantVersion uint32
		wantListed  bool
	}{
		{"v2 shard listed only in the v2 config", []*root.SigningConfig{v2Config, v1Config}, v2Shard.URL, v2Config, 2, true},
		{"v1 log listed only in the default config", []*root.SigningConfig{v2Config, v1Config}, v1Log.URL, v1Config, 1, true},
		{"only a default config, listing both versions", []*root.SigningConfig{mixedConfig}, v2Shard.URL, mixedConfig, 2, true},
		{"only a v2 config", []*root.SigningConfig{v2Config}, v2Shard.URL, v2Config, 2, true},
		{"unlisted URL keeps version 1, default config", []*root.SigningConfig{v2Config, v1Config}, "https://other.example.dev", v1Config, 1, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotConfig, gotVersion, gotListed := SelectSigningConfig(tt.configs, tt.serverURL)
			if gotConfig != tt.wantConfig || gotVersion != tt.wantVersion || gotListed != tt.wantListed {
				t.Errorf("SelectSigningConfig() = (%p, %d, %t), want (%p, %d, %t)", gotConfig, gotVersion, gotListed, tt.wantConfig, tt.wantVersion, tt.wantListed)
			}
		})
	}
}

func TestSigningConfigWithV2Shards(t *testing.T) {
	v1Config := newSigningConfig(t, root.Service{URL: "https://rekor.example.dev", MajorAPIVersion: 1})
	v2Config := newSigningConfig(t, root.Service{URL: "https://log2025-1.rekor.example.dev", MajorAPIVersion: 2})
	if got, ok := signingConfigWithV2Shards([]*root.SigningConfig{v2Config, v1Config}); got != v2Config || !ok {
		t.Errorf("v2 config first: got (%p, %t), want the v2 config %p", got, ok, v2Config)
	}
	if got, ok := signingConfigWithV2Shards([]*root.SigningConfig{v1Config, v2Config}); got != v2Config || !ok {
		t.Errorf("v2 config second: got (%p, %t), want the v2 config %p", got, ok, v2Config)
	}
	if got, ok := signingConfigWithV2Shards([]*root.SigningConfig{v1Config}); got != v1Config || ok {
		t.Errorf("no v2 shard: got (%p, %t), want the first config %p and false", got, ok, v1Config)
	}
}

func TestShardReadURL(t *testing.T) {
	tests := map[string]string{
		"https://log2025-1.rekor.sigstore.dev":  "https://log2025-1.rekor.sigstore.dev/api/v2",
		"https://log2025-1.rekor.sigstore.dev/": "https://log2025-1.rekor.sigstore.dev/api/v2",
		"http://localhost:3003":                 "http://localhost:3003/api/v2",
	}
	for in, want := range tests {
		if got := shardReadURL(in); got != want {
			t.Errorf("shardReadURL(%q) = %q, want %q", in, got, want)
		}
	}
}
