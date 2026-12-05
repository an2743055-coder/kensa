// Package remote fetches a GitHub repository's workflow files through the
// GitHub API, so a repository can be scanned without cloning it.
package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/an2743055-coder/kensa/internal/scan"
)

var client = &http.Client{Timeout: 30 * time.Second}

// Token returns a GitHub token from GITHUB_TOKEN or GH_TOKEN. Without one
// the API allows 60 requests an hour, which is enough for a repository or two.
func Token() string {
	if t := os.Getenv("GITHUB_TOKEN"); t != "" {
		return t
	}
	return os.Getenv("GH_TOKEN")
}

// Workflows downloads .github/workflows/*.yml and *.yaml from a repository's
// default branch. repo is "owner/name". Paths in the result are relative to
// the repository root, as in a local scan.
func Workflows(ctx context.Context, repo string) ([]scan.File, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil, fmt.Errorf("repository must look like owner/name, got %q", repo)
	}
	listURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/contents/.github/workflows", url.PathEscape(owner), url.PathEscape(name))
	body, status, err := get(ctx, listURL, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil // no workflows directory (or no such repository)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list workflows of %s: HTTP %d: %s", repo, status, firstLine(body))
	}
	var entries []struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
		URL  string `json:"url"`
		// DownloadURL is on raw.githubusercontent.com, which does not count
		// against the API rate limit (5,000 requests an hour with a token).
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("list workflows of %s: %w", repo, err)
	}

	var files []scan.File
	for _, e := range entries {
		lower := strings.ToLower(e.Name)
		if e.Type != "file" || !(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
			continue
		}
		data, status, err := []byte(nil), 0, error(nil)
		if strings.HasPrefix(e.DownloadURL, "https://raw.githubusercontent.com/") {
			data, status, err = get(ctx, e.DownloadURL, "*/*")
		}
		if err != nil || status != http.StatusOK {
			// Fall back to the API (private repositories need it).
			data, status, err = get(ctx, e.URL, "application/vnd.github.raw+json")
		}
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("fetch %s from %s: HTTP %d", e.Path, repo, status)
		}
		files = append(files, scan.File{Path: e.Path, Data: data})
	}
	return files, nil
}

func get(ctx context.Context, u, accept string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "kensa")
	if t := Token(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return body, resp.StatusCode, err
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
