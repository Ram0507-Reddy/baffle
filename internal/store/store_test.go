package store

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileStorePersistenceAndBlocklist(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bans.json")
	now := time.Now().UTC()

	s1 := NewFileStore(p, 2, time.Hour)
	if s1.RecordViolation("203.0.113.0/24", now) {
		t.Fatalf("should not ban on 1st violation")
	}
	if !s1.RecordViolation("203.0.113.0/24", now) {
		t.Fatalf("expected ban on 2nd violation")
	}

	// Reload from disk to confirm persistence across restarts.
	s2 := NewFileStore(p, 2, time.Hour)
	if !s2.IsBanned("203.0.113.0/24", now) {
		t.Fatalf("expected ban to persist after reload")
	}

	rr := httptest.NewRecorder()
	BlocklistHandler(s2)(rr, httptest.NewRequest(http.MethodGet, "/api/blocklist.txt", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "203.0.113.0/24") {
		t.Fatalf("expected 203.0.113.0/24 in blocklist, got %d %q", rr.Code, rr.Body.String())
	}
}
