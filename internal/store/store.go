package store

import (
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// BanStore abstracts persistent/distributed ban state (file-backed today, Redis/Valkey drop-in).
type BanStore interface {
	IsBanned(bucket string, now time.Time) bool
	RecordViolation(bucket string, now time.Time) bool // returns true if newly banned
	ListBanned(now time.Time) []string
}

type fileState struct {
	Violations map[string]int       `json:"violations"`
	Bans       map[string]time.Time `json:"bans"`
}

// FileStore persists repeat offenders to a JSON file so auto-bans survive restarts.
type FileStore struct {
	path      string
	threshold int
	banTTL    time.Duration

	mu    sync.RWMutex
	state fileState
}

func NewFileStore(path string, threshold int, banTTL time.Duration) *FileStore {
	if threshold <= 0 {
		threshold = 3
	}
	if banTTL <= 0 {
		banTTL = 24 * time.Hour
	}
	fs := &FileStore{
		path:      path,
		threshold: threshold,
		banTTL:    banTTL,
		state: fileState{
			Violations: make(map[string]int),
			Bans:       make(map[string]time.Time),
		},
	}
	fs.load()
	return fs
}

func (f *FileStore) IsBanned(bucket string, now time.Time) bool {
	f.mu.RLock()
	exp, ok := f.state.Bans[bucket]
	f.mu.RUnlock()
	if !ok {
		return false
	}
	return now.Before(exp)
}

func (f *FileStore) RecordViolation(bucket string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state.Violations[bucket]++
	if f.state.Violations[bucket] >= f.threshold {
		f.state.Bans[bucket] = now.Add(f.banTTL)
		f.saveLocked()
		return true
	}
	f.saveLocked()
	return false
}

func (f *FileStore) ListBanned(now time.Time) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.state.Bans))
	for k, exp := range f.state.Bans {
		if now.Before(exp) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// BlocklistHandler exports active bans as newline-delimited CIDRs/IPs for upstream firewalls.
func BlocklistHandler(s BanStore) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		list := s.ListBanned(time.Now().UTC())
		if len(list) == 0 {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(strings.Join(list, "\n") + "\n"))
	}
}

func (f *FileStore) load() {
	if f.path == "" {
		return
	}
	data, err := os.ReadFile(f.path)
	if err != nil {
		return
	}
	var st fileState
	if err := json.Unmarshal(data, &st); err == nil {
		if st.Violations == nil {
			st.Violations = make(map[string]int)
		}
		if st.Bans == nil {
			st.Bans = make(map[string]time.Time)
		}
		f.state = st
	}
}

func (f *FileStore) saveLocked() {
	if f.path == "" {
		return
	}
	data, err := json.Marshal(f.state)
	if err != nil {
		return
	}
	_ = os.WriteFile(f.path, data, 0o600)
}
