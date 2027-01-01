package store

import (
	"bufio"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RedisStore implements BanStore over plain RESP2 using Go's stdlib net package
// (zero external Redis client dependency) so multiple Baffle instances share bans.
type RedisStore struct {
	addr      string
	prefix    string
	threshold int
	banTTL    time.Duration
	timeout   time.Duration
}

func NewRedisStore(addr, prefix string, threshold int, banTTL time.Duration) *RedisStore {
	if prefix == "" {
		prefix = "baffle:"
	}
	if threshold <= 0 {
		threshold = 3
	}
	if banTTL <= 0 {
		banTTL = 24 * time.Hour
	}
	return &RedisStore{
		addr:      addr,
		prefix:    prefix,
		threshold: threshold,
		banTTL:    banTTL,
		timeout:   2 * time.Second,
	}
}

func (r *RedisStore) IsBanned(bucket string, _ time.Time) bool {
	res, err := r.cmd("GET", r.prefix+"ban:"+bucket)
	return err == nil && res != ""
}

func (r *RedisStore) RecordViolation(bucket string, _ time.Time) bool {
	res, err := r.cmd("INCR", r.prefix+"viol:"+bucket)
	if err != nil {
		return false
	}
	count, err := strconv.Atoi(strings.TrimSpace(res))
	if err != nil {
		return false
	}
	if count >= r.threshold {
		_, _ = r.cmd("SETEX", r.prefix+"ban:"+bucket, strconv.Itoa(int(r.banTTL.Seconds())), "1")
		_, _ = r.cmd("SADD", r.prefix+"bans", bucket)
		return true
	}
	return false
}

func (r *RedisStore) ListBanned(_ time.Time) []string {
	res, err := r.cmd("SMEMBERS", r.prefix+"bans")
	if err != nil || res == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(res), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

func (r *RedisStore) cmd(args ...string) (string, error) {
	conn, err := net.DialTimeout("tcp", r.addr, r.timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))

	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := conn.Write([]byte(b.String())); err != nil {
		return "", err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "-") {
		return "", fmt.Errorf("redis error: %s", line)
	}
	if strings.HasPrefix(line, "+") || strings.HasPrefix(line, ":") {
		return line[1:], nil
	}
	if strings.HasPrefix(line, "$") {
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return "", nil
		}
		buf := make([]byte, n+2)
		if _, err := br.Read(buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}
	return line, nil
}
