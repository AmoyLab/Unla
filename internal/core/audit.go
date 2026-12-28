package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// auditEvent is deliberately append-only and never contains Authorization or a plaintext token.
type auditEvent struct {
	TS        time.Time `json:"ts"`
	Event     string    `json:"event"`
	Result    string    `json:"result"`
	Reason    string    `json:"reason,omitempty"`
	TokenID   string    `json:"token_id,omitempty"`
	Prefix    string    `json:"prefix,omitempty"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	IP        string    `json:"ip,omitempty"`
	Country   string    `json:"country,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	Source    string    `json:"source,omitempty"`
}

type auditWriter struct {
	mu   sync.Mutex
	path string
}

func newAuditWriter() *auditWriter {
	return &auditWriter{path: os.Getenv("AUDIT_LOG_PATH")}
}

func (w *auditWriter) write(e auditEvent) {
	if w == nil || w.path == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(w.path), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := json.Marshal(e)
	if err == nil {
		_, _ = f.Write(append(b, '\n'))
	}
}

func requestAuditMeta(r *http.Request) (ip, country, source, ua string) {
	ip = strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))
	if ip == "" {
		ip = strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])
	}
	if ip == "" {
		ip = strings.Split(r.RemoteAddr, ":")[0]
	}
	country = r.Header.Get("CF-IPCountry")
	ua = r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	host := strings.ToLower(r.Host)
	if strings.HasPrefix(ip, "127.") || ip == "::1" || strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.") || strings.HasSuffix(host, ".local") {
		source = "local"
	} else {
		source = "public"
	}
	return
}

func tokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:8]
}
