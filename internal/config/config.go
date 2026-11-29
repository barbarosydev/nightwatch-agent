package config

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultOllamaHost = "http://127.0.0.1:11434"
	DefaultListenAddr = "127.0.0.1:8000"
	DefaultStationID  = "bay-04"
)

// HomeDir returns NIGHTWATCH_HOME or ~/.nightwatch.
func HomeDir() string {
	if raw := strings.TrimSpace(os.Getenv("NIGHTWATCH_HOME")); raw != "" {
		return expandHome(raw)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".nightwatch"
	}
	return filepath.Join(home, ".nightwatch")
}

// AuditDir returns the embedded ClickHouse data directory (~/.nightwatch/audit).
func AuditDir() string {
	return filepath.Join(HomeDir(), "audit")
}

// PolicyPath returns the default policy file path (~/.nightwatch/policy.yaml).
func PolicyPath() string {
	return filepath.Join(HomeDir(), "policy.yaml")
}

// LibDir returns the directory holding libchdb.so (~/.nightwatch/lib).
func LibDir() string {
	return filepath.Join(HomeDir(), "lib")
}

// OllamaHost returns the local Ollama base URL.
func OllamaHost() string {
	if raw := strings.TrimSpace(os.Getenv("OLLAMA_HOST")); raw != "" {
		if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
			return "http://" + raw
		}
		return raw
	}
	return DefaultOllamaHost
}

// ResolveLibChdbPath searches standard local locations for libchdb.so.
func ResolveLibChdbPath() string {
	if explicit := strings.TrimSpace(os.Getenv("CHDB_LIB_PATH")); explicit != "" {
		if fileExists(explicit) {
			return explicit
		}
	}

	candidates := make([]string, 0, 8)
	if exe, err := os.Executable(); err == nil {
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = resolved
		}
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "..", "lib", "libchdb.so"),
			filepath.Join(exeDir, "..", "lib", "libchdb.dylib"),
			filepath.Join(exeDir, "libchdb.so"),
		)
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(cwd, ".nightwatch", "lib", "libchdb.so"),
			filepath.Join(cwd, ".nightwatch", "lib", "libchdb.dylib"),
		)
	}
	candidates = append(candidates,
		filepath.Join(LibDir(), "libchdb.so"),
		filepath.Join(LibDir(), "libchdb.dylib"),
		"/usr/local/lib/libchdb.so",
		"/usr/local/lib/libchdb.dylib",
	)

	for _, c := range candidates {
		if fileExists(c) {
			return c
		}
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
