package platform

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultPaths(t *testing.T) {
	paths := DefaultPaths()
	if paths.ConfigDir == "" || paths.DataDir == "" || paths.TLSDir == "" {
		t.Fatalf("DefaultPaths() returned an empty path: %#v", paths)
	}
	if !filepath.IsAbs(paths.ConfigDir) || !filepath.IsAbs(paths.DataDir) || !filepath.IsAbs(paths.TLSDir) {
		t.Fatalf("DefaultPaths() must return absolute paths: %#v", paths)
	}

	if runtime.GOOS == "linux" {
		if paths.ConfigDir != "/etc/dnsproxy" || paths.DataDir != "/var/lib/dnsproxy" {
			t.Fatalf("unexpected Linux paths: %#v", paths)
		}
	} else if runtime.GOOS == "windows" {
		if !strings.Contains(strings.ToLower(paths.ConfigDir), `\dnsproxy`) {
			t.Fatalf("unexpected Windows config path: %q", paths.ConfigDir)
		}
	}
}

func TestConfigFile(t *testing.T) {
	paths := Paths{ConfigDir: filepath.Join(string(filepath.Separator), "etc", "dnsproxy")}
	got := paths.ConfigFile()
	want := filepath.Join(paths.ConfigDir, "config.yaml")
	if got != want {
		t.Fatalf("ConfigFile() = %q, want %q", got, want)
	}
}
