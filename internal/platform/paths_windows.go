//go:build windows

package platform

import (
	"os"
	"path/filepath"
)

// DefaultPaths stores machine-wide configuration and data under ProgramData.
func DefaultPaths() Paths {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}

	root := filepath.Join(programData, "DNSProxy")
	return Paths{
		ConfigDir: root,
		DataDir:   filepath.Join(root, "data"),
		TLSDir:    filepath.Join(root, "tls"),
	}
}
