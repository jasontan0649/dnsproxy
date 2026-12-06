package platform

import "path/filepath"

// Paths contains operating-system-specific application directories.
type Paths struct {
	ConfigDir string
	DataDir   string
	TLSDir    string
}

// ConfigFile returns the default production configuration file path.
func (p Paths) ConfigFile() string {
	return filepath.Join(p.ConfigDir, "config.yaml")
}
