//go:build linux

package platform

// DefaultPaths follows the Filesystem Hierarchy Standard on Linux.
func DefaultPaths() Paths {
	return Paths{
		ConfigDir: "/etc/dnsproxy",
		DataDir:   "/var/lib/dnsproxy",
		TLSDir:    "/etc/dnsproxy/tls",
	}
}
