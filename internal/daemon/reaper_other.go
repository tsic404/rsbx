//go:build !linux

package daemon

// StartChildReaper is a no-op where the kernel has no child-subreaper setting.
// The daemon targets Linux; this keeps the package buildable elsewhere.
func StartChildReaper() error {
	return nil
}
