//go:build !rsbx_test_hooks

package sandbox

// testDisableDynamicRefresh is always false in a normal build: the negative
// control lives in a separate test binary, never in a shipped one.
func testDisableDynamicRefresh() bool { return false }
