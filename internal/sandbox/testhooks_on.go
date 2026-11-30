//go:build rsbx_test_hooks

package sandbox

import "os"

// testDisableDynamicRefresh reports whether this test build was asked to turn
// runtime refresh off. The switch is compiled in only under the
// rsbx_test_hooks tag, so a production binary ignores the variable and no
// configuration file or environment can quietly change a path's ownership.
func testDisableDynamicRefresh() bool {
	return os.Getenv("RSBX_TEST_DISABLE_DYNAMIC_REFRESH") != ""
}
