package sandbox

import (
	"os"
	"testing"
)

// The launcher is a re-execution of the same binary in production. TestMain
// makes that entry reachable for the tests that start it: the controller test
// boots this binary as its child, and the child has to become the launcher
// instead of running the test suite again.
//
// Only the launcher flag is claimed here. The filesystem worker keeps its own
// dispatch through an explicit test entry, so a worker start with a bad
// descriptor still ends the way production sees it.
func TestMain(m *testing.M) {
	if MaybeRunLauncher() {
		return
	}
	os.Exit(m.Run())
}
