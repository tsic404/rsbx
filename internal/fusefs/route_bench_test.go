package fusefs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func manyTreeState(b *testing.B, count int) (*mountState, string) {
	b.Helper()
	base := b.TempDir()
	roots := make([]string, 0, count)
	for i := 0; i < count; i++ {
		root := filepath.Join(base, fmt.Sprintf("tree-%02d", i))
		if err := os.Mkdir(root, 0o755); err != nil {
			b.Fatal(err)
		}
		roots = append(roots, root)
	}
	state := newMountState(&Layout{Local: staticLocal{roots: roots}})
	b.Cleanup(func() { state.close() })
	return state, filepath.Join(roots[count-1], "sub", "file")
}

func BenchmarkRouteWithManyLocalTrees(b *testing.B) {
	state, target := manyTreeState(b, 64)
	var sink route
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		sink = state.route(target)
	}
	if sink.kind != sourceHost || sink.tree == nil {
		b.Fatalf("route = %+v, want host tree", sink)
	}
}

func BenchmarkRouteConcurrentWithManyLocalTrees(b *testing.B) {
	state, target := manyTreeState(b, 64)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		sink := 0
		for pb.Next() {
			if state.route(target).kind == sourceHost {
				sink++
			}
		}
		if sink < 0 {
			b.Fatal("unreachable")
		}
	})
}
