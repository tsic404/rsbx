package daemon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// watchMask keeps the daemon watcher on the changes that can make a cached
// file body stale. Directory events are included so a newly created subtree is
// watched before its files can change again.
const watchMask = unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_ATTRIB |
	unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO |
	unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW

// fsWatcher is the per-connection remote watcher. Its lifetime is the
// filesystem connection's lifetime, so a session's watcher is never shared
// with another session and is reclaimed when that connection closes.
type fsWatcher struct {
	stop      chan struct{}
	done      chan struct{}
	ready     chan struct{}
	once      sync.Once
	readyOnce sync.Once
}

// startFSWatcher begins observing targets for one filesystem connection.
// resolveWatchRoots and inotify setup happen in the goroutine; a target that
// cannot be covered is reported through failure instead of silently leaving
// the session without observation.
func startFSWatcher(targets []string, invalidate func([]string) bool, failure func(string)) *fsWatcher {
	w := &fsWatcher{stop: make(chan struct{}), done: make(chan struct{}), ready: make(chan struct{})}
	go w.run(targets, invalidate, failure)
	return w
}

func (w *fsWatcher) markReady() {
	w.readyOnce.Do(func() { close(w.ready) })
}

// Stop ends the watcher and waits for its goroutine, so no callback can run
// after the caller has released the connection.
func (w *fsWatcher) Stop() {
	w.once.Do(func() { close(w.stop) })
	<-w.done
}

func (w *fsWatcher) run(targets []string, invalidate func([]string) bool, failure func(string)) {
	defer close(w.done)
	defer w.markReady()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		failure("inotify init: " + err.Error())
		return
	}
	defer unix.Close(fd)
	roots, err := resolveWatchRoots(targets)
	if err != nil {
		failure(err.Error())
		return
	}
	watcher := &inotifyWatcher{fd: fd, dirs: map[int32]string{}, wds: map[string]int32{}, roots: roots}
	for dir, recursive := range roots {
		if err := watcher.add(dir, recursive); err != nil {
			failure(err.Error())
			return
		}
	}
	w.markReady()
	buf := make([]byte, 64*1024)
	for {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 50)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			failure("inotify poll: " + err.Error())
			return
		}
		select {
		case <-w.stop:
			return
		default:
		}
		if n == 0 || fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		for {
			nread, err := unix.Read(fd, buf)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					break
				}
				failure("inotify read: " + err.Error())
				return
			}
			if nread <= 0 {
				break
			}
			names, fault := watcher.consume(buf[:nread])
			if len(names) > 0 && !invalidate(names) {
				return
			}
			if fault != "" {
				failure(fault)
				return
			}
		}
	}
}

// inotifyWatcher owns one inotify descriptor and the directory watches it
// installed. Only the watcher goroutine touches it.
type inotifyWatcher struct {
	fd    int
	dirs  map[int32]string
	wds   map[string]int32
	roots map[string]bool // directory root -> whether it covers descendants
}

// resolveWatchRoots turns configured targets into directories to watch. A
// directory target is watched recursively; a regular file target is covered
// by watching its parent. A target that does not exist or is a symlink cannot
// be proven to cover what the client configured, so it fails instead of
// letting the session keep cached content without observation.
func resolveWatchRoots(targets []string) (map[string]bool, error) {
	roots := map[string]bool{}
	add := func(raw string) error {
		p := path.Clean(raw)
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("watch target %q: %w", raw, err)
		}
		switch {
		case fi.IsDir():
			roots[p] = true
		case fi.Mode().IsRegular():
			parent := path.Dir(p)
			if _, ok := roots[parent]; !ok {
				roots[parent] = false
			}
		default:
			return fmt.Errorf("watch target %q is neither a directory nor a regular file", raw)
		}
		return nil
	}
	for _, raw := range targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if !strings.HasPrefix(t, "/") {
			return nil, fmt.Errorf("watch target %q is not absolute", raw)
		}
		for _, seg := range strings.Split(t, "/") {
			if seg == ".." {
				return nil, fmt.Errorf("watch target %q must not contain ..", raw)
			}
		}
		if strings.ContainsAny(t, "*?[") {
			if _, err := path.Match(t, ""); err != nil {
				return nil, fmt.Errorf("watch target %q is not a valid pattern: %w", raw, err)
			}
			// Watch the literal prefix above the first wildcard so directories
			// matching the pattern later in the session are covered too.
			anchor := globAnchor(t)
			fi, err := os.Lstat(anchor)
			if err != nil {
				return nil, fmt.Errorf("watch target %q anchor: %w", raw, err)
			}
			if !fi.IsDir() {
				return nil, fmt.Errorf("watch target %q anchor %q is not a directory", raw, anchor)
			}
			roots[anchor] = true
			continue
		}
		if err := add(t); err != nil {
			return nil, err
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("no watch targets")
	}
	return roots, nil
}

// globAnchor returns the longest literal directory prefix of a pattern. A
// recursive watch on it observes every current and future match.
func globAnchor(pattern string) string {
	var literal []string
	for _, seg := range strings.Split(path.Clean(pattern), "/") {
		if seg == "" {
			continue
		}
		if strings.ContainsAny(seg, "*?[") {
			break
		}
		literal = append(literal, seg)
	}
	if len(literal) == 0 {
		return "/"
	}
	return "/" + strings.Join(literal, "/")
}

// add installs a watch on dir and, when recursive, on every existing
// descendant directory. The directory watch is installed before its children
// are listed, so a directory created during the walk still produces an event.
func (i *inotifyWatcher) add(dir string, recursive bool) error {
	if _, ok := i.wds[dir]; ok && !recursive {
		return nil
	}
	if _, ok := i.wds[dir]; !ok {
		if err := i.addOne(dir); err != nil {
			return err
		}
	}
	if !recursive {
		return nil
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir || !d.IsDir() {
			return nil
		}
		return i.addOne(p)
	})
}

func (i *inotifyWatcher) addTree(dir string) error {
	return i.add(dir, true)
}

func (i *inotifyWatcher) addOne(dir string) error {
	wd, err := unix.InotifyAddWatch(i.fd, dir, watchMask)
	if err != nil {
		return fmt.Errorf("watch %s: %w", dir, err)
	}
	i.dirs[int32(wd)] = dir
	i.wds[dir] = int32(wd)
	return nil
}

// consume decodes one inotify read and returns the affected paths plus a
// failure reason when observation is no longer trustworthy.
func (i *inotifyWatcher) consume(buf []byte) (names []string, fault string) {
	seen := map[string]bool{}
	addName := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			names = append(names, p)
		}
	}
	for off := 0; off+16 <= len(buf); {
		wd := int32(binary.NativeEndian.Uint32(buf[off:]))
		mask := binary.NativeEndian.Uint32(buf[off+4:])
		nameLen := int(binary.NativeEndian.Uint32(buf[off+12:]))
		off += 16
		if nameLen < 0 || off+nameLen > len(buf) {
			break
		}
		name := strings.TrimRight(string(buf[off:off+nameLen]), "\x00")
		off += nameLen
		if mask&unix.IN_Q_OVERFLOW != 0 {
			return names, "watch event queue overflow"
		}
		dir, ok := i.dirs[wd]
		if !ok {
			continue
		}
		if mask&unix.IN_IGNORED != 0 {
			delete(i.dirs, wd)
			if i.wds[dir] == wd {
				delete(i.wds, dir)
			}
			if _, root := i.roots[dir]; root {
				return names, "watch lost for " + dir
			}
			continue
		}
		if mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0 {
			if _, root := i.roots[dir]; root {
				return names, "watch lost for " + dir
			}
			addName(dir)
		}
		if name != "" {
			p := path.Join(dir, name)
			addName(p)
			if mask&unix.IN_ISDIR != 0 && mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 {
				if err := i.addTree(p); err != nil {
					return names, err.Error()
				}
			}
		} else if mask&(unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_ATTRIB) != 0 {
			addName(dir)
		}
	}
	return names, ""
}
