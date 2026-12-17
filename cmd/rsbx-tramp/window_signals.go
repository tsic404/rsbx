package main

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// windowSignals is the handover window's dedicated SIGINT reception path. Go
// cannot keep SIGINT blocked: the runtime's blockableSig treats every _SigKill
// signal as never blockable and minitSignalMask unblocks it on each thread the
// runtime starts, so a signalfd would miss whatever thread takes the signal
// first. The dedicated handler is therefore the reception layer: the receive
// goroutine forwards each notification into one user-space staging channel
// that may coalesce (its occupancy is not the number of generated signals),
// and the handover state machine does not read that staging before the three
// steps succeed.
//
// The handler and the receive goroutine stay active until the process exits.
// Stopping the staging for a completed handover does not stop reception: a
// notification that arrives later is dropped by the reception layer instead of
// taking SIGINT's default action, cancelling the session, or reaching the
// entry or the remote.
type windowSignals struct {
	notify  chan os.Signal // the dedicated handler's destination
	staging chan struct{}  // the single user-space staging channel
	mu      sync.Mutex
	stopped bool
	// dropped and reads are the state machine's observations: a notification
	// the reception layer discarded after the stop, and the number of reads the
	// state machine attempted. They are evidence for the tests, not product
	// decisions.
	dropped int
	reads   int
}

func newWindowSignals() *windowSignals {
	w := &windowSignals{
		notify:  make(chan os.Signal, 1),
		staging: make(chan struct{}, 1),
	}
	signal.Notify(w.notify, syscall.SIGINT)
	go w.receive()
	return w
}

// receive is the single reception path. It stays alive until the process
// exits, so a window interrupt that arrives at any later moment still finds a
// handler installed.
func (w *windowSignals) receive() {
	for range w.notify {
		w.forward()
	}
}

// forward decides under the mutex whether the notification is staged. That
// mutex is the serialization point with stopForwarding: a forward that was
// already inside the critical section finishes its write before stopForwarding
// returns, and every forward after it sees the stop and drops the notification
// directly.
func (w *windowSignals) forward() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		w.dropped++
		return
	}
	select {
	case w.staging <- struct{}{}:
	default:
		// A full staging channel holds an earlier interrupt already; this one
		// coalesces into it rather than blocking the reception or the terminal
		// steps.
	}
}

// stopForwarding ends a completed handover's staging. When it returns no
// forward can still write: one that was in flight has finished its write, and
// later ones see the stop and drop. The handler and the receive path stay
// installed until the process exits; this does not stop reception, and it must
// not be replaced by os/signal.Stop, a default-disposition restore, or one
// non-blocking empty read.
func (w *windowSignals) stopForwarding() {
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
}

// drain discards what the staging holds. The handover calls it only after
// stopForwarding has confirmed that no forward can still write, so no writer
// can race with it; the read count makes the failure branch's zero-read gate
// observable.
func (w *windowSignals) drain() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reads++
	drained := 0
	for {
		select {
		case <-w.staging:
			drained++
		default:
			return drained
		}
	}
}

// status reports what the staging holds, how many notifications the reception
// layer discarded after the stop, and how many reads the state machine
// attempted.
func (w *windowSignals) status() (staged, dropped, reads int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.staging), w.dropped, w.reads
}
