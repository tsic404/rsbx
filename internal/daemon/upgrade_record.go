package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// HandoverProtocol is the handover protocol revision a candidate must speak.
// A candidate reporting another revision is not a supported version pair.
const HandoverProtocol = 1

// UpgradeDeadline bounds how long an accepted attempt may take to transfer the
// receiving right. The deadline is fixed when the request is accepted.
const UpgradeDeadline = 30 * time.Second

// ReceiverNone and ReceiverUnknown keep "no receiver" distinct from "the
// record cannot tell who receives".
const (
	ReceiverNone    = "none"
	ReceiverUnknown = "unknown"
)

// VersionUnknown is recorded when a version string cannot be determined.
const VersionUnknown = "unknown"

const (
	PhasePreparing       = "preparing"
	PhaseReady           = "ready"
	PhaseStopped         = "stopped"
	PhaseTakeoverPending = "takeover_pending"
	PhaseDraining        = "draining"
	PhaseCompleted       = "completed"
	PhaseRevoked         = "revoked"
	PhaseFailed          = "failed"
)

const (
	EndNatural = "natural"
	EndForced  = "forced"
)

var (
	errAttemptNotFound    = errors.New("upgrade attempt not found")
	errAttemptClosed      = errors.New("upgrade attempt is already closed")
	errAttemptBusy        = errors.New("entry busy: an upgrade attempt is in progress or the previous generation has not exited")
	errNoRecord           = errors.New("no lifecycle record for this entry")
	errNotReady           = errors.New("candidate is not ready")
	errStillAccepting     = errors.New("old generation has not stopped accepting")
	errDeadlineReached    = errors.New("upgrade deadline reached before transfer")
	errAlreadyTransferred = errors.New("upgrade already transferred")
	errStaleGeneration    = errors.New("generation is not draining or has already exited")
	errWrongGeneration    = errors.New("generation is not the draining old generation")
	errCurrentReceiver    = errors.New("generation is the current receiver")
)

// UpgradeAttempt is one non-reused handover attempt recorded by M-4. It
// carries no session content or credentials.
type UpgradeAttempt struct {
	ID                  string `json:"id"`
	SourceGeneration    string `json:"source_generation"`
	CandidateGeneration string `json:"candidate_generation"`
	SourceVersion       string `json:"source_version"`
	CandidateVersion    string `json:"candidate_version"`
	ReceiverGeneration  string `json:"receiver_generation"`
	Phase               string `json:"phase"`
	HandoverProtocol    int    `json:"handover_protocol"`
	CandidatePath       string `json:"candidate"`
	CandidatePID        int    `json:"candidate_pid,omitempty"`
	CandidateStart      string `json:"candidate_start,omitempty"`
	CandidateReady      bool   `json:"candidate_ready"`
	AcceptStopped       bool   `json:"accept_stopped"`
	ReceiverAccepting   bool   `json:"receiver_accepting"`
	TransferPoint       uint64 `json:"transfer_point"`
	OldUnsettled        int    `json:"old_unsettled_connections"`
	OldExited           bool   `json:"old_exited"`
	Forced              bool   `json:"forced"`
	FailureStage        string `json:"failure_stage,omitempty"`
	FailureReason       string `json:"failure_reason,omitempty"`
	EndMethod           string `json:"end_method,omitempty"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

type lifecycleRecord struct {
	NextAttempt    uint64           `json:"next_attempt"`
	NextGeneration uint64           `json:"next_generation"`
	TransferPoints uint64           `json:"transfer_points"`
	Attempts       []UpgradeAttempt `json:"attempts"`
}

func (r *lifecycleRecord) attempt(id string) *UpgradeAttempt {
	for i := range r.Attempts {
		if r.Attempts[i].ID == id {
			return &r.Attempts[i]
		}
	}
	return nil
}

func (r *lifecycleRecord) latest() *UpgradeAttempt {
	if len(r.Attempts) == 0 {
		return nil
	}
	return &r.Attempts[len(r.Attempts)-1]
}

func (r *lifecycleRecord) resolve(id string) *UpgradeAttempt {
	if id != "" {
		return r.attempt(id)
	}
	return r.latest()
}

func (r *lifecycleRecord) currentReceiver() *UpgradeAttempt {
	var cur *UpgradeAttempt
	for i := range r.Attempts {
		a := &r.Attempts[i]
		if a.TransferPoint == 0 {
			continue
		}
		if cur == nil || a.TransferPoint > cur.TransferPoint {
			cur = a
		}
	}
	return cur
}

func versionOrUnknown(v string) string {
	if v == "" {
		return VersionUnknown
	}
	return v
}

func stamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func lifecycleRecordPath(socket string) string { return socket + ".lifecycle" }
func lifecycleLockPath(socket string) string   { return socket + ".lifecycle.lock" }
func defaultControlPath(socket string) string  { return socket + ".ctl" }

type recordStore struct {
	path     string
	lockPath string
	now      func() time.Time
	// beforeLock lets in-process tests place a barrier between opening the
	// lock and waiting on it.
	beforeLock func()
	// beforeReconcileWrite lets in-process tests place a barrier between
	// observing a receiver and writing a reconciled failure under the lock.
	beforeReconcileWrite func()
}

func newRecordStore(socket string, now func() time.Time) *recordStore {
	if now == nil {
		now = time.Now
	}
	s := &recordStore{now: now}
	if socket != "" {
		s.path = lifecycleRecordPath(socket)
		s.lockPath = lifecycleLockPath(socket)
	}
	return s
}

func (s *recordStore) read() (*lifecycleRecord, error) {
	return s.readUnlocked()
}

func (s *recordStore) readUnlocked() (*lifecycleRecord, error) {
	if s.path == "" {
		return nil, errNoRecord
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return &lifecycleRecord{}, nil
		}
		return nil, err
	}
	rec := &lifecycleRecord{}
	if err := json.Unmarshal(data, rec); err != nil {
		return nil, fmt.Errorf("read upgrade record %s: %w", s.path, err)
	}
	return rec, nil
}

func (s *recordStore) writeUnlocked(rec *lifecycleRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, filepath.Base(s.path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, s.path)
}

// update serializes one read-modify-write of the access record across
// generations. fn must not write when it fails.
func (s *recordStore) update(fn func(*lifecycleRecord) error) error {
	if s.lockPath == "" {
		return errNoRecord
	}
	lock, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if s.beforeLock != nil {
		s.beforeLock()
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	rec, err := s.readUnlocked()
	if err != nil {
		return err
	}
	if err := fn(rec); err != nil {
		return err
	}
	return s.writeUnlocked(rec)
}

func (s *recordStore) allocGeneration() (string, error) {
	var gen string
	err := s.update(func(rec *lifecycleRecord) error {
		rec.NextGeneration++
		gen = fmt.Sprintf("g%d", rec.NextGeneration)
		return nil
	})
	return gen, err
}

func (s *recordStore) readAttempt(id string) (*UpgradeAttempt, error) {
	rec, err := s.read()
	if err != nil {
		return nil, err
	}
	a := rec.resolve(id)
	if a == nil {
		return nil, errAttemptNotFound
	}
	out := *a
	if out.ReceiverGeneration == "" {
		out.ReceiverGeneration = ReceiverUnknown
	}
	return &out, nil
}

// readAttemptReconciled returns the attempt with a receiver that stopped
// running after the old generation exited recorded as failed. No process in
// the old generation is left to watch that boundary.
func (s *recordStore) readAttemptReconciled(id string) (*UpgradeAttempt, error) {
	a, err := s.readAttempt(id)
	if err != nil {
		return nil, err
	}
	if a.TransferPoint == 0 || !a.OldExited || a.Phase == PhaseFailed || a.Phase == PhaseRevoked {
		return a, nil
	}
	rec, err := s.read()
	if err != nil {
		return nil, err
	}
	cur := rec.currentReceiver()
	if cur == nil || cur.ID != a.ID || cur.ReceiverGeneration != a.CandidateGeneration {
		// A later attempt has taken the entry over; this receiver's exit is
		// part of that handover rather than a lost entry.
		return a, nil
	}
	if a.CandidatePID <= 0 || receiverProcessAlive(a.CandidatePID, a.CandidateStart) {
		return a, nil
	}
	if s.beforeReconcileWrite != nil {
		s.beforeReconcileWrite()
	}
	if _, err := s.markReceiverFailed(a.ID, "receiving generation is no longer running", s.now()); err != nil {
		return nil, err
	}
	return s.readAttempt(id)
}

// receiverProcessAlive checks whether the recorded candidate process is still
// the same process. A reused pid reports a different start time, and a zombie
// still has a /proc entry but no longer serves the entry.
func receiverProcessAlive(pid int, start string) bool {
	if pid <= 0 || start == "" {
		return true
	}
	state, got, err := processStat(pid)
	if err != nil {
		return false
	}
	if state == "Z" || state == "X" {
		return false
	}
	return got == start
}

func processStat(pid int) (string, string, error) {
	raw, err := os.ReadFile("/proc/" + fmt.Sprint(pid) + "/stat")
	if err != nil {
		return "", "", err
	}
	text := string(raw)
	end := strings.LastIndexByte(text, ')')
	if end < 0 || end+2 >= len(text) {
		return "", "", fmt.Errorf("stat of %d has no fields after comm", pid)
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 20 {
		return "", "", fmt.Errorf("stat of %d is truncated", pid)
	}
	return fields[0], fields[19], nil
}

func processStartTime(pid int) (string, error) {
	_, start, err := processStat(pid)
	return start, err
}

func attemptBlocksUpgrade(a *UpgradeAttempt) bool {
	if a == nil {
		return false
	}
	switch a.Phase {
	case PhasePreparing, PhaseReady, PhaseStopped, PhaseTakeoverPending, PhaseDraining:
		return true
	case PhaseFailed:
		return !a.OldExited
	}
	// A revoked attempt leaves the old generation receiving and may be retried.
	return false
}

func (s *recordStore) startAttempt(sourceGen, sourceVersion, candidateVersion, candidatePath string, now time.Time) (UpgradeAttempt, error) {
	var out UpgradeAttempt
	err := s.update(func(rec *lifecycleRecord) error {
		if attemptBlocksUpgrade(rec.latest()) {
			return errAttemptBusy
		}
		rec.NextAttempt++
		rec.NextGeneration++
		out = UpgradeAttempt{
			ID:                  fmt.Sprintf("a%d", rec.NextAttempt),
			SourceGeneration:    sourceGen,
			CandidateGeneration: fmt.Sprintf("g%d", rec.NextGeneration),
			SourceVersion:       versionOrUnknown(sourceVersion),
			CandidateVersion:    versionOrUnknown(candidateVersion),
			ReceiverGeneration:  sourceGen,
			Phase:               PhasePreparing,
			HandoverProtocol:    HandoverProtocol,
			CandidatePath:       candidatePath,
			CreatedAt:           stamp(now),
			UpdatedAt:           stamp(now),
		}
		rec.Attempts = append(rec.Attempts, out)
		return nil
	})
	return out, err
}

func (s *recordStore) markCandidateReady(id, gen, version string, handover, pid int, start string, now time.Time) error {
	return s.update(func(rec *lifecycleRecord) error {
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.CandidateGeneration != gen {
			return fmt.Errorf("generation %q is not the candidate for attempt %s", gen, id)
		}
		if handover != a.HandoverProtocol {
			return fmt.Errorf("candidate handover protocol %d is incompatible with %d", handover, a.HandoverProtocol)
		}
		switch a.Phase {
		case PhasePreparing:
			a.CandidateReady = true
			a.CandidateVersion = versionOrUnknown(version)
			a.CandidatePID = pid
			a.CandidateStart = start
			a.Phase = PhaseReady
			a.UpdatedAt = stamp(now)
			return nil
		case PhaseReady:
			a.CandidateReady = true
			a.CandidateVersion = versionOrUnknown(version)
			a.CandidatePID = pid
			a.CandidateStart = start
			a.UpdatedAt = stamp(now)
			return nil
		default:
			// Late readiness cannot revive a revoked or transferred attempt.
			return errAttemptClosed
		}
	})
}

func (s *recordStore) markAcceptStopped(id string, unsettled int, now time.Time) error {
	return s.update(func(rec *lifecycleRecord) error {
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if !a.CandidateReady {
			return errNotReady
		}
		if a.TransferPoint != 0 {
			return errAlreadyTransferred
		}
		if a.Phase == PhaseRevoked || a.Phase == PhaseCompleted || a.Phase == PhaseFailed {
			return errAttemptClosed
		}
		a.AcceptStopped = true
		a.ReceiverGeneration = ReceiverNone
		a.Phase = PhaseStopped
		a.OldUnsettled = unsettled
		a.UpdatedAt = stamp(now)
		return nil
	})
}

// tryTransfer atomically decides between transfer and revocation at the
// deadline boundary: reaching the deadline revokes instead of transferring.
// The time is read inside the record lock so time spent waiting for the lock
// counts against the deadline.
func (s *recordStore) tryTransfer(id string, deadline time.Time) error {
	var decisionErr error
	err := s.update(func(rec *lifecycleRecord) error {
		now := s.now()
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.TransferPoint != 0 {
			return errAlreadyTransferred
		}
		if a.Phase == PhaseRevoked || a.Phase == PhaseCompleted || a.Phase == PhaseFailed {
			return errAttemptClosed
		}
		if !a.CandidateReady {
			return errNotReady
		}
		if !a.AcceptStopped {
			return errStillAccepting
		}
		if !now.Before(deadline) {
			// Reaching the deadline revokes under the same record lock, so a
			// later transfer decision can never observe a pre-deadline state.
			a.Phase = PhaseRevoked
			a.AcceptStopped = false
			a.ReceiverGeneration = a.SourceGeneration
			a.FailureStage = "deadline"
			a.FailureReason = "no transfer before the upgrade deadline"
			a.UpdatedAt = stamp(now)
			decisionErr = errDeadlineReached
			return nil
		}
		rec.TransferPoints++
		a.TransferPoint = rec.TransferPoints
		a.ReceiverGeneration = a.CandidateGeneration
		a.ReceiverAccepting = false
		a.Phase = PhaseTakeoverPending
		a.UpdatedAt = stamp(now)
		return nil
	})
	if err != nil {
		return err
	}
	return decisionErr
}

func (s *recordStore) revokeAttempt(id, stage, reason string, now time.Time) error {
	return s.update(func(rec *lifecycleRecord) error {
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.TransferPoint != 0 {
			return errAlreadyTransferred
		}
		if a.Phase == PhaseRevoked {
			return nil
		}
		if a.Phase == PhaseCompleted {
			return errAttemptClosed
		}
		a.Phase = PhaseRevoked
		a.AcceptStopped = false
		a.ReceiverGeneration = a.SourceGeneration
		a.ReceiverAccepting = false
		a.FailureStage = stage
		a.FailureReason = reason
		a.UpdatedAt = stamp(now)
		return nil
	})
}

func (s *recordStore) markReceiverAccepting(id, gen string, now time.Time) error {
	return s.update(func(rec *lifecycleRecord) error {
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.TransferPoint == 0 || a.ReceiverGeneration != gen || a.CandidateGeneration != gen {
			return fmt.Errorf("generation %q is not the receiving generation for attempt %s", gen, id)
		}
		if a.Phase == PhaseFailed || a.Phase == PhaseRevoked {
			return errAttemptClosed
		}
		a.ReceiverAccepting = true
		if a.OldExited {
			a.Phase = PhaseCompleted
		} else if a.Phase == PhaseTakeoverPending {
			a.Phase = PhaseDraining
		}
		a.UpdatedAt = stamp(now)
		return nil
	})
}

// markReceiverFailed records that the receiving generation lost the entry.
// It reports the updated attempt only when this call made the change.
func (s *recordStore) markReceiverFailed(id, reason string, now time.Time) (*UpgradeAttempt, error) {
	var out *UpgradeAttempt
	err := s.update(func(rec *lifecycleRecord) error {
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.TransferPoint == 0 || a.ReceiverGeneration != a.CandidateGeneration {
			return nil
		}
		if a.Phase == PhaseFailed {
			return nil
		}
		// A query may have observed this receiver before a later transfer took
		// the entry over. Recheck under the record lock before writing failure.
		cur := rec.currentReceiver()
		if cur == nil || cur.ID != a.ID || cur.ReceiverGeneration != a.CandidateGeneration {
			return nil
		}
		a.Phase = PhaseFailed
		a.ReceiverGeneration = ReceiverNone
		a.ReceiverAccepting = false
		a.FailureStage = "receiver"
		a.FailureReason = reason
		a.UpdatedAt = stamp(now)
		cp := *a
		out = &cp
		return nil
	})
	return out, err
}

func (s *recordStore) completeAttempt(id string, defaultEnd string, now time.Time) (UpgradeAttempt, bool, error) {
	var out UpgradeAttempt
	changed := false
	err := s.update(func(rec *lifecycleRecord) error {
		a := rec.attempt(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.OldExited {
			out = *a
			return nil
		}
		end := defaultEnd
		if a.Forced {
			end = EndForced
		}
		a.EndMethod = end
		a.OldExited = true
		a.OldUnsettled = 0
		if a.Phase != PhaseFailed && a.Phase != PhaseRevoked && a.ReceiverAccepting {
			a.Phase = PhaseCompleted
		}
		a.UpdatedAt = stamp(now)
		changed = true
		out = *a
		return nil
	})
	return out, changed, err
}

func (s *recordStore) setUnsettledForSource(gen string, n int, now time.Time) error {
	return s.update(func(rec *lifecycleRecord) error {
		a := rec.latest()
		if a == nil || a.SourceGeneration != gen || a.OldExited {
			return nil
		}
		if a.OldUnsettled == n {
			return nil
		}
		a.OldUnsettled = n
		a.UpdatedAt = stamp(now)
		return nil
	})
}

func (s *recordStore) beginForce(id, gen string, now time.Time) (UpgradeAttempt, error) {
	var out UpgradeAttempt
	err := s.update(func(rec *lifecycleRecord) error {
		a := rec.resolve(id)
		if a == nil {
			return errAttemptNotFound
		}
		if a.OldExited {
			return errStaleGeneration
		}
		if a.TransferPoint == 0 {
			return errStaleGeneration
		}
		if a.ReceiverGeneration == gen {
			return errCurrentReceiver
		}
		if a.SourceGeneration != gen {
			return errWrongGeneration
		}
		a.Forced = true
		a.UpdatedAt = stamp(now)
		out = *a
		return nil
	})
	return out, err
}
