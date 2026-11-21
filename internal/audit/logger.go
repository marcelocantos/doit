// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/marcelocantos/doit/internal/filelock"
)

const genesisInput = "doit-genesis"

// Pipelines of the records the logger writes about the log itself.
const (
	rotatePipeline   = "<audit-rotate>"
	tornTailPipeline = "<audit-torn-tail>"
)

const (
	// maxArchiveSuffix bounds the search for an unused archive name.
	maxArchiveSuffix = 1000
	// tornKeepBytes bounds how much of a removed torn tail its record keeps.
	tornKeepBytes = 64 * 1024
	// tailBlock is the read size when scanning backwards for the last line.
	tailBlock = 64 * 1024
)

// Logger is an append-only, hash-chained audit log writer.
//
// Several loggers, in one process or many, may append to one file. Each
// append takes a lock on a sidecar file, then checks the log against the
// logger's anchor: the identity of the file it last wrote to or read, the
// offsets of the last entry it verified there, and that entry's seq and
// hash. It reads only what was added since (each byte once per logger),
// and refuses to append when the anchor is gone: the file was truncated,
// rewritten, deleted or replaced. The one legitimate change of file is a
// rotation, which starts the new file with a chained record naming the
// archive; the logger follows it by checking that the archive is the file
// it last wrote to and still holds its anchor.
type Logger struct {
	mu           sync.Mutex
	path         string
	maxSizeBytes int64 // 0 = unlimited; otherwise the size at which the log rotates

	// The anchor. file is nil until the logger first reads the log; it then
	// trusts the last complete entry it finds.
	file     os.FileInfo
	start    int64  // offset of the anchor entry
	end      int64  // offset just past it: the length of the log known to be valid
	seq      uint64 // the anchor's seq; 0 for an empty log
	prevHash string // the anchor's hash; the genesis hash for an empty log
	rotated  bool   // the anchor is the rotation record that starts its file

	bytesRead int64                     // bytes read while checking; for tests
	faults    func(*os.File) appendFile // test fault injection for appends
}

// NewLogger returns a logger for the audit log at path. It does not touch
// the disk: every operation creates, checks or repairs the log as needed,
// so a log that is unusable now is retried, not given up on.
// maxSizeBytes is the size at which the log rotates; 0 means never.
func NewLogger(path string, maxSizeBytes int64) (*Logger, error) {
	if path == "" {
		return nil, errors.New("audit log path is empty")
	}
	return &Logger{
		path:         path,
		prevHash:     genesisHash(),
		maxSizeBytes: maxSizeBytes,
	}, nil
}

// Path returns the audit log file path.
func (l *Logger) Path() string {
	return l.path
}

// Check reports whether the log can be extended now. It does what an
// append does before writing (including finishing an interrupted rotation
// and repairing a torn final line) without adding an entry. Callers run
// it before an operation that must not happen unaudited.
func (l *Logger) Check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.withLog(func(*os.File) (*os.File, error) { return nil, nil })
}

// Rotate archives the log now and starts a new file with a rotation
// record. It returns the archive's path, or "" when the log held no
// entries and was left alone.
func (l *Logger) Rotate() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var archive string
	err := l.withLog(func(f *os.File) (*os.File, error) {
		if !l.holdsEntries() {
			return nil, nil
		}
		nf, name, err := l.rotate(f)
		archive = name
		return nf, err
	})
	return archive, err
}

// Log writes an audit entry to the log file. If opts is non-nil, policy
// evaluation metadata is included in the entry. Returns the assigned sequence
// number so callers can link child entries (e.g. elicitation entries) back to
// this entry via ParentSeq.
func (l *Logger) Log(pipeline string, segments, tiers []string, exitCode int, errMsg string, duration time.Duration, cwd string, retry bool, opts *LogOptions) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := Entry{
		Time:     time.Now().UTC(),
		Pipeline: pipeline,
		Segments: segments,
		Tiers:    tiers,
		Retry:    retry,
		ExitCode: exitCode,
		Error:    errMsg,
		Duration: float64(duration.Microseconds()) / 1000.0,
		Cwd:      cwd,
	}
	if opts != nil {
		entry.PolicyLevel = opts.PolicyLevel
		entry.PolicyResult = opts.PolicyResult
		entry.PolicyRuleID = opts.PolicyRuleID
		entry.Justification = opts.Justification
		entry.SafetyArg = opts.SafetyArg
		entry.ScriptHash = opts.ScriptHash
		entry.ScriptPath = opts.ScriptPath
		entry.ScriptArgs = opts.ScriptArgs
		entry.ExpectedDuration = opts.ExpectedDuration
		entry.TimedOut = opts.TimedOut
		entry.ProjectRoot = opts.ProjectRoot
		entry.L3Fast = opts.L3Fast
		entry.L3Deep = opts.L3Deep
		entry.ParentSeq = opts.ParentSeq
		entry.ElicitationPrompt = opts.ElicitationPrompt
		entry.ElicitationChoice = opts.ElicitationChoice
		entry.ElicitationLatencyMs = opts.ElicitationLatencyMs
		entry.ProposedRuleSource = opts.ProposedRuleSource
		entry.ProposedRuleGenerality = opts.ProposedRuleGenerality
		entry.ProposedRuleID = opts.ProposedRuleID
		entry.StdoutExcerpt = opts.StdoutExcerpt
		entry.StderrExcerpt = opts.StderrExcerpt
	}

	err := l.withLog(func(f *os.File) (*os.File, error) {
		data, err := l.chain(&entry)
		if err != nil {
			return nil, err
		}
		var rotated *os.File
		if l.maxSizeBytes > 0 && l.end+int64(len(data)) > l.maxSizeBytes && l.holdsEntries() {
			if rotated, _, err = l.rotate(f); err != nil {
				return nil, fmt.Errorf("rotate audit log: %w", err)
			}
			f = rotated
			if data, err = l.chain(&entry); err != nil {
				return rotated, err
			}
		}
		return rotated, l.appendRecord(f, entry, data)
	})
	if err != nil {
		return 0, err
	}
	return entry.Seq, nil
}

// withLog locks the log, brings the anchor up to date with the file at the
// path, and calls fn with that file open for appending. fn may return a
// replacement file (after a rotation), which withLog then closes too.
func (l *Logger) withLog(fn func(f *os.File) (*os.File, error)) error {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return fmt.Errorf("create audit dir: %w", err)
	}
	lock, err := filelock.Open(l.path + ".lock")
	if err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer lock.Close()

	f, err := l.sync()
	if err != nil {
		return err
	}
	replacement, err := fn(f)
	closeLog(f, l.path)
	if replacement != nil {
		closeLog(replacement, l.path)
	}
	return err
}

// closeLog closes an audit log descriptor. Sync is the commit point, so a
// close error is cleanup: it is reported, and the chain is not rolled back.
func closeLog(f *os.File, path string) {
	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "doit: close audit log %s: %v\n", path, err)
	}
}

// chain sets entry's place in the chain after the anchor and returns its
// serialised line.
func (l *Logger) chain(entry *Entry) ([]byte, error) {
	entry.Seq = l.seq + 1
	entry.PrevHash = l.prevHash
	entry.Hash = computeHash(*entry)
	data, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("marshal audit entry: %w", err)
	}
	return append(data, '\n'), nil
}

// appendRecord appends a chained entry at the anchor's end of f and moves
// the anchor to it.
func (l *Logger) appendRecord(f *os.File, entry Entry, data []byte) error {
	var w appendFile = f
	if l.faults != nil {
		w = l.faults(f)
	}
	// A failure that could not be rolled back leaves bytes after the
	// anchor; the next sync treats them as a torn tail.
	if err := appendEntry(w, data, l.end); err != nil {
		return err
	}
	// The sidecar lock is advisory. Confirm the entry landed at the anchor
	// on the file the path still names before treating the append as committed.
	if err := l.confirmAppend(f, data); err != nil {
		return err
	}
	l.setAnchor(l.file, l.end, l.end+int64(len(data)), entry)
	return nil
}

// confirmAppend checks that data is at the anchor on f and that the path
// still names that file. An external writer can extend, shrink or replace
// the log after the anchor check and before this write; O_APPEND would
// otherwise put the entry somewhere else and report success.
func (l *Logger) confirmAppend(f *os.File, data []byte) error {
	got := make([]byte, len(data))
	n, err := f.ReadAt(got, l.end)
	if n != len(data) || !bytes.Equal(got[:n], data) || (err != nil && !errors.Is(err, io.EOF)) {
		if err != nil && !errors.Is(err, io.EOF) && n == len(data) {
			return fmt.Errorf("read back audit entry: %w", err)
		}
		return l.undoMisplaced(f, fmt.Errorf("audit log changed during append at byte %d: the entry was not written where this server's chain ends", l.end))
	}
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat audit log after append: %w", err)
	}
	want := l.end + int64(len(data))
	if info.Size() > want {
		if err := f.Truncate(want); err != nil {
			return fmt.Errorf("audit log grew during append and the extra bytes could not be removed: %w", err)
		}
		if err := f.Sync(); err != nil {
			return fmt.Errorf("sync audit log after removing bytes added during append: %w", err)
		}
		info, err = f.Stat()
		if err != nil {
			return fmt.Errorf("stat audit log after append: %w", err)
		}
	}
	if info.Size() != want {
		return l.undoMisplaced(f, fmt.Errorf("audit log shrank during append (%d bytes, chain ends at %d)", info.Size(), want))
	}
	pathInfo, err := os.Stat(l.path)
	if err != nil {
		return fmt.Errorf("audit log disappeared during append: %w", err)
	}
	if !os.SameFile(info, pathInfo) {
		return fmt.Errorf("audit log was replaced during append")
	}
	return nil
}

// undoMisplaced removes bytes written past the anchor when an append did
// not land there. A file that no longer reaches the anchor was truncated
// by someone else; extending it back would invent bytes, so it is left
// as it is and the append fails.
func (l *Logger) undoMisplaced(f *os.File, reason error) error {
	info, err := f.Stat()
	if err != nil {
		return &rollbackError{errors.Join(reason, fmt.Errorf("stat audit log: %w", err))}
	}
	if info.Size() <= l.end {
		return reason
	}
	if err := f.Truncate(l.end); err != nil {
		return &rollbackError{errors.Join(reason, fmt.Errorf("roll back audit append: %w", err))}
	}
	if err := f.Sync(); err != nil {
		return &rollbackError{errors.Join(reason, fmt.Errorf("sync rolled-back audit log: %w", err))}
	}
	return reason
}

func (l *Logger) setAnchor(file os.FileInfo, start, end int64, entry Entry) {
	l.file, l.start, l.end = file, start, end
	l.seq, l.prevHash = entry.Seq, entry.Hash
	l.rotated = start == 0 && entry.RotatedFrom != ""
}

// holdsEntries reports whether the current file has anything besides the
// record that started it, so rotating it would not just make an empty file.
func (l *Logger) holdsEntries() bool {
	return l.start > 0 || (l.seq > 0 && !l.rotated)
}

// sync opens the log for appending and moves the anchor to its end,
// checking everything added since the anchor and following rotations. It
// is called with the sidecar lock held, so no other doit writer is part-way
// through an append.
func (l *Logger) sync() (*os.File, error) {
	if err := l.finishRotation(); err != nil {
		return nil, err
	}
	// O_NONBLOCK: a FIFO at the path must not hang the writer before the
	// type check. Before the first read the logger may create the log; after
	// it, a missing log was deleted or moved.
	flags := os.O_RDWR | os.O_APPEND | syscall.O_NONBLOCK
	if l.file == nil {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(l.path, flags, 0o600)
	if err != nil {
		if l.file != nil && errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("audit log is missing: it was deleted or moved while this server was using it (rotate the log with doit_audit_rotate, which leaves a record, instead of moving the file)")
		}
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	// A refused log leaves the anchor where it was: entries read before
	// the point of refusal are not adopted.
	saved := l.saveAnchor()
	if err := l.catchUp(f); err != nil {
		l.restoreAnchor(saved)
		closeLog(f, l.path)
		return nil, err
	}
	return f, nil
}

type anchorState struct {
	file     os.FileInfo
	start    int64
	end      int64
	seq      uint64
	prevHash string
	rotated  bool
}

func (l *Logger) saveAnchor() anchorState {
	return anchorState{l.file, l.start, l.end, l.seq, l.prevHash, l.rotated}
}

func (l *Logger) restoreAnchor(a anchorState) {
	l.file, l.start, l.end, l.seq, l.prevHash, l.rotated = a.file, a.start, a.end, a.seq, a.prevHash, a.rotated
}

func (l *Logger) catchUp(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat audit log: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("audit log is not a regular file (%v)", info.Mode().Type())
	}
	switch {
	case l.file == nil:
		return l.adoptTail(f, info)
	case os.SameFile(info, l.file):
		if err := l.checkAnchor(f, info.Size()); err != nil {
			return err
		}
		return l.advance(f, info, l.end, true)
	default:
		return l.followRotation(f, info)
	}
}

// adoptTail starts a logger that has not read the log before at its last
// complete entry. Nothing earlier is checked here; Verify does that.
func (l *Logger) adoptTail(f *os.File, info os.FileInfo) error {
	start, end, err := l.lastLine(f, info.Size())
	if err != nil {
		return err
	}
	if end == 0 {
		l.file, l.start, l.end = info, 0, 0
		l.seq, l.prevHash, l.rotated = 0, genesisHash(), false
	} else {
		entry, err := l.readEntry(f, start, end)
		if err != nil {
			// The anchor stays unset, so the next attempt starts over.
			return fmt.Errorf("audit log's last entry (byte %d) is invalid: %w; the log was damaged or edited (run doit_audit_verify; to start a new log, move this one aside)", start, err)
		}
		l.setAnchor(info, start, end, entry)
	}
	return l.advance(f, info, end, true)
}

// checkAnchor confirms that the entry this logger last saw is still where
// it was, unchanged.
func (l *Logger) checkAnchor(f *os.File, size int64) error {
	if size < l.end {
		return fmt.Errorf("audit log is shorter (%d bytes) than when this server last saw it (%d bytes): entries up to seq %d were removed", size, l.end, l.seq)
	}
	if l.end == 0 {
		return nil
	}
	entry, err := l.readEntry(f, l.start, l.end)
	if err == nil && (entry.Seq != l.seq || entry.Hash != l.prevHash) {
		err = fmt.Errorf("found seq %d", entry.Seq)
	}
	if err != nil {
		return fmt.Errorf("audit log was rewritten: the entry this server last saw (seq %d at byte %d) is no longer there (%v)", l.seq, l.start, err)
	}
	return nil
}

// advance checks every entry in f from offset from to the end, each of
// which must continue the chain from the anchor, and moves the anchor to
// the last. A final line with no newline is a torn tail: repaired when
// repair is set (f is the live log, under the lock), an error otherwise.
func (l *Logger) advance(f *os.File, info os.FileInfo, from int64, repair bool) error {
	size := info.Size()
	r := bufio.NewReader(io.NewSectionReader(f, from, size-from))
	off := from
	for {
		line, err := r.ReadBytes('\n')
		l.bytesRead += int64(len(line))
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				l.file = info
				return nil
			}
			if !repair {
				return fmt.Errorf("%s ends with an incomplete line at byte %d", filepath.Base(f.Name()), off)
			}
			l.file = info
			return l.repairTorn(f, off, line)
		}
		if err != nil {
			return fmt.Errorf("read audit log: %w", err)
		}
		entry, err := parseEntry(line[:len(line)-1])
		if err == nil && (entry.Seq != l.seq+1 || entry.PrevHash != l.prevHash) {
			err = fmt.Errorf("seq %d does not follow seq %d", entry.Seq, l.seq)
		}
		if err != nil {
			return fmt.Errorf("audit log breaks the chain at byte %d of %s: %v", off, filepath.Base(f.Name()), err)
		}
		next := off + int64(len(line))
		l.setAnchor(info, off, next, entry)
		off = next
	}
}

// repairTorn removes the bytes after the last complete entry, which a
// writer left when it stopped part-way through an append (no doit writer
// is mid-append while the lock is held), and records what it removed in a
// chained entry. A crash between the truncate and the record loses bytes
// that were never a committed entry.
func (l *Logger) repairTorn(f *os.File, off int64, torn []byte) error {
	if err := f.Truncate(off); err != nil {
		return fmt.Errorf("remove torn audit tail: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync audit log after removing torn tail: %w", err)
	}
	sum := sha256.Sum256(torn)
	record := Entry{
		Time:     time.Now().UTC(),
		Pipeline: tornTailPipeline,
		Error:    fmt.Sprintf("removed %d bytes of an incomplete final line at byte %d: a writer stopped part-way through an append", len(torn), off),
		TornTail: &TornTail{
			Offset: off,
			Length: int64(len(torn)),
			SHA256: hex.EncodeToString(sum[:]),
			Bytes:  torn[:min(len(torn), tornKeepBytes)],
		},
	}
	l.end = off
	data, err := l.chain(&record)
	if err != nil {
		return err
	}
	return l.appendRecord(f, record, data)
}

// followRotation handles a file at the path that is not the anchor's file.
// Each file in a legitimate rotation chain starts with a record naming
// its archive; the logger walks back until it reaches the archive with
// its anchor, checks the anchor there, then reads forward through every
// file to the current one.
//
// The walk has no fixed length: another logger sharing the file may have
// rotated any number of times since this one last appended (defect hunt
// C 2026-11-20, C18: a bound of 64 locked such a logger out until it was
// restarted). It ends because a chain that reaches a file it has already
// visited is refused. Archives are not held open between the two passes,
// so a long chain does not exhaust file descriptors; each is reopened
// for the forward pass and must still be the file the backward pass saw.
func (l *Logger) followRotation(cur *os.File, curInfo os.FileInfo) error {
	type archive struct {
		name string
		info os.FileInfo
	}
	var newer []archive // archives newer than the anchor's file, newest first
	visited := []os.FileInfo{curInfo}
	seen := func(info os.FileInfo) bool {
		for _, v := range visited {
			if os.SameFile(v, info) {
				return true
			}
		}
		return false
	}
	dir := filepath.Dir(l.path)
	next := cur
	var anchorFile *os.File
	var anchorInfo os.FileInfo
	for {
		first, err := l.firstEntry(next)
		if next != cur {
			next.Close() // read-only: closing flushes nothing
		}
		if err != nil || first.RotatedFrom == "" {
			if next == cur {
				return fmt.Errorf("audit log was replaced: it is not the file this server wrote to (seq %d) and does not begin with a rotation record", l.seq)
			}
			return fmt.Errorf("audit log was rotated, but the archive %s is not the file this server wrote to (seq %d) and does not continue the rotation chain back to it", filepath.Base(next.Name()), l.seq)
		}
		name := first.RotatedFrom
		if name != filepath.Base(name) || !strings.HasPrefix(name, filepath.Base(l.path)+".") {
			return fmt.Errorf("audit log rotation record names an unexpected archive %q", name)
		}
		af, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("audit log was rotated, and the archive %s that should hold this server's last entry (seq %d) cannot be opened: %w", name, l.seq, err)
		}
		ainfo, err := af.Stat()
		if err != nil {
			af.Close()
			return fmt.Errorf("stat audit archive %s: %w", name, err)
		}
		if os.SameFile(ainfo, l.file) {
			anchorFile, anchorInfo = af, ainfo
			break
		}
		if !ainfo.Mode().IsRegular() {
			af.Close()
			return fmt.Errorf("audit archive %s is not a regular file", name)
		}
		if seen(ainfo) {
			af.Close()
			return fmt.Errorf("audit log rotation chain loops back to archive %s before reaching the file this server wrote to (seq %d)", name, l.seq)
		}
		visited = append(visited, ainfo)
		newer = append(newer, archive{name, ainfo})
		next = af
	}
	defer anchorFile.Close()
	if err := l.checkAnchor(anchorFile, anchorInfo.Size()); err != nil {
		return fmt.Errorf("in archive %s: %w", filepath.Base(anchorFile.Name()), err)
	}
	if err := l.advance(anchorFile, anchorInfo, l.end, false); err != nil {
		return err
	}
	for i := len(newer) - 1; i >= 0; i-- {
		a := newer[i]
		af, err := os.OpenFile(filepath.Join(dir, a.name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("reopen audit archive %s: %w", a.name, err)
		}
		info, err := af.Stat()
		if err == nil && !os.SameFile(info, a.info) {
			err = fmt.Errorf("it was replaced while the rotation chain was being checked")
		}
		if err == nil {
			err = l.advance(af, info, 0, false)
		}
		af.Close()
		if err != nil {
			return fmt.Errorf("audit archive %s: %w", a.name, err)
		}
	}
	return l.advance(cur, curInfo, 0, true)
}

// firstEntry reads and checks the first line of f.
func (l *Logger) firstEntry(f *os.File) (Entry, error) {
	r := bufio.NewReader(io.NewSectionReader(f, 0, 1<<62))
	line, err := r.ReadBytes('\n')
	l.bytesRead += int64(len(line))
	if err != nil {
		return Entry{}, fmt.Errorf("read first audit entry: %w", err)
	}
	return parseEntry(line[:len(line)-1])
}

// finishRotation completes a rotation that archived the old log but
// stopped before moving the new file into place.
func (l *Logger) finishRotation() error {
	if _, err := os.Lstat(l.path); !errors.Is(err, fs.ErrNotExist) {
		// The log exists (or cannot be checked; sync will say why). A
		// leftover .next is replaced by the next rotation.
		return nil
	}
	next := l.path + ".next"
	data, err := os.ReadFile(next)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read interrupted audit rotation: %w", err)
	}
	line, _, _ := bytes.Cut(data, []byte("\n"))
	entry, err := parseEntry(line)
	if err != nil || entry.RotatedFrom == "" || len(line)+1 != len(data) {
		return fmt.Errorf("audit log is missing and %s is not a rotation record", filepath.Base(next))
	}
	if err := os.Rename(next, l.path); err != nil {
		return fmt.Errorf("finish interrupted audit rotation: %w", err)
	}
	return syncDir(filepath.Dir(l.path))
}

// rotate archives the log, which f has open and the anchor has just
// reached the end of, and opens a new log that starts with a rotation
// record. Order matters for crashes: the new file is complete before the
// old one moves, and the old one moves before the new one takes its place,
// so an interrupted rotation leaves either the old log in place or a
// complete .next that finishRotation installs.
func (l *Logger) rotate(f *os.File) (*os.File, string, error) {
	dir := filepath.Dir(l.path)
	name, err := archiveName(l.path, l.seq)
	if err != nil {
		return nil, "", err
	}
	archive := filepath.Join(dir, name)
	data, err := rotationRecord(l.seq, l.prevHash, name)
	if err != nil {
		return nil, "", err
	}
	next := l.path + ".next"
	if err := os.Remove(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, "", fmt.Errorf("remove stale %s: %w", filepath.Base(next), err)
	}
	if err := writeSynced(next, data); err != nil {
		return nil, "", err
	}
	if err := os.Rename(l.path, archive); err != nil {
		return nil, "", errors.Join(fmt.Errorf("archive audit log: %w", err), os.Remove(next))
	}
	if err := os.Rename(next, l.path); err != nil {
		return nil, "", fmt.Errorf("install rotated audit log (the next append retries): %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, "", err
	}

	nf, err := os.OpenFile(l.path, os.O_RDWR|os.O_APPEND|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("open rotated audit log: %w", err)
	}
	info, err := nf.Stat()
	if err != nil {
		closeLog(nf, l.path)
		return nil, "", fmt.Errorf("stat rotated audit log: %w", err)
	}
	// Read the record back through the normal path, so the anchor is what
	// is on disk.
	if err := l.followRotation(nf, info); err != nil {
		closeLog(nf, l.path)
		return nil, "", err
	}
	return nf, archive, nil
}

// rotationRecord is the first line of a rotated log: the entry after
// (seq, hash), naming the archive that ends with them.
func rotationRecord(seq uint64, hash, archive string) ([]byte, error) {
	record := Entry{
		Seq:         seq + 1,
		Time:        time.Now().UTC(),
		PrevHash:    hash,
		Pipeline:    rotatePipeline,
		RotatedFrom: archive,
	}
	record.Hash = computeHash(record)
	data, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("marshal rotation record: %w", err)
	}
	return append(data, '\n'), nil
}

// archiveName picks an unused name beside path for the archive that ends
// at seq: path.<seq>, or path.<seq>-<n> if a log restarted from genesis
// already used it.
func archiveName(path string, seq uint64) (string, error) {
	base := filepath.Base(path) + "." + strconv.FormatUint(seq, 10)
	for n := 1; n <= maxArchiveSuffix; n++ {
		name := base
		if n > 1 {
			name += "-" + strconv.Itoa(n)
		}
		_, err := os.Lstat(filepath.Join(filepath.Dir(path), name))
		if errors.Is(err, fs.ErrNotExist) {
			return name, nil
		}
		if err != nil {
			return "", fmt.Errorf("check audit archive name: %w", err)
		}
	}
	return "", fmt.Errorf("no unused archive name for %s", base)
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(path), err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", filepath.Base(path), err), os.Remove(path))
	}
	return nil
}

// syncDir makes renames in dir durable. Some platforms cannot sync a
// directory; there the rename is as durable as the platform allows.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open audit dir: %w", err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	if err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return fmt.Errorf("sync audit dir: %w", err)
	}
	return nil
}

// lastLine returns the bounds [start, end) of the last newline-terminated
// line in the first size bytes of f. end is 0 when there is none.
func (l *Logger) lastLine(f io.ReaderAt, size int64) (start, end int64, err error) {
	end = -1
	for hi := size; hi > 0; {
		lo := max(hi-tailBlock, 0)
		buf := make([]byte, hi-lo)
		if _, err := f.ReadAt(buf, lo); err != nil {
			return 0, 0, fmt.Errorf("read audit log tail: %w", err)
		}
		l.bytesRead += int64(len(buf))
		for i := len(buf) - 1; i >= 0; i-- {
			if buf[i] != '\n' {
				continue
			}
			if end < 0 {
				end = lo + int64(i) + 1
				continue
			}
			return lo + int64(i) + 1, end, nil
		}
		hi = lo
	}
	return 0, max(end, 0), nil
}

// readEntry reads the newline-terminated entry at [start, end) of f.
func (l *Logger) readEntry(f io.ReaderAt, start, end int64) (Entry, error) {
	buf := make([]byte, end-start)
	if _, err := f.ReadAt(buf, start); err != nil {
		return Entry{}, fmt.Errorf("read audit entry: %w", err)
	}
	l.bytesRead += int64(len(buf))
	if len(buf) == 0 || buf[len(buf)-1] != '\n' {
		return Entry{}, errors.New("entry is not newline-terminated")
	}
	return parseEntry(buf[:len(buf)-1])
}

// parseEntry decodes one log line and checks its own hash.
func parseEntry(line []byte) (Entry, error) {
	var entry Entry
	if err := json.Unmarshal(line, &entry); err != nil {
		return Entry{}, fmt.Errorf("not an audit entry: %w", err)
	}
	if entry.Seq == 0 || entry.Hash != computeHash(entry) {
		return Entry{}, fmt.Errorf("entry seq %d has an invalid sequence or hash", entry.Seq)
	}
	return entry, nil
}

// appendFile is the part of *os.File that appendEntry uses, so tests can
// inject write and sync faults.
type appendFile interface {
	Write([]byte) (int, error)
	Sync() error
	Truncate(int64) error
}

// rollbackError means a failed append could not be undone, so bytes of
// the failed entry may remain after the end of the chain. The next sync
// finds them as a torn tail.
type rollbackError struct{ error }

func (e *rollbackError) Unwrap() error { return e.error }

// appendEntry writes data to f, which is size bytes long and opened for
// appending, and syncs it. Sync is the commit point. On any failure the
// file is truncated back to size and synced; if that fails too, the error
// is a *rollbackError.
func appendEntry(f appendFile, data []byte, size int64) error {
	written, err := f.Write(data)
	if err == nil && written != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		return nil
	}
	appendErr := fmt.Errorf("persist audit entry: %w", err)
	if written == 0 {
		return appendErr
	}
	if rollbackErr := f.Truncate(size); rollbackErr != nil {
		return &rollbackError{errors.Join(appendErr, fmt.Errorf("roll back incomplete audit append: %w", rollbackErr))}
	}
	if rollbackErr := f.Sync(); rollbackErr != nil {
		return &rollbackError{errors.Join(appendErr, fmt.Errorf("sync rolled-back audit log: %w", rollbackErr))}
	}
	return appendErr
}

func genesisHash() string {
	h := sha256.Sum256([]byte(genesisInput))
	return fmt.Sprintf("%x", h)
}

func computeHash(e Entry) string {
	e.Hash = "" // hash is computed with this field empty
	data, _ := json.Marshal(e)
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				lines = append(lines, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}
