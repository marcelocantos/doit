// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// rewriteLine replaces one log line with the same entry after Pipeline is
// changed to a same-length string and the entry's own hash is recomputed.
// Lines after it are left untouched, so the chain from this line on is broken
// unless the caller updates them.
func rewriteLine(t *testing.T, lines [][]byte, i int, pipeline string) []byte {
	t.Helper()
	var entry Entry
	if err := json.Unmarshal(bytes.TrimRight(lines[i], "\n"), &entry); err != nil {
		t.Fatal(err)
	}
	if len(pipeline) != len(entry.Pipeline) {
		t.Fatalf("fixture: %q and %q differ in length", pipeline, entry.Pipeline)
	}
	entry.Pipeline = pipeline
	entry.Hash = computeHash(entry)
	edited, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	edited = append(edited, '\n')
	if len(edited) != len(lines[i]) {
		t.Fatalf("fixture: rewrite changed the line length (%d != %d)", len(edited), len(lines[i]))
	}
	lines[i] = edited
	return bytes.Join(lines, nil)
}

// 🎯T57: Verify must report a rewritten entry in an archive. Checking only
// the archive's last line misses an edit that leaves that line in place.
func TestVerifyDetectsRewrittenArchiveMiddle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two", "three")
	archive, err := l.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "four")

	lines := readLines(t, archive)
	body := rewriteLine(t, lines, 1, "XXX") // "two" -> "XXX", last archive line unchanged
	if err := os.WriteFile(archive, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path); err == nil {
		t.Fatal("Verify accepted a log whose archive middle entry was rewritten")
	}
}

// An external writer does not take the sidecar lock. Bytes inserted in the
// same append as a committed entry must not be reported as a successful write,
// and the logger's anchor must stay on the last intact entry.
func TestAppendRefusesTamperDuringWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	before := l.seq
	intact, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	l.faults = func(f *os.File) appendFile {
		return &spliceFile{File: f}
	}
	_, err = l.Log("three", nil, nil, 0, "", time.Millisecond, "", false, nil)
	if err == nil {
		t.Fatal("append reported success after the log was extended under the write")
	}
	if l.seq != before {
		t.Fatalf("failed append moved the anchor from seq %d to %d", before, l.seq)
	}
	l.faults = nil
	// The injected bytes are not a committed entry. The next append must
	// refuse or repair back to a chain that still contains the entries
	// written before the tamper, and must not present the spliced bytes
	// as a successful record of "three" at the old offset.
	if _, err := l.Log("four", nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil {
		// Refuse is acceptable. The pre-tamper bytes must still be there.
		if !bytes.HasPrefix(mustRead(t, path), intact) && string(mustRead(t, path)) != string(intact) {
			t.Fatalf("refused append lost the pre-tamper log: %v", err)
		}
		return
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	entries, err := Tail(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Pipeline == "three" {
			t.Fatal("the spliced append was adopted as a committed entry")
		}
	}
	if entries[0].Pipeline != "one" || entries[1].Pipeline != "two" {
		t.Fatalf("pre-tamper entries missing: %+v", entries)
	}
}

// spliceFile inserts bytes ahead of the entry, as an external writer who
// extends the file in the window after the anchor check.
type spliceFile struct{ *os.File }

func (s *spliceFile) Write(p []byte) (int, error) {
	if _, err := s.File.Write([]byte("SPLICE")); err != nil {
		return 0, err
	}
	return s.File.Write(p)
}

// A replace in that same window sends the write to the old inode and
// leaves a different file at the path. The append must fail and must
// not adopt the replacement.
func TestAppendRefusesReplaceDuringWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	before := l.seq
	forged := forgeChain(t, "forged")
	l.faults = func(f *os.File) appendFile {
		return &replaceDuringWrite{File: f, path: path, forged: forged}
	}
	_, err = l.Log("three", nil, nil, 0, "", time.Millisecond, "", false, nil)
	if err == nil {
		t.Fatal("append reported success after the log was replaced during the write")
	}
	if l.seq != before {
		t.Fatalf("failed append moved the anchor from seq %d to %d", before, l.seq)
	}
	l.faults = nil
	mustRefuse(t, l, "replaced")
}

// Truncating in that window must not report success or move the anchor.
func TestAppendRefusesTruncateDuringWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	before := l.seq
	l.faults = func(f *os.File) appendFile { return &truncateDuringWrite{File: f} }
	_, err = l.Log("three", nil, nil, 0, "", time.Millisecond, "", false, nil)
	if err == nil {
		t.Fatal("append reported success after the log was truncated during the write")
	}
	if l.seq != before {
		t.Fatalf("failed append moved the anchor from seq %d to %d", before, l.seq)
	}
	l.faults = nil
	mustRefuse(t, l, "shorter")
}

type truncateDuringWrite struct{ *os.File }

func (s *truncateDuringWrite) Write(p []byte) (int, error) {
	if err := s.Truncate(0); err != nil {
		return 0, err
	}
	return s.File.Write(p)
}

type replaceDuringWrite struct {
	*os.File
	path   string
	forged []byte
}

func (r *replaceDuringWrite) Write(p []byte) (int, error) {
	if err := os.Rename(r.path, r.path+".gone"); err != nil {
		return 0, err
	}
	if err := os.WriteFile(r.path, r.forged, 0o600); err != nil {
		return 0, err
	}
	return r.File.Write(p)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Tamper between appends. Each case is a running logger that has already
// written the entries being hidden.
func TestTamperBetweenAppends(t *testing.T) {
	t.Run("truncate", func(t *testing.T) {
		l, path := seeded(t, "one", "two", "three")
		if err := os.Truncate(path, 0); err != nil {
			t.Fatal(err)
		}
		mustRefuse(t, l, "shorter")
	})
	t.Run("replace", func(t *testing.T) {
		l, path := seeded(t, "one", "two", "three")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, forgeChain(t, "forged"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRefuse(t, l, "replaced")
	})
	t.Run("rewrite middle", func(t *testing.T) {
		l, path := seeded(t, "one", "two", "three")
		lines := readLines(t, path)
		body := rewriteLine(t, lines, 1, "XXX")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		// The anchor line is intact, so the append check does not see this.
		// Verify must.
		if _, err := l.Log("four", nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil {
			t.Fatalf("append refused a middle edit the anchor check cannot see: %v", err)
		}
		if err := Verify(path); err == nil {
			t.Fatal("Verify accepted a rewritten middle entry")
		}
	})
	t.Run("delete last entry", func(t *testing.T) {
		l, path := seeded(t, "one", "two", "three")
		lines := readLines(t, path)
		if err := os.WriteFile(path, bytes.Join(lines[:2], nil), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRefuse(t, l, "shorter")
	})
	t.Run("older copy", func(t *testing.T) {
		l, path := seeded(t, "one", "two", "three")
		lines := readLines(t, path)
		older := filepath.Join(t.TempDir(), "older.jsonl")
		if err := os.WriteFile(older, lines[0], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(older, path); err != nil {
			t.Fatal(err)
		}
		mustRefuse(t, l, "replaced")
	})
}

func seeded(t *testing.T, names ...string) (*Logger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, names...)
	return l, path
}

// Several processes append to one log. Bytes read per process stay
// proportional to what the others added, not to the log's length, and a
// rotation from one process is followed by the others.
func TestSeparateProcessesShareAndRotate(t *testing.T) {
	if os.Getenv("AUDIT_PROBE_CHILD") != "" {
		runProbeChild()
		return
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	leader, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, leader, "seed")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	one := probeAppend(exe, path, 40, "p1")
	two := probeAppend(exe, path, 40, "p2")
	if one.err != nil || two.err != nil {
		t.Fatalf("%v %v", one.err, two.err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []probeResult{one, two} {
		if c.bytes > 2*info.Size() {
			t.Fatalf("%s read %d bytes of a %d-byte log", c.label, c.bytes, info.Size())
		}
	}

	// A long log, then another batch. The batch must not re-read the prefix.
	before := info.Size()
	long := probeAppend(exe, path, 200, "long")
	if long.err != nil {
		t.Fatal(long.err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	grew := after.Size() - before
	// Re-reading the whole log on each of 200 appends would move orders of
	// magnitude more data than the bytes the batch itself added.
	if long.bytes > grew*8+before {
		t.Fatalf("appends slowed with length: read %d bytes to add %d to a %d-byte log", long.bytes, grew, before)
	}
	t.Logf("p1 read %d in %s, p2 read %d in %s; long batch on a %d-byte log read %d to add %d (%.0f ns/append)",
		one.bytes, one.dur, two.bytes, two.dur, before, long.bytes, grew, float64(long.dur.Nanoseconds())/200)

	var wg sync.WaitGroup
	four := make([]probeResult, 4)
	for i := range four {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			four[i] = probeAppend(exe, path, 30, "f"+strconv.Itoa(i))
		}(i)
	}
	wg.Wait()
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range four {
		if c.err != nil {
			t.Fatal(c.err)
		}
		if c.bytes > 3*info.Size() {
			t.Fatalf("%s read %d bytes of a %d-byte log", c.label, c.bytes, info.Size())
		}
		t.Logf("four: %s read %d in %s", c.label, c.bytes, c.dur)
	}

	// Rotate while two other processes are appending.
	errc := make(chan error, 2)
	for i := range 2 {
		go func(i int) {
			r := probeAppend(exe, path, 25, "rot"+strconv.Itoa(i))
			errc <- r.err
		}(i)
	}
	time.Sleep(30 * time.Millisecond)
	archive, err := leader.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	if err := Verify(path); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if err := Verify(archive); err != nil {
		t.Fatalf("archive: %v", err)
	}
	readChain(t, path)
	t.Logf("rotated to %s while two processes appended; chain verifies", archive)
}

type probeResult struct {
	label string
	bytes int64
	dur   time.Duration
	err   error
}

func probeAppend(exe, path string, n int, label string) probeResult {
	cmd := exec.Command(exe, "-test.run=^TestSeparateProcessesShareAndRotate$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		"AUDIT_PROBE_CHILD=1",
		"AUDIT_PROBE_PATH="+path,
		"AUDIT_PROBE_N="+strconv.Itoa(n),
		"AUDIT_PROBE_LABEL="+label,
	)
	out, err := cmd.CombinedOutput()
	r := parseProbe(label, out)
	if err != nil {
		r.err = fmt.Errorf("%s: %w\n%s", label, err, out)
	}
	if r.bytes == 0 && r.err == nil {
		r.err = fmt.Errorf("%s: no probe line in %q", label, out)
	}
	return r
}

func parseProbe(label string, out []byte) probeResult {
	r := probeResult{label: label}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "PROBE ") {
			continue
		}
		fields := strings.Fields(line)
		for _, f := range fields[1:] {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			switch k {
			case "bytes":
				r.bytes, _ = strconv.ParseInt(v, 10, 64)
			case "ns":
				ns, _ := strconv.ParseInt(v, 10, 64)
				r.dur = time.Duration(ns)
			}
		}
	}
	return r
}

func runProbeChild() {
	path := os.Getenv("AUDIT_PROBE_PATH")
	n, _ := strconv.Atoi(os.Getenv("AUDIT_PROBE_N"))
	l, err := NewLogger(path, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	start := time.Now()
	for i := range n {
		if _, err := l.Log(os.Getenv("AUDIT_PROBE_LABEL")+"-"+strconv.Itoa(i), nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Printf("PROBE bytes=%d ns=%d\n", l.bytesRead, time.Since(start).Nanoseconds())
}

// A process killed after it has written a partial line, and before a
// newline, leaves a torn tail. The next logger repairs it and keeps auditing.
func TestKilledWriterLeavesTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "before")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.count=1")
	cmd.Env = append(os.Environ(), "AUDIT_PROBE_KILL=1", "AUDIT_PROBE_PATH="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The child prints READY after the partial write.
	deadline := time.Now().Add(5 * time.Second)
	ready := path + ".ready"
	for time.Now().Before(deadline) {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(ready); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal("child did not write a partial line")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] == '\n' {
		t.Fatalf("kill did not leave a torn tail (%d bytes)", info.Size())
	}
	seq, err := l.Log("after", nil, nil, 0, "", time.Millisecond, "", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 3 {
		t.Fatalf("seq=%d, want 3 (2 is the torn-tail record)", seq)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	entries, err := Tail(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if entries[1].Pipeline != tornTailPipeline || !bytes.Contains(entries[1].TornTail.Bytes, []byte("killed-mid-write")) {
		t.Fatalf("torn tail not recorded: %+v", entries[1])
	}
}
