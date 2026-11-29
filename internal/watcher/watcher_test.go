package watcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCoalesceLinesCapturesContextAndBurst(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan string, 16)
	out := make(chan Window, 4)
	go CoalesceLines(ctx, "bay-04", in, out, 50*time.Millisecond)

	in <- "02:13:58 INFO upload-agent: batch 4471 queued"
	in <- "02:14:01 INFO telemetry-shipper: heartbeat ok"
	in <- "02:14:03 WARN disk-monitor: /var/spool/offload at 94%"
	in <- "02:14:07 ERROR upload-agent: No space left on device"

	select {
	case win := <-out:
		if len(win.Lines) != 4 || win.RootIndex != 2 {
			t.Fatalf("expected 4 lines with root at index 2, got len=%d root=%d", len(win.Lines), win.RootIndex)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for coalesced window")
	}
}

func TestTailFileFollowsAppends(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "offload.log")
	if err := os.WriteFile(path, []byte("01:00:00 INFO old line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lines := make(chan string, 8)
	go func() {
		_ = TailFile(ctx, path, false, lines)
	}()

	time.Sleep(80 * time.Millisecond)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("02:14:03 WARN disk-monitor: /var/spool/offload at 99%\n")
	_ = f.Close()

	select {
	case line := <-lines:
		if !IsTriggerLine(line) {
			t.Fatalf("expected trigger line, got %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for tailed log line")
	}
}

func TestTailFileRejectsExternalSymlinkOnRotation(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.log")
	if err := os.WriteFile(outsideFile, []byte("01:00:00 INFO outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "offload.log")
	if err := os.WriteFile(path, []byte("01:00:00 INFO initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lines := make(chan string, 8)
	errCh := make(chan error, 1)
	go func() {
		errCh <- TailFile(ctx, path, false, lines)
	}()

	time.Sleep(80 * time.Millisecond)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, path); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-errCh:
		if err == nil || err == context.DeadlineExceeded || err == context.Canceled {
			t.Fatalf("expected explicit rotation error on external symlink, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for TailFile to fail closed on external symlink rotation")
	}
}
