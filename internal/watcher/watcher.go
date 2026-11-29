package watcher

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// TripwireRe matches WARN/ERROR/CRIT/ALERT/PANIC/CEF and common attack markers.
var TripwireRe = regexp.MustCompile(
	`\b(?:WARN(?:ING)?|ERROR|FATAL|CRIT(?:ICAL)?|ALERT|PANIC|FEHLER|PANIK|KRITISCH|Failed password|Invalid user|watchdog timeout)\b|^CEF:`,
)

// Window is a coalesced 5-15 line log burst handed to the local specialist model.
type Window struct {
	Station   string   `json:"station"`
	Lines     []string `json:"lines"`
	RootIndex int      `json:"root_index"`
}

// Text joins all lines in the window with newlines.
func (w Window) Text() string {
	return strings.Join(w.Lines, "\n")
}

// IsTriggerLine reports whether a single log line trips the deterministic detector.
func IsTriggerLine(line string) bool {
	return TripwireRe.MatchString(line)
}

// CoalesceLines collects lines from inCh, keeps up to 4 ambient context lines before a tripwire,
// coalesces bursts for quietWindow (up to 15 lines), and emits Windows on outCh.
func CoalesceLines(ctx context.Context, station string, inCh <-chan string, outCh chan<- Window, quietWindow time.Duration) {
	if quietWindow <= 0 {
		quietWindow = 750 * time.Millisecond
	}
	const maxContext = 4
	const maxWindow = 15

	var (
		preBuf     []string
		burst      []string
		rootIdx    = -1
		inBurst    bool
		flushTimer *time.Timer
		flushCh    <-chan time.Time
	)

	emit := func() {
		if len(burst) == 0 {
			return
		}
		cp := make([]string, len(burst))
		copy(cp, burst)
		w := Window{Station: station, Lines: cp, RootIndex: rootIdx}
		burst = nil
		preBuf = nil
		rootIdx = -1
		inBurst = false
		if flushTimer != nil {
			flushTimer.Stop()
			flushTimer = nil
			flushCh = nil
		}
		select {
		case outCh <- w:
		case <-ctx.Done():
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-flushCh:
			emit()
		case raw, ok := <-inCh:
			if !ok {
				emit()
				return
			}
			line := strings.TrimRight(raw, "\r\n")
			if strings.TrimSpace(line) == "" {
				continue
			}

			if !inBurst {
				if IsTriggerLine(line) {
					inBurst = true
					burst = append(burst, preBuf...)
					rootIdx = len(burst)
					burst = append(burst, line)
					preBuf = nil
					flushTimer = time.NewTimer(quietWindow)
					flushCh = flushTimer.C
				} else {
					preBuf = append(preBuf, line)
					if len(preBuf) > maxContext {
						preBuf = preBuf[len(preBuf)-maxContext:]
					}
				}
			} else {
				burst = append(burst, line)
				if len(burst) >= maxWindow {
					emit()
					continue
				}
				if flushTimer != nil {
					if !flushTimer.Stop() {
						select {
						case <-flushTimer.C:
						default:
						}
					}
					flushTimer.Reset(quietWindow)
				}
			}
		}
	}
}

// ReadStream reads lines from r (e.g., os.Stdin) into outCh until EOF or ctx cancellation.
func ReadStream(ctx context.Context, r io.Reader, outCh chan<- string) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		select {
		case outCh <- scanner.Text():
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return scanner.Err()
}

// TailFile follows a real log file (handling truncation/rotation) and sends appended lines to outCh.
// If fromStart is false, begins at EOF (tail -f); if fromStart is true, reads existing lines first.
func TailFile(ctx context.Context, path string, fromStart bool, outCh chan<- string) error {
	var (
		file   *os.File
		offset int64
		reader *bufio.Reader
	)

	absPath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return err
	}
	dirPath := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)

	openFile := func(seekEnd bool) error {
		root, err := os.OpenRoot(dirPath)
		if err != nil {
			return err
		}
		f, err := root.Open(baseName)
		_ = root.Close()
		if err != nil {
			return err
		}
		var nextOffset int64
		if seekEnd {
			pos, serr := f.Seek(0, io.SeekEnd)
			if serr == nil {
				nextOffset = pos
			}
		}
		if file != nil {
			_ = file.Close()
		}
		file = f
		offset = nextOffset
		reader = bufio.NewReaderSize(f, 64*1024)
		return nil
	}

	if err := openFile(!fromStart); err != nil {
		return err
	}
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()

	statConfined := func() (os.FileInfo, error) {
		root, err := os.OpenRoot(dirPath)
		if err != nil {
			return nil, err
		}
		info, err := root.Stat(baseName)
		_ = root.Close()
		return info, err
	}

	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	for {
		for {
			line, err := reader.ReadString('\n')
			if err == nil {
				offset += int64(len(line))
				select {
				case outCh <- strings.TrimRight(line, "\r\n"):
				case <-ctx.Done():
					return ctx.Err()
				}
				continue
			}
			if len(line) > 0 && err == io.EOF {
				// Partial line still being written: seek back to offset and wait for newline.
				_, _ = file.Seek(offset, io.SeekStart)
				reader.Reset(file)
			}
			break
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			// Detect log truncation or rotation cleanly within the confined directory.
			curStat, err1 := file.Stat()
			pathStat, err2 := statConfined()
			if err2 != nil {
				if errors.Is(err2, os.ErrNotExist) {
					// Transient gap during atomic log rotation; retry on next tick.
					continue
				}
				return fmt.Errorf("watch rotated log %s: %w", path, err2)
			}
			if err1 != nil || !os.SameFile(curStat, pathStat) || pathStat.Size() < offset {
				if rerr := openFile(false); rerr != nil {
					if errors.Is(rerr, os.ErrNotExist) {
						continue
					}
					return fmt.Errorf("reopen rotated log %s: %w", path, rerr)
				}
			}
		}
	}
}
