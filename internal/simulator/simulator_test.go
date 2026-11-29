package simulator

import (
	"strings"
	"testing"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/watcher"
)

func TestSimulatorAmbientNeverTriggersAndBurstsTrigger(t *testing.T) {
	sim := New("bay-sim", 42)
	now := time.Date(2026, 11, 29, 2, 14, 0, 0, time.UTC)

	for i := 0; i < 40; i++ {
		line := sim.AmbientLine(now.Add(time.Duration(i) * time.Second))
		if watcher.IsTriggerLine(line) {
			t.Fatalf("ambient INFO line unexpectedly tripped watcher: %q", line)
		}
	}

	for _, sc := range Scenarios {
		lines := sim.Burst(sc.Key, now)
		if len(lines) < 4 {
			t.Errorf("scenario %s produced too few lines: %d", sc.Key, len(lines))
		}
		triggered := false
		for _, l := range lines {
			if watcher.IsTriggerLine(l) {
				triggered = true
				break
			}
		}
		if !triggered {
			t.Errorf("scenario %s never tripped watcher:\n%s", sc.Key, strings.Join(lines, "\n"))
		}
	}
}

func TestRandomBurstWeightsKeepEscalationsRare(t *testing.T) {
	sim := New("bay-sim", 99)
	now := time.Date(2026, 11, 29, 2, 14, 0, 0, time.UTC)
	paging := 0
	const trials = 400
	for i := 0; i < trials; i++ {
		key, _ := sim.RandomBurst(now)
		if key == "malware_injection" || key == "protected_sshd" || key == "hardware_fault" {
			paging++
		}
	}
	if paging == 0 || paging > trials/4 {
		t.Fatalf("expected rare paging scenarios (1..25%%), got %d/%d", paging, trials)
	}
}
