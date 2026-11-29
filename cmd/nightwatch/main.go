package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/config"
	"github.com/barbarosydev/nightwatch-agent/internal/engine"
	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/ollama"
	"github.com/barbarosydev/nightwatch-agent/internal/policy"
	"github.com/barbarosydev/nightwatch-agent/internal/redaction"
	"github.com/barbarosydev/nightwatch-agent/internal/server"
	"github.com/barbarosydev/nightwatch-agent/internal/simulator"
	"github.com/barbarosydev/nightwatch-agent/internal/vonage"
	"github.com/barbarosydev/nightwatch-agent/internal/watcher"
)

const version = "1.0.0"

func main() {
	code := run(os.Args[1:])
	_ = audit.Shutdown()
	os.Exit(code)
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 0
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage()
		return 0
	case "-v", "--version", "version":
		fmt.Printf("nightwatch %s\n", version)
		return 0
	case "doctor":
		return cmdDoctor(args[1:])
	case "models":
		return cmdModels(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "triage":
		return cmdTriage(args[1:])
	case "policy":
		return cmdPolicy(args[1:])
	case "page":
		return cmdPage(args[1:])
	case "query":
		return cmdQuery(args[1:])
	case "audit":
		return cmdAudit(args[1:])
	case "report":
		return cmdReport(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q. Run 'nightwatch --help'.\n", args[0])
		return 2
	}
}

func printUsage() {
	fmt.Print(`Nightwatch — AI on-call agent that runs offline on your edge machines

Usage:
  nightwatch <command> [options]

Commands:
  doctor                                   Check Ollama, model, ClickHouse DB, policy, and paging
  models [--json]                          List published Hugging Face specialists and local Ollama status
  run --simulator                          Watch built-in station simulator + serve http://127.0.0.1:8000
  run --source <file|-> --station <name>   Follow a real log file (or stdin) + serve console
  triage <file|->                          Decide on a single log window and print the result
  policy check                             Validate ~/.nightwatch/policy.yaml
  policy test [--since 24h]                Replay recorded incidents against current policy
  page doctor [--online]                   Check Vonage SMS/Verify/Voice credentials
  page preview                             Print every zero-PII page template offline
  page outbox                              List queued and recent pages
  page flush                               Deliver due queued pages now
  page ack <ref>                           Acknowledge a BLOCK/CRITICAL alert (cancel voice call)
  query "<sql>"                            Run read-only ClickHouse SQL against ~/.nightwatch/audit
  audit verify                             Verify the SHA-256 hash chain over triage records
  report export --since 30d --out <file>   Export redacted triage records to CSV
`)
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	modelOverride := fs.String("model", "", "Specific Ollama model tag to check")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	okAll := true

	// 1. Ollama & model
	host := config.OllamaHost()
	client, err := ollama.NewClient(host, "")
	if err != nil {
		fmt.Printf("err  ollama      invalid OLLAMA_HOST (must be loopback http://127.0.0.1:11434)\n")
		okAll = false
	} else {
		safeHost := client.BaseURL()
		catalog, lerr := client.ListModels(context.Background())
		if lerr != nil {
			fmt.Printf("err  ollama      unreachable at %s (%v)\n", safeHost, lerr)
			okAll = false
		} else {
			fmt.Printf("ok   ollama      %s\n", strings.TrimPrefix(strings.TrimPrefix(safeHost, "http://"), "https://"))
			if *modelOverride != "" {
				if info, ok := ollama.MatchTag(catalog, *modelOverride); ok {
					fmt.Printf("ok   model       %s (%s)\n", info.Name, formatBytes(info.Size))
				} else {
					fmt.Printf("err  model       %q not installed in Ollama\n", *modelOverride)
					if tier, ok := models.TierForTag(*modelOverride); ok {
						fmt.Printf("                 install: curl -fsSL %s | sh -s -- --model-only --model %s\n", models.InstallerScriptURL, tier.Tier)
					} else {
						fmt.Printf("                 run 'nightwatch models' or visit %s\n", models.HFModelRepoURL)
					}
					okAll = false
				}
			} else if info, ok := ollama.PickSpecialist(catalog); ok {
				fmt.Printf("ok   model       %s (%s)\n", info.Name, formatBytes(info.Size))
			} else {
				fmt.Printf("err  model       no Nightwatch specialist installed\n")
				fmt.Printf("                 auto-install: curl -fsSL %s | sh -s -- --model-only\n", models.InstallerScriptURL)
				fmt.Printf("                 weights:      %s (run 'nightwatch models' for all tiers)\n", models.HFModelRepoURL)
				okAll = false
			}
		}
	}

	// 2. Embedded ClickHouse (chdb)
	auditDir := config.AuditDir()
	libPath := audit.EnsureLibPath()
	if libPath == "" {
		fmt.Printf("err  database    libchdb.so not found (run install.sh or task setup:chdb)\n")
		okAll = false
	} else if ver, verr := audit.EngineVersion(); verr != nil {
		fmt.Printf("err  database    failed loading %s (%v)\n", libPath, verr)
		okAll = false
	} else {
		fmt.Printf("ok   database    %s (ClickHouse %s, embedded)\n", auditDir, strings.TrimSpace(ver))
	}

	// 3. Policy
	polPath := config.PolicyPath()
	created, cerr := policy.EnsureDefault(polPath)
	if cerr != nil {
		fmt.Printf("err  policy      %v\n", cerr)
		okAll = false
	} else if _, perr := policy.Load(polPath); perr != nil {
		fmt.Printf("err  policy      %s invalid (%v)\n", polPath, perr)
		okAll = false
	} else {
		note := ""
		if created {
			note = " (created default)"
		}
		fmt.Printf("ok   policy      %s%s\n", polPath, note)
	}

	// 4. Paging (Vonage)
	vs, verr := vonage.SettingsFromEnv(nil)
	if verr != nil {
		fmt.Printf("err  paging      %v\n", verr)
		okAll = false
	} else if vs == nil {
		fmt.Printf("off  paging      no Vonage credentials, offline only\n")
	} else {
		voiceMode := "Verify v2 voice fallback"
		if vs.HasVoiceAPI() {
			voiceMode = "Voice API TTS + Verify v2"
		}
		fmt.Printf("ok   paging      Vonage configured -> %s (%s)\n", vs.MaskedNumber(), voiceMode)
	}

	if !okAll {
		return 1
	}
	return 0
}

func sanitizeOllamaHostForDisplay(raw string) string {
	if safe, err := ollama.AssertLoopbackURL(raw); err == nil {
		return safe
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[invalid OLLAMA_HOST]"
	}
	// Strip userinfo, query, and fragment so credentials can never be echoed.
	return u.Scheme + "://" + u.Host
}

func matchTierInCatalog(catalog map[string]ollama.ModelInfo, tier models.SpecialistTier) (ollama.ModelInfo, bool) {
	if catalog == nil {
		return ollama.ModelInfo{}, false
	}
	candidates := make([]string, 0, len(models.SpecialistPreference)+2)
	candidates = append(candidates, tier.Tag, tier.AltTag)
	for _, pref := range models.SpecialistPreference {
		if pref != tier.Tag && pref != tier.AltTag && strings.HasPrefix(pref, tier.Tag+"-") {
			candidates = append(candidates, pref)
		}
	}
	for _, tag := range candidates {
		if info, ok := ollama.MatchTag(catalog, tag); ok {
			return info, true
		}
	}
	return ollama.ModelInfo{}, false
}

func cmdModels(args []string) int {
	fs := flag.NewFlagSet("models", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit JSON model catalog and local installation status")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rawHost := config.OllamaHost()
	displayHost := sanitizeOllamaHostForDisplay(rawHost)
	var (
		catalog   map[string]ollama.ModelInfo
		activeTag string
		ollamaErr string
	)
	if cli, err := ollama.NewClient(rawHost, ""); err != nil {
		ollamaErr = "invalid OLLAMA_HOST: only loopback http(s)://127.0.0.1 or localhost is allowed"
	} else {
		displayHost = cli.BaseURL()
		if cat, lerr := cli.ListModels(context.Background()); lerr != nil {
			ollamaErr = lerr.Error()
		} else {
			catalog = cat
			if info, ok := ollama.PickSpecialist(cat); ok {
				activeTag = info.Name
			}
		}
	}

	type tierStatus struct {
		models.SpecialistTier
		Installed    bool   `json:"installed"`
		Active       bool   `json:"active"`
		InstalledTag string `json:"installed_tag,omitempty"`
		InstallCmd   string `json:"install_cmd"`
		WeightsURL   string `json:"weights_url"`
		ModelfileURL string `json:"modelfile_url"`
	}

	items := make([]tierStatus, 0, len(models.PublishedTiers))
	anyInstalled := activeTag != ""
	for _, t := range models.PublishedTiers {
		item := tierStatus{
			SpecialistTier: t,
			InstallCmd:     fmt.Sprintf("curl -fsSL %s | sh -s -- --model-only --model %s", models.InstallerScriptURL, t.Tier),
			WeightsURL:     models.HFModelRepoURL + "/resolve/main/" + t.GGUFFile,
			ModelfileURL:   models.HFModelRepoURL + "/resolve/main/modelfiles/" + t.Modelfile,
		}
		if info, ok := matchTierInCatalog(catalog, t); ok {
			item.Installed = true
			item.InstalledTag = info.Name
			anyInstalled = true
			if activeTag != "" && item.InstalledTag == activeTag {
				item.Active = true
			}
		}
		items = append(items, item)
	}

	if *asJSON {
		out := map[string]any{
			"huggingface_repo": models.HFModelRepoURL,
			"installer_url":    models.InstallerScriptURL,
			"ollama_host":      displayHost,
			"ollama_reachable": ollamaErr == "",
			"ollama_error":     ollamaErr,
			"active_model":     activeTag,
			"models":           items,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	fmt.Printf("Nightwatch Round 3 Specialists (Hugging Face: %s)\n\n", models.HFModelRepoURL)
	fmt.Printf("%-9s %-24s %-7s %-8s %-7s %-7s %s\n", "TIER", "OLLAMA TAG", "QUANT", "SIZE", "SCORE", "P50", "STATUS")
	fmt.Printf("%-9s %-24s %-7s %-8s %-7s %-7s %s\n", "---------", "------------------------", "-------", "--------", "-------", "-------", "----------------")
	for _, it := range items {
		status := "not installed"
		if ollamaErr != "" {
			status = "ollama offline"
		} else if it.Active {
			status = "active (" + it.InstalledTag + ")"
		} else if it.Installed {
			status = "installed (" + it.InstalledTag + ")"
		}
		fmt.Printf("%-9s %-24s %-7s %-8s %-7s %4d ms %s\n",
			it.Tier, it.Tag, it.Quant, it.SizeLabel, it.HeldOutScore, it.MedianMS, status)
	}

	fmt.Println()
	if ollamaErr != "" {
		fmt.Printf("Ollama not reachable at %s (%s).\n", displayHost, ollamaErr)
		fmt.Println("Start Ollama ('ollama serve' or open the Ollama app), then install a specialist:")
	} else if !anyInstalled {
		fmt.Println("No specialist model installed yet. Install automatically for your RAM:")
	} else {
		fmt.Println("Add or switch tiers anytime (downloads from Hugging Face with SHA-256 verification):")
	}
	fmt.Printf("  curl -fsSL %s | sh -s -- --model-only\n", models.InstallerScriptURL)
	fmt.Printf("  curl -fsSL %s | sh -s -- --model-only --model balanced\n", models.InstallerScriptURL)
	fmt.Printf("  curl -fsSL %s | sh -s -- --model-only --model all\n", models.InstallerScriptURL)
	return 0
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	simMode := fs.Bool("simulator", false, "Watch built-in randomized station simulator")
	source := fs.String("source", "", "Real log file path to follow (or '-' for stdin)")
	station := fs.String("station", "", "Station identifier (default: bay-sim or bay-04)")
	dryRun := fs.Bool("dry-run", false, "Decide and record, but never act or page")
	modelTag := fs.String("model", "", "Explicit specialist Ollama model tag")
	addr := fs.String("addr", config.DefaultListenAddr, "Local console bind address (loopback only)")
	noUI := fs.Bool("no-ui", false, "Disable embedded local console server")
	interval := fs.Duration("interval", 60*time.Second, "Simulator auto-fault interval (0 = manual console triggers only)")
	fromStart := fs.Bool("from-start", false, "With --source <file>, process existing file contents from start")
	policyFile := fs.String("policy", config.PolicyPath(), "Path to policy.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if !*simMode && *source == "" {
		fmt.Fprintln(os.Stderr, "Specify either --simulator or --source <file|->.")
		return 2
	}
	if *station == "" {
		if *simMode {
			*station = "bay-sim"
		} else {
			*station = config.DefaultStationID
		}
	}

	if _, err := policy.EnsureDefault(*policyFile); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: policy init: %v\n", err)
		return 1
	}
	pol, err := policy.Load(*policyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: invalid policy %s: %v\n", *policyFile, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	predictor, err := resolveOllamaPredictor(ctx, *modelTag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}

	store, err := audit.Open(config.AuditDir())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	defer store.Close()

	vs, verr := vonage.SettingsFromEnv(nil)
	if verr != nil {
		fmt.Fprintf(os.Stderr, "WARN: Vonage config invalid (%v); running offline only.\n", verr)
	}
	var (
		smsSender  vonage.SMSSender
		voiceCall  vonage.VoiceCaller
		verifyCli  vonage.VerifyClient
		oncallDest string
	)
	if vs != nil {
		vc := vonage.NewClient(vs, nil)
		smsSender = vc
		voiceCall = vc
		verifyCli = vc
		oncallDest = vs.OncallNumber
	}
	outbox := vonage.NewOutbox(smsSender, voiceCall, oncallDest, store, nil)
	defer outbox.StopAllTimers()

	eng := engine.New(engine.Options{
		Predictor:      predictor,
		PolicyPath:     *policyFile,
		InitialPolicy:  pol,
		Store:          store,
		Outbox:         outbox,
		VerifyClient:   verifyCli,
		VonageSettings: vs,
		DryRun:         *dryRun,
		OnDecision:     printDecisionLine,
	})

	if !*noUI {
		if _, err := ollama.AssertLoopbackURL("http://" + *addr); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: console --addr must be loopback (%v)\n", err)
			return 2
		}
		srv := server.New(*addr, eng)
		go func() {
			if err := srv.ListenAndServe(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: console server: %v\n", err)
			}
		}()
		fmt.Printf("nightwatch console listening on http://%s (model=%s, station=%s)\n", *addr, predictor.ModelName(), *station)
	}

	// Periodic outbox retry loop for store-and-forward offline recovery.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				outbox.Flush(ctx, false)
			}
		}
	}()

	lineCh := make(chan string, 128)
	winCh := make(chan watcher.Window, 32)
	go watcher.CoalesceLines(ctx, *station, lineCh, winCh, 750*time.Millisecond)

	// Start producer (--simulator or --source).
	if *simMode {
		sim := simulator.New(*station, 0)
		injectCh := make(chan string, 8)
		eng.SetInjector(func(key string) {
			select {
			case injectCh <- key:
			default:
			}
		})

		go func() {
			ambTick := time.NewTicker(3 * time.Second)
			defer ambTick.Stop()

			var faultCh <-chan time.Time
			if *interval > 0 {
				ft := time.NewTicker(*interval)
				defer ft.Stop()
				faultCh = ft.C
			}

			emitBurst := func(key string) {
				var lines []string
				if key == "" || key == "random" {
					_, lines = sim.RandomBurst(time.Now().UTC())
				} else {
					lines = sim.Burst(key, time.Now().UTC())
				}
				for _, l := range lines {
					eng.AppendLogLine(l)
					select {
					case lineCh <- l:
					case <-ctx.Done():
						return
					}
				}
			}

			// Emit a calm initial ambient pair + 1 non-paging AUTO disk cascade so the console shows life immediately.
			for i := 0; i < 2; i++ {
				l := sim.AmbientLine(time.Now().UTC())
				eng.AppendLogLine(l)
				lineCh <- l
			}
			time.AfterFunc(1200*time.Millisecond, func() {
				select {
				case injectCh <- "disk_cascade":
				default:
				}
			})

			for {
				select {
				case <-ctx.Done():
					return
				case <-ambTick.C:
					l := sim.AmbientLine(time.Now().UTC())
					eng.AppendLogLine(l)
					select {
					case lineCh <- l:
					case <-ctx.Done():
						return
					}
				case <-faultCh:
					if !eng.SimulatorPaused() {
						emitBurst("random")
					}
				case key := <-injectCh:
					emitBurst(key)
				}
			}
		}()
	} else {
		go func() {
			rawCh := make(chan string, 128)
			go func() {
				for l := range rawCh {
					eng.AppendLogLine(l)
					select {
					case lineCh <- l:
					case <-ctx.Done():
						return
					}
				}
				close(lineCh)
			}()
			var srcErr error
			if *source == "-" {
				srcErr = watcher.ReadStream(ctx, os.Stdin, rawCh)
			} else {
				srcErr = watcher.TailFile(ctx, *source, *fromStart, rawCh)
			}
			close(rawCh)
			if srcErr != nil && !errors.Is(srcErr, context.Canceled) {
				fmt.Fprintf(os.Stderr, "ERROR: log source %s: %v\n", *source, srcErr)
				stop()
			}
		}()
	}

	for {
		select {
		case <-ctx.Done():
			return 0
		case win, ok := <-winCh:
			if !ok {
				return 0
			}
			fmt.Printf("%s burst  %-8s  %d lines, root at line %d\n",
				time.Now().UTC().Format("15:04:05"), win.Station, len(win.Lines), win.RootIndex+1)
			if _, err := eng.ProcessWindow(ctx, win.Station, win.Lines, win.RootIndex); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: triage failed: %v\n", err)
			}
		}
	}
}

func printDecisionLine(d engine.LiveDecision) {
	r := d.Record
	laneTag := string(r.Lane)
	suffix := ""
	switch r.Lane {
	case models.LaneAsk:
		suffix = "  held (ref " + vonage.IncidentRef(r.IncidentID) + ")"
	case models.LaneNever:
		laneTag = "BLOCK"
		suffix = "  escalated (ref " + vonage.IncidentRef(r.IncidentID) + ")"
	case models.LaneAuto:
		// escalate and ignore pass policy as AUTO, but "AUTO escalate(...)" reads
		// like a fix was applied. Name what actually happened.
		switch r.Tool {
		case models.ToolEscalate:
			laneTag = "ESCALATE"
		case models.ToolIgnore:
			laneTag = "IGNORE"
		}
	}
	if r.ExecutionStatus == models.ExecDryRun {
		suffix += "  [dry-run]"
	}
	callStr := formatToolCall(r.ProposedTool, r.ProposedArgs)
	if r.Lane == models.LaneAuto {
		callStr = formatToolCall(r.Tool, r.EffectiveArgs)
	}
	fmt.Printf("%s %-8s  %-44s %5.0f ms%s\n",
		time.Now().UTC().Format("15:04:05"), laneTag, callStr, r.LatencyMS, suffix)
}

func formatToolCall(tool models.ToolName, args map[string]any) string {
	if len(args) == 0 {
		return fmt.Sprintf("%s()", tool)
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, fmt.Sprint(args[k])))
	}
	return fmt.Sprintf("%s(%s)", tool, strings.Join(parts, ", "))
}

func cmdTriage(args []string) int {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	modelTag := fs.String("model", "", "Specific specialist Ollama model tag")
	asJSON := fs.Bool("json", false, "Emit redacted JSON result")
	policyFile := fs.String("policy", config.PolicyPath(), "Path to policy.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var rawBytes []byte
	var err error
	if fs.NArg() > 0 && fs.Arg(0) != "-" {
		rawBytes, err = os.ReadFile(fs.Arg(0))
	} else {
		rawBytes, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: read log window: %v\n", err)
		return 1
	}
	logWindow := strings.TrimSpace(string(rawBytes))
	if len(logWindow) < 5 {
		fmt.Fprintln(os.Stderr, "ERROR: provide a log file path or pipe log text on stdin.")
		return 2
	}

	_, _ = policy.EnsureDefault(*policyFile)
	pol, err := policy.Load(*policyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: policy: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	predictor, err := resolveOllamaPredictor(ctx, *modelTag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}

	pred, perr := predictor.Predict(ctx, logWindow)
	var val models.ValidationOutcome
	if perr != nil {
		val = models.ValidationOutcome{
			ToolCall:        guardrails.MakeGuardrailEscalation(perr.Error(), "ollama"),
			IsValid:         false,
			InvalidReason:   perr.Error(),
			FallbackApplied: true,
		}
	} else {
		val = guardrails.ValidateRawOutput(pred.Calls, pred.Content, logWindow)
	}
	dec := pol.Evaluate(val.ToolCall)
	if !val.IsValid {
		dec.Lane = models.LaneNever
	}
	logRed := redaction.RedactText(logWindow)
	safeArgs := redaction.RedactMap(dec.EffectiveCall.Arguments, logRed.Counts)

	if *asJSON {
		out := map[string]any{
			"model":      predictor.ModelName(),
			"latency_ms": pred.LatencyMS,
			"is_valid":   val.IsValid,
			"tool":       dec.EffectiveCall.Name,
			"arguments":  safeArgs,
			"lane":       dec.Lane,
			"reason":     dec.Reason,
			"pii_counts": logRed.Counts,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	fmt.Printf("model:   %s (%.0f ms)\n", predictor.ModelName(), pred.LatencyMS)
	fmt.Printf("lane:    %s (%s)\n", dec.Lane, dec.Reason)
	fmt.Printf("action:  %s\n", formatToolCall(dec.EffectiveCall.Name, safeArgs))
	if !val.IsValid {
		fmt.Printf("guard:   fallback escalation (%s)\n", redaction.RedactText(val.InvalidReason).Text)
	}
	return 0
}

func cmdPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: nightwatch policy <check|test> [options]")
		return 2
	}
	switch args[0] {
	case "check":
		fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
		polPath := fs.String("policy", config.PolicyPath(), "Path to policy.yaml")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		_, _ = policy.EnsureDefault(*polPath)
		cfg, err := policy.Load(*polPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "err  %s: %v\n", *polPath, err)
			return 1
		}
		tools, protSvc, _ := cfg.SummaryStats()
		fmt.Printf("ok  %s valid · %d tools · %d protected services\n", filepath.Base(*polPath), tools, protSvc)
		return 0

	case "test":
		fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
		polPath := fs.String("policy", config.PolicyPath(), "Path to policy.yaml")
		sinceStr := fs.String("since", "24h", "Lookback duration (e.g. 24h, 7d)")
		daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL fallback")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		_, _ = policy.EnsureDefault(*polPath)
		cfg, err := policy.Load(*polPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		since := server.ParseHumanDuration(*sinceStr, 24*time.Hour)
		rows, err := fetchReplayRows(since, *daemonURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		rep := engine.ReplayPolicy(cfg, rows)
		fmt.Printf("%d incidents replayed · %d would change lane · %d protected targets touched\n",
			rep.Total, rep.Changed, rep.ProtectedTouched)
		for _, ch := range rep.Changes {
			fmt.Printf("  %s  %-18s  %s -> %s  (%s)\n", ch.IncidentID, ch.Tool, ch.OldLane, ch.NewLane, ch.Reason)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "Unknown policy subcommand %q (expected check or test)\n", args[0])
		return 2
	}
}

func cmdPage(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: nightwatch page <doctor|preview|outbox|flush|ack> [options]")
		return 2
	}
	switch args[0] {
	case "doctor":
		fs := flag.NewFlagSet("page doctor", flag.ContinueOnError)
		online := fs.Bool("online", false, "Verify credentials online via free /account/get-balance")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		vs, err := vonage.SettingsFromEnv(nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "err  %v\n", err)
			return 1
		}
		if vs == nil {
			fmt.Println("off  paging disabled (set VONAGE_API_KEY, VONAGE_API_SECRET, NIGHTWATCH_ONCALL_NUMBER)")
			return 0
		}
		fmt.Printf("ok   destination  %s\n", vs.MaskedNumber())
		fmt.Printf("ok   sms_from     %s (brand=%s)\n", vs.SMSFrom, vs.Brand)
		if vs.HasVoiceAPI() {
			fmt.Printf("ok   voice        Voice API TTS enabled (app=%s)\n", vs.ApplicationID)
		} else {
			fmt.Println("ok   voice        Verify v2 voice fallback (set VONAGE_APPLICATION_ID/VONAGE_PRIVATE_KEY/VONAGE_VOICE_FROM for Voice API TTS)")
		}
		if *online {
			cli := vonage.NewClient(vs, nil)
			bal, berr := cli.FetchBalance(context.Background())
			if berr != nil {
				fmt.Fprintf(os.Stderr, "err  online       %v\n", berr)
				return 1
			}
			fmt.Printf("ok   online       connected (balance EUR %.2f)\n", bal.Value)
		}
		return 0

	case "preview":
		fs := flag.NewFlagSet("page preview", flag.ContinueOnError)
		st := fs.String("station", config.DefaultStationID, "Station name")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		for _, p := range vonage.PreviewTemplates(*st) {
			fmt.Printf("%-22s (%3d/160 chars, 0B logs)\n  %s\n", p.Kind, len(p.Text), p.Text)
		}
		return 0

	case "outbox":
		fs := flag.NewFlagSet("page outbox", flag.ContinueOnError)
		daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL fallback")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		snap, err := fetchOutbox(*daemonURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		fmt.Printf("outbox: queued=%d sent=%d unconfirmed=%d failed=%d suppressed=%d deferred=%d\n",
			snap.Queued, snap.Sent, snap.Unconfirmed, snap.Failed, snap.Suppressed, snap.Deferred)
		for _, m := range snap.Messages {
			fmt.Printf("  %-12s %-5s %-11s ref=%s  %s\n",
				m.MessageID, m.Channel, m.Status, vonage.IncidentRef(m.IncidentID), m.Text)
		}
		return 0

	case "flush":
		fs := flag.NewFlagSet("page flush", flag.ContinueOnError)
		daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL fallback")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if proxy, perr := server.NewProxyClient(*daemonURL); perr == nil {
			if sent, err := proxy.FlushOutbox(context.Background()); err == nil {
				fmt.Printf("ok  flushed %d queued page(s) via running daemon\n", sent)
				return 0
			}
		}
		vs, err := vonage.SettingsFromEnv(nil)
		if err != nil || vs == nil {
			fmt.Println("off  Vonage not configured; nothing flushed")
			return 0
		}
		store, err := audit.Open(config.AuditDir())
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		defer store.Close()
		cli := vonage.NewClient(vs, nil)
		ob := vonage.NewOutbox(cli, cli, vs.OncallNumber, store, nil)
		defer ob.StopAllTimers()
		sent := ob.Flush(context.Background(), true)
		fmt.Printf("ok  flushed %d queued page(s)\n", sent)
		return 0

	case "ack":
		fs := flag.NewFlagSet("page ack", flag.ContinueOnError)
		daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "Usage: nightwatch page ack <ref>")
			return 2
		}
		ref := fs.Arg(0)
		proxy, err := server.NewProxyClient(*daemonURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		incID, err := proxy.AckAlert(context.Background(), ref)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			return 1
		}
		fmt.Printf("ok  acknowledged %s (ref %s); voice escalation cancelled\n", incID, vonage.IncidentRef(incID))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "Unknown page subcommand %q\n", args[0])
		return 2
	}
}

func cmdQuery(args []string) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output JSON rows")
	daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL fallback")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, `Usage: nightwatch query "<SELECT ...>"`)
		return 2
	}
	sql := strings.Join(fs.Args(), " ")

	rows, elapsed, err := runReadOnlySQL(sql, *daemonURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rows)
		return 0
	}
	printTable(rows, elapsed)
	return 0
}

func cmdAudit(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "Usage: nightwatch audit verify")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL fallback")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	rep, err := fetchChainReport(*daemonURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	if rep.OK {
		since := ""
		if rep.FirstDate != "" {
			since = " since " + rep.FirstDate
		}
		fmt.Printf("ok  %d of %d records · chain intact%s\n", rep.Verified, rep.Total, since)
		return 0
	}
	fmt.Fprintf(os.Stderr, "FAIL  %d of %d verified · broken at #%d (%s): %s\n",
		rep.Verified, rep.Total, rep.FirstBrokenAt, rep.FirstBrokenID, rep.Reason)
	return 1
}

func cmdReport(args []string) int {
	if len(args) == 0 || args[0] != "export" {
		fmt.Fprintln(os.Stderr, "Usage: nightwatch report export --since 30d --out ./nightwatch-report.csv")
		return 2
	}
	fs := flag.NewFlagSet("report export", flag.ContinueOnError)
	sinceStr := fs.String("since", "30d", "Lookback period (e.g. 24h, 7d, 30d)")
	outPath := fs.String("out", "./nightwatch-report.csv", "Output CSV file path")
	format := fs.String("format", "csv", "Export format (csv)")
	daemonURL := fs.String("daemon", "http://"+config.DefaultListenAddr, "Loopback daemon URL fallback")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if !strings.EqualFold(strings.TrimSpace(*format), "csv") {
		fmt.Fprintf(os.Stderr, "ERROR: unsupported format %q (supported: csv)\n", *format)
		return 2
	}
	since := server.ParseHumanDuration(*sinceStr, 30*24*time.Hour)
	data, err := fetchCSVExport(since, *daemonURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*outPath, data, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	nRows := 0
	if len(lines) > 1 {
		nRows = len(lines) - 1
	}
	fmt.Printf("ok  exported %d redacted record(s) to %s (CSV, 0B raw logs)\n", nRows, *outPath)
	return 0
}

func resolveOllamaPredictor(ctx context.Context, modelOverride string) (*ollama.Client, error) {
	cli, err := ollama.NewClient(config.OllamaHost(), "")
	if err != nil {
		return nil, err
	}
	catalog, err := cli.ListModels(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot reach local Ollama at %s: %w", cli.BaseURL(), err)
	}
	if modelOverride != "" {
		if info, ok := ollama.MatchTag(catalog, modelOverride); ok {
			return cli.WithModel(info.Name), nil
		}
		if tier, ok := models.TierForTag(modelOverride); ok {
			return nil, fmt.Errorf("model %q not installed in local Ollama (install: curl -fsSL %s | sh -s -- --model-only --model %s)", modelOverride, models.InstallerScriptURL, tier.Tier)
		}
		return nil, fmt.Errorf("model %q not installed in local Ollama (run 'nightwatch models' to see available tiers)", modelOverride)
	}
	info, ok := ollama.PickSpecialist(catalog)
	if !ok {
		return nil, fmt.Errorf("no Nightwatch specialist model found in local Ollama (install: curl -fsSL %s | sh -s -- --model-only ; weights: %s)", models.InstallerScriptURL, models.HFModelRepoURL)
	}
	return cli.WithModel(info.Name), nil
}

func runReadOnlySQL(sql, daemonURL string) ([]map[string]any, float64, error) {
	if proxy, perr := server.NewProxyClient(daemonURL); perr == nil {
		if rows, elapsed, err := proxy.Query(context.Background(), sql); err == nil {
			return rows, elapsed, nil
		} else if !isConnRefused(err) {
			return nil, elapsed, err
		}
	}
	store, err := audit.Open(config.AuditDir())
	if err != nil {
		return nil, 0, err
	}
	defer store.Close()
	return store.ReadOnlyQuery(sql)
}

func fetchChainReport(daemonURL string) (audit.ChainReport, error) {
	if proxy, perr := server.NewProxyClient(daemonURL); perr == nil {
		if rep, err := proxy.VerifyChain(context.Background()); err == nil {
			return rep, nil
		}
	}
	store, err := audit.Open(config.AuditDir())
	if err != nil {
		return audit.ChainReport{}, err
	}
	defer store.Close()
	return store.VerifyChain()
}

func fetchReplayRows(since time.Duration, daemonURL string) ([]audit.ReplayRow, error) {
	if proxy, perr := server.NewProxyClient(daemonURL); perr == nil {
		if rows, err := proxy.ReplayRows(context.Background(), since); err == nil {
			return rows, nil
		}
	}
	store, err := audit.Open(config.AuditDir())
	if err != nil {
		return nil, err
	}
	defer store.Close()
	return store.ListForReplay(since)
}

func fetchCSVExport(since time.Duration, daemonURL string) ([]byte, error) {
	if proxy, perr := server.NewProxyClient(daemonURL); perr == nil {
		if data, err := proxy.ExportCSV(context.Background(), since); err == nil {
			return data, nil
		}
	}
	store, err := audit.Open(config.AuditDir())
	if err != nil {
		return nil, err
	}
	defer store.Close()
	return store.ExportCSV(since)
}

func fetchOutbox(daemonURL string) (vonage.OutboxSnapshot, error) {
	if proxy, perr := server.NewProxyClient(daemonURL); perr == nil {
		if snap, err := proxy.Outbox(context.Background()); err == nil {
			return snap, nil
		}
	}
	store, err := audit.Open(config.AuditDir())
	if err != nil {
		return vonage.OutboxSnapshot{}, err
	}
	defer store.Close()
	ob := vonage.NewOutbox(nil, nil, "", store, nil)
	defer ob.StopAllTimers()
	return ob.Snapshot(25), nil
}

func isConnRefused(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "connection refused") ||
		strings.Contains(low, "operation not permitted") ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "timeout")
}

func printTable(rows []map[string]any, elapsedMS float64) {
	if len(rows) == 0 {
		fmt.Printf("(0 rows, %.1f ms)\n", elapsedMS)
		return
	}
	cols := make([]string, 0, len(rows[0]))
	for k := range rows[0] {
		cols = append(cols, k)
	}
	sort.Strings(cols)

	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = len(c)
	}
	grid := make([][]string, len(rows))
	for rIdx, row := range rows {
		vals := make([]string, len(cols))
		for cIdx, c := range cols {
			s := formatCell(row[c])
			vals[cIdx] = s
			if len(s) > widths[cIdx] {
				widths[cIdx] = len(s)
			}
		}
		grid[rIdx] = vals
	}

	fmtRow := func(vals []string) string {
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = fmt.Sprintf("%-*s", widths[i], v)
		}
		return strings.Join(parts, " | ")
	}
	sep := make([]string, len(cols))
	for i, w := range widths {
		sep[i] = strings.Repeat("-", w)
	}

	fmt.Println(fmtRow(cols))
	fmt.Println(strings.Join(sep, "-+-"))
	for _, r := range grid {
		fmt.Println(fmtRow(r))
	}
	fmt.Printf("(%d row(s), %.1f ms)\n", len(rows), elapsedMS)
}

func formatCell(v any) string {
	if v == nil {
		return ""
	}
	switch tv := v.(type) {
	case map[string]any:
		b, _ := json.Marshal(tv)
		return string(b)
	default:
		return fmt.Sprint(tv)
	}
}

func formatBytes(b int64) string {
	const gb = 1024 * 1024 * 1024
	const mb = 1024 * 1024
	if b >= gb {
		return fmt.Sprintf("%.2f GB", float64(b)/gb)
	}
	return fmt.Sprintf("%.0f MB", float64(b)/mb)
}
