// Command driftctl runs policy-as-code drift detection across environments.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Checkmarx/kics/v2/pkg/drift"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "driftctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return fmt.Errorf("a subcommand is required")
	}
	switch args[0] {
	case "scan":
		return scanCommand(args[1:])
	case "monitor":
		return monitorCommand(args[1:])
	case "version":
		fmt.Println("driftctl 0.1.0")
		return nil
	default:
		usage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func scanCommand(args []string) error {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	baselinePath := flags.String("baseline", "", "path to baseline bundle JSON")
	targetPath := flags.String("target", "", "path to target environment bundle JSON")
	allowedEnvs := flags.String("allow-exemptions", "test,staging,dev",
		"comma-separated environments permitted to hold exemptions")
	output := flags.String("out", "", "optional path to write the JSON report")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *baselinePath == "" || *targetPath == "" {
		return fmt.Errorf("both -baseline and -target are required")
	}

	baseline, err := drift.LoadBundle(*baselinePath)
	if err != nil {
		return err
	}
	target, err := drift.LoadBundle(*targetPath)
	if err != nil {
		return err
	}

	detector := drift.NewDetector(drift.Config{
		BaselineEnvironment:     baseline.Environment,
		ExemptionAllowedEnvs:    parseEnvs(*allowedEnvs),
		DefaultIgnoreKeys:       []string{"metadata.updated_at", "metadata.updated_by"},
		ExpiredExemptionIsDrift: true,
	})
	report, err := detector.Compare(baseline, target)
	if err != nil {
		return err
	}

	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if *output != "" {
		if err := os.WriteFile(*output, encoded, 0o600); err != nil {
			return err
		}
	}
	fmt.Println(string(encoded))

	if len(report.Findings) > 0 {
		os.Exit(2)
	}
	return nil
}

func monitorCommand(args []string) error {
	flags := flag.NewFlagSet("monitor", flag.ContinueOnError)
	bundleDir := flags.String("bundles", "", "directory containing <env>.json bundle files")
	baselineEnv := flags.String("baseline-env", "prod", "baseline environment name")
	stateDir := flags.String("state", ".drift-state", "directory for snapshots and ledger")
	interval := flags.Duration("interval", time.Minute, "safety-net scan interval (must be < 5m)")
	allowedEnvs := flags.String("allow-exemptions", "test,staging,dev",
		"comma-separated environments permitted to hold exemptions")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *bundleDir == "" {
		return fmt.Errorf("-bundles is required")
	}
	if *interval >= drift.MaxDetectionLatency {
		return fmt.Errorf("interval %s must be below %s", *interval, drift.MaxDetectionLatency)
	}

	entries, err := os.ReadDir(*bundleDir)
	if err != nil {
		return err
	}
	var targets []drift.Source
	var baseline drift.Source
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		environment := entry.Name()[:len(entry.Name())-len(".json")]
		source := drift.NewFileSource(environment, filepath.Join(*bundleDir, entry.Name()), nil)
		if environment == *baselineEnv {
			baseline = source
			continue
		}
		targets = append(targets, source)
	}
	if baseline == nil {
		return fmt.Errorf("baseline bundle for %q not found in %s", *baselineEnv, *bundleDir)
	}

	store, err := drift.NewFileStore(filepath.Join(*stateDir, "snapshots"), 16)
	if err != nil {
		return err
	}
	ledger, err := drift.OpenLedger(filepath.Join(*stateDir, "audit-ledger.jsonl"))
	if err != nil {
		return err
	}
	detector := drift.NewDetector(drift.Config{
		BaselineEnvironment:     *baselineEnv,
		ExemptionAllowedEnvs:    parseEnvs(*allowedEnvs),
		DefaultIgnoreKeys:       []string{"metadata.updated_at", "metadata.updated_by"},
		ExpiredExemptionIsDrift: true,
	})

	monitor := drift.NewMonitor(drift.MonitorConfig{
		Interval: *interval,
		Debounce: 250 * time.Millisecond,
		Baseline: baseline,
		Targets:  targets,
		Budget:   drift.NewBudget(0),
	}, detector, store, ledger)
	watchdog := drift.NewWatchdog(monitor, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchdog.Run(ctx)

	if err := monitor.Run(ctx); err != nil && err != context.Canceled {
		return err
	}
	return nil
}

func parseEnvs(csv string) map[string]bool {
	result := make(map[string]bool)
	start := 0
	for index, char := range csv {
		if char == ',' {
			if env := csv[start:index]; env != "" {
				result[env] = true
			}
			start = index + 1
		}
	}
	if env := csv[start:]; env != "" {
		result[env] = true
	}
	return result
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: driftctl <scan|monitor|version> [flags]")
}
