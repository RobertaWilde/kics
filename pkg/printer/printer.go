package printer

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/Checkmarx/kics/v2/pkg/utils"

	consoleFlags "github.com/Checkmarx/kics/v2/internal/console/flags"
	"github.com/Checkmarx/kics/v2/pkg/model"
	"github.com/gookit/color"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/pflag"
)

const (
	charsLimitPerLine = 255
	common            = "common"
	spacesInTab       = 4
)

var (
	optionsMap = map[string]func(opt interface{}, changed bool) error{
		consoleFlags.CIFlag: func(opt interface{}, changed bool) error {
			return nil
		},
		consoleFlags.LogFileFlag:  LogFile,
		consoleFlags.LogLevelFlag: LogLevel,
		consoleFlags.LogPathFlag:  LogPath,
		consoleFlags.SilentFlag: func(opt interface{}, changed bool) error {
			return nil
		},
		consoleFlags.VerboseFlag: Verbose,
		consoleFlags.LogFormatFlag: func(opt interface{}, changed bool) error {
			return nil
		},
		consoleFlags.NoColorFlag: NoColor,
	}

	optionsOrderMap = map[int]string{
		1: consoleFlags.CIFlag,
		2: consoleFlags.LogFileFlag,
		3: consoleFlags.LogLevelFlag,
		4: consoleFlags.LogPathFlag,
		5: consoleFlags.SilentFlag,
		6: consoleFlags.VerboseFlag,
		7: consoleFlags.LogFormatFlag,
		8: consoleFlags.NoColorFlag,
	}

	consoleLogger = zerolog.ConsoleWriter{Out: io.Discard}
	fileLogger    = zerolog.ConsoleWriter{Out: io.Discard}

	outFileLogger    interface{}
	outConsoleLogger = io.Discard

	loggerFile  interface{}
	initialized bool
)

// Printer wil print console output with colors
// Medium is for medium sevevity results
// High is for high sevevity results
// Low is for low sevevity results
// Info is for info sevevity results
// Success is for successful prints
// Line is the color to print the line with the vulnerability
// minVersion is a bool that if true will print the results output in a minimum version
type Printer struct {
	Critical            color.RGBColor
	Medium              color.RGBColor
	High                color.RGBColor
	Low                 color.RGBColor
	Info                color.RGBColor
	Success             color.RGBColor
	Line                color.RGBColor
	VersionMessage      color.RGBColor
	ContributionMessage color.RGBColor
	minimal             bool
}

// WordWrap Wraps text at the specified number of words
func WordWrap(s, indentation string, limit int) string {
	if strings.TrimSpace(s) == "" {
		return s
	}

	wordSlice := strings.Fields(s)
	var result string

	for len(wordSlice) >= 1 {
		result = result + indentation + strings.Join(wordSlice[:limit], " ") + "\r\n"

		wordSlice = wordSlice[limit:]
		if len(wordSlice) < limit {
			limit = len(wordSlice)
		}
	}
	return result
}

// PrintResult prints on output the summary results
func PrintResult(summary *model.Summary, printer *Printer, usingCustomQueries bool) error {
	log.Debug().Msg("helpers.PrintResult()")
	fmt.Print("\n\n")
	for index := range summary.Queries {
		idx := len(summary.Queries) - index - 1
		query := summary.Queries[idx]
		if query.Severity == model.SeverityTrace {
			continue
		}
		printQuery(query, summary, printer, usingCustomQueries)
	}

	printLowConfidence(summary, printer)

	if !consoleFlags.GetBoolFlag(consoleFlags.VerboseFlag) {
		fmt.Print("\nResults Summary:\n")
		printFMTSeverityCounter(model.SeverityCritical, summary.SeverityCounters[model.SeverityCritical], printer.Critical)
		printFMTSeverityCounter(model.SeverityHigh, summary.SeverityCounters[model.SeverityHigh], printer.High)
		printFMTSeverityCounter(model.SeverityMedium, summary.SeverityCounters[model.SeverityMedium], printer.Medium)
		printFMTSeverityCounter(model.SeverityLow, summary.SeverityCounters[model.SeverityLow], printer.Low)
		printFMTSeverityCounter(model.SeverityInfo, summary.SeverityCounters[model.SeverityInfo], printer.Info)
		fmt.Printf("TOTAL: %d\n\n", summary.TotalCounter)
		if confidenceAnnotated(summary) {
			printConfidenceCounters(summary)
		}
	}
	log.Info().Msg("--- Parsing Summary ---")
	log.Info().Msgf("Scanned Files: %d", summary.ScannedFiles)
	log.Info().Msgf("Parsed Files: %d", summary.ParsedFiles)
	log.Info().Msgf("Scanned Lines: %d", summary.ScannedFilesLines)
	log.Info().Msgf("Parsed Lines: %d", summary.ParsedFilesLines)
	log.Info().Msgf("Ignored Lines: %d", summary.IgnoredFilesLines)
	log.Info().Msgf("Queries loaded: %d", summary.TotalQueries)
	log.Info().Msgf("Queries failed to execute: %d\n", summary.FailedToExecuteQueries)

	printSeverityCounter(summary)

	if len(summary.Queries) != 0 {
		if err := prettyPrintResultsTable(summary); err != nil {
			return err
		}
	}
	if confidenceAnnotated(summary) && len(summary.ConfidenceTable.Entries) > 0 {
		if err := printConfidenceTable(summary); err != nil {
			return err
		}
	}

	log.Info().Msg("Inspector stopped")

	return nil
}

func printQuery(query model.QueryResult, summary *model.Summary,
	printer *Printer, usingCustomQueries bool) {
	visibleFiles := countConfidentFiles(query.Files)
	if visibleFiles == 0 {
		// Every result of this query was isolated as low confidence; it is
		// rendered in the dedicated low confidence section instead.
		return
	}

	fmt.Printf(
		"%s, Severity: %s, Results: %d\n",
		printer.PrintBySev(query.QueryName, string(query.Severity)),
		printer.PrintBySev(string(query.Severity), string(query.Severity)),
		visibleFiles,
	)
	if confidenceAnnotated(summary) {
		fmt.Printf("Confidence: %s (score %d)\n", query.ConfidenceTier, query.ConfidenceScore)
	}

	if query.Experimental {
		fmt.Println("Note: this is an experimental query")
	}

	if !printer.minimal {
		printQueryDetails(query, printer, usingCustomQueries)
	}
	printFiles(&query, printer, true)
}

func printQueryDetails(query model.QueryResult, printer *Printer, usingCustomQueries bool) {
	if query.CISDescriptionID != "" {
		fmt.Printf("%s %s\n", printer.Bold("Description ID:"), query.CISDescriptionIDFormatted)
		fmt.Printf("%s %s\n", printer.Bold("Title:"), query.CISDescriptionTitle)
		fmt.Printf("%s %s\n", printer.Bold("Description:"), query.CISDescriptionTextFormatted)
	} else {
		fmt.Printf("%s %s\n", printer.Bold("Description:"), query.Description)
	}
	fmt.Printf("%s %s\n", printer.Bold("Platform:"), query.Platform)

	if query.CWE != "" {
		fmt.Printf("%s %s\n", printer.Bold("CWE:"), query.CWE)
	}

	if query.RiskScore != "" {
		fmt.Printf("%s %s\n", printer.Bold("Risk Score:"), query.RiskScore)
	}

	// checks if should print queries URL DOCS based on the use of custom queries and invalid ids
	if !usingCustomQueries && validQueryID(query.QueryID) {
		queryURLId := query.QueryID
		queryURLPlatform := strings.ToLower(query.Platform)

		if queryURLPlatform == common && strings.Contains(strings.ToLower(query.QueryName), "passwords and secrets") {
			queryURLId = "a88baa34-e2ad-44ea-ad6f-8cac87bc7c71"
		}

		fmt.Printf("%s %s\n\n",
			printer.Bold("Learn more about this vulnerability:"),
			fmt.Sprintf("https://docs.kics.io/latest/queries/%s-queries/%s%s",
				queryURLPlatform,
				normalizeURLCloudProvider(query.CloudProvider),
				queryURLId))
	}
}

func printFMTSeverityCounter(severity string, counter int, printColor color.RGBColor) {
	fmt.Printf("%s: %d\n", printColor.Sprint(severity), counter)
}

func printSeverityCounter(summary *model.Summary) {
	log.Info().Msg("--- Results Summary ---")
	severities := []model.Severity{
		model.SeverityCritical,
		model.SeverityHigh,
		model.SeverityMedium,
		model.SeverityLow,
		model.SeverityInfo,
	}
	for idx := range severities {
		log.Info().Msgf("%s: %d", severities[idx], summary.SeverityCounters[severities[idx]])
	}
	log.Info().Msgf("TOTAL: %d\n", summary.TotalCounter)
}

// Prints the formated Queries summary table
func prettyPrintResultsTable(summary *model.Summary) error {
	var buf bytes.Buffer
	writer := tabwriter.NewWriter(&buf, 0, 0, spacesInTab, ' ', tabwriter.TabIndent)

	header := "--- Queries Summary ---\nPlatform\tQuery Name\tSeverity\tCWE\tResults"
	if confidenceAnnotated(summary) {
		header += "\tConfidence"
	}
	header += "\n"
	if _, err := writer.Write([]byte(header)); err != nil {
		return err
	}
	for idx := range summary.Queries {
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%d",
			summary.Queries[idx].Platform,
			summary.Queries[idx].QueryName,
			string(summary.Queries[idx].Severity),
			summary.Queries[idx].CWE,
			len(summary.Queries[idx].Files)); err != nil {
			return err
		}
		if confidenceAnnotated(summary) {
			if _, err := fmt.Fprintf(writer, "\t%s (%d)",
				summary.Queries[idx].ConfidenceTier,
				summary.Queries[idx].ConfidenceScore); err != nil {
				return err
			}
		}
		if _, err := writer.Write([]byte("\n")); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	log.Info().Msg(buf.String())
	return nil
}

func printFiles(query *model.QueryResult, printer *Printer, confidentOnly bool) {
	displayed := 0
	for fileIdx := range query.Files {
		if confidentOnly && isLowConfidence(query.Files[fileIdx].ConfidenceTier) {
			continue
		}
		displayed++
		label := fmt.Sprintf("[%d]:", displayed)
		fmt.Printf("\t%s %s:%s\n", printer.PrintBySev(label, string(query.Severity)),
			query.Files[fileIdx].FileName, printer.Success.Sprint(query.Files[fileIdx].Line))
		if query.Files[fileIdx].ConfidenceTier != "" {
			fmt.Printf("\tConfidence: %s (score %d, evidence %d, %s)\n",
				query.Files[fileIdx].ConfidenceTier,
				query.Files[fileIdx].ConfidenceScore,
				query.Files[fileIdx].EvidenceCount,
				query.Files[fileIdx].ConfidenceReach)
			if query.Files[fileIdx].Contradiction {
				fmt.Println("\tWarning: contradictory evidence detected")
			}
		}
		if !printer.minimal {
			fmt.Println()
			for _, line := range *query.Files[fileIdx].VulnLines {
				if len(line.Line) > charsLimitPerLine {
					line.Line = line.Line[:charsLimitPerLine]
				}
				if line.Position == query.Files[fileIdx].Line {
					printer.Line.Printf("\t\t%03d: %s\n", line.Position, line.Line)
				} else {
					fmt.Printf("\t\t%03d: %s\n", line.Position, line.Line)
				}
			}
			fmt.Print("\n\n")
		}
	}
}

func countConfidentFiles(files []model.VulnerableFile) int {
	count := 0
	for i := range files {
		if !isLowConfidence(files[i].ConfidenceTier) {
			count++
		}
	}
	return count
}

func isLowConfidence(tier model.ConfidenceTier) bool {
	// An empty tier means the summary was built without the confidence step
	// (e.g. unit test fixtures): keep the legacy behaviour and show everything.
	return tier == model.ConfidenceTierLow || tier == model.ConfidenceTierNone
}

func confidenceAnnotated(summary *model.Summary) bool {
	return len(summary.ConfidenceTable.Entries) > 0
}

func printLowConfidence(summary *model.Summary, printer *Printer) {
	if !confidenceAnnotated(summary) || len(summary.LowConfidenceQueries) == 0 {
		return
	}
	fmt.Print("\n--- Low Confidence Results (isolated) ---\n")
	for idx := range summary.LowConfidenceQueries {
		query := summary.LowConfidenceQueries[idx]
		fmt.Printf("%s, Severity: %s, Isolated Results: %d, Confidence: %s\n",
			query.QueryName,
			printer.PrintBySev(string(query.Severity), string(query.Severity)),
			len(query.Files),
			query.ConfidenceTier)
		printFiles(&query, printer, false)
	}
}

func printConfidenceCounters(summary *model.Summary) {
	counters := summary.ConfidenceCounters
	fmt.Print("\nConfidence Summary:\n")
	fmt.Printf("HIGH: %d\nMEDIUM: %d\nLOW: %d\nNONE: %d\nISOLATED (LOW+NONE): %d\n\n",
		counters.High, counters.Medium, counters.Low, counters.None, counters.LowConfidence)
}

// printConfidenceTable renders the query - evidence - confidence - tier table
// directly in the console output, ordered by confidence, and mirrors the same
// table to the structured logs.
func printConfidenceTable(summary *model.Summary) error {
	var buf bytes.Buffer
	writer := tabwriter.NewWriter(&buf, 0, 0, spacesInTab, ' ', tabwriter.TabIndent)

	if _, err := writer.Write([]byte("--- Query-Evidence-Confidence-Tier Table ---\n" +
		"Query ID\tQuery Name\tFile:Line\tEvidence Count\tReachability\tContradiction\tResource Repeats\tScore\tTier\n" +
		" \t \t \t \t \t \t \t \t \n")); err != nil {
		return err
	}
	for idx := range summary.ConfidenceTable.Entries {
		entry := summary.ConfidenceTable.Entries[idx]
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s:%d\t%d\t%s\t%t\t%d\t%d\t%s\n",
			entry.QueryID,
			entry.QueryName,
			entry.FileName,
			entry.Line,
			entry.EvidenceCount,
			entry.Reachability,
			entry.Contradiction,
			entry.ResourceRepeats,
			entry.ConfidenceScore,
			entry.ConfidenceTier); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	fmt.Print(buf.String())
	log.Info().Msg(buf.String())
	return nil
}

// SetupPrinter - configures stdout and log options with given FlagSet
func SetupPrinter(flags *pflag.FlagSet) error {
	err := validateFlags()
	if err != nil {
		return err
	}

	keys := make([]int, 0, len(optionsOrderMap))
	for k := range optionsOrderMap {
		keys = append(keys, k)
	}

	sort.Ints(keys)

	for _, key := range keys {
		f := flags.Lookup(optionsOrderMap[key])
		switch f.Value.Type() {
		case "string":
			value := f.Value.String()
			err = optionsMap[optionsOrderMap[key]](value, f.Changed)
			if err != nil {
				return err
			}
		case "bool":
			value, errBool := strconv.ParseBool(f.Value.String())
			if errBool != nil {
				return err
			}
			err = optionsMap[optionsOrderMap[key]](value, f.Changed)
			if err != nil {
				return err
			}
		}
	}

	// LogFormat needs to be the last option
	logFormat := strings.ToLower(consoleFlags.GetStrFlag(consoleFlags.LogFormatFlag))
	err = LogFormat(logFormat)
	if err != nil {
		return err
	}

	err = Silent(consoleFlags.GetBoolFlag(consoleFlags.SilentFlag))
	if err != nil {
		return err
	}

	err = CI(consoleFlags.GetBoolFlag(consoleFlags.CIFlag))
	if err != nil {
		return err
	}
	initialized = true
	return nil
}

// IsInitialized returns true if printer is ready, false otherwise
func IsInitialized() bool {
	return initialized
}

// NewPrinter initializes a new Printer
func NewPrinter(minimal bool) *Printer {
	return &Printer{
		Critical:            color.HEX("#ff0000"),
		Medium:              color.HEX("#ff7213"),
		High:                color.HEX("#bb2124"),
		Low:                 color.HEX("#edd57e"),
		Success:             color.HEX("#22bb33"),
		Info:                color.HEX("#5bc0de"),
		Line:                color.HEX("#f0ad4e"),
		VersionMessage:      color.HEX("#ff9913"),
		ContributionMessage: color.HEX("ffe313"),
		minimal:             minimal,
	}
}

// PrintBySev will print the output with the specific severity color given the severity of the result
func (p *Printer) PrintBySev(content, sev string) string {
	switch strings.ToUpper(sev) {
	case model.SeverityCritical:
		return p.Critical.Sprintf("%s", content)
	case model.SeverityHigh:
		return p.High.Sprintf("%s", content)
	case model.SeverityMedium:
		return p.Medium.Sprintf("%s", content)
	case model.SeverityLow:
		return p.Low.Sprintf("%s", content)
	case model.SeverityInfo:
		return p.Info.Sprintf("%s", content)
	}
	return content
}

// Bold returns the output in a bold format
func (p *Printer) Bold(content string) string {
	return color.Bold.Sprintf("%s", content)
}

func validQueryID(queryID string) bool {
	if queryID == "" {
		return false
	} else {
		return utils.ValidateUUID(queryID)
	}
}

func normalizeURLCloudProvider(cloudProvider string) string {
	cloudProvider = strings.ToLower(cloudProvider)
	if cloudProvider == common {
		cloudProvider = ""
	} else if cloudProvider != "" {
		cloudProvider += "/"
	}
	return cloudProvider
}
