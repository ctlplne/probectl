// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bufio"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/httpbody"
)

// maxBillFileBytes is the most of a bill that the server reads.
const maxBillFileBytes = 32 << 20

func cmdCost(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" {
		printSurfaceUsage(stderr, surfaceCommands["cost"])
		return 2
	}
	switch args[0] {
	case "bill-check":
		return cmdCostBillCheck(cfg, args[1:], stdin, stdout, stderr)
	default:
		return cmdSurfaceWithStdin(cfg, surfaceCommands["cost"], args, stdin, stdout, stderr)
	}
}

// readBill reads an export as the provider wrote it, unpacking gzip.
func readBill(r io.Reader) ([]byte, error) {
	buffered := bufio.NewReader(r)
	if mark, err := buffered.Peek(2); err == nil && mark[0] == 0x1f && mark[1] == 0x8b {
		unpacked, err := gzip.NewReader(buffered)
		if err != nil {
			return nil, err
		}
		return httpbody.ReadLimited(unpacked, maxBillFileBytes)
	}
	return httpbody.ReadLimited(buffered, maxBillFileBytes)
}

// cmdCostBillCheck sends a cloud bill export and prints what the provider billed
// for network traffic beside what the tenant's own flows carried.
func cmdCostBillCheck(cfg Config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cost bill-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: probectl cost bill-check <export.csv|export.jsonl|->  (gzip is unpacked)")
		fmt.Fprintln(stderr, surfaceCommands["cost"].Ops["bill-check"].Description)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(fs.Args()) != 1 {
		fs.Usage()
		return 2
	}
	input := stdin
	if path := fs.Args()[0]; path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return fail(stderr, err)
		}
		defer file.Close() //nolint:errcheck // the bounded read reports file failures
		input = file
	}
	bill, err := readBill(input)
	if err != nil {
		return fail(stderr, fmt.Errorf("read the bill (at most 32 MiB; docs/finops.md says how to export its network lines alone): %w", err))
	}
	op := surfaceCommands["cost"].Ops["bill-check"]
	var check cost.BillCheck
	if err := newClient(cfg).do(op.Method, op.Path, map[string]string{"bill": string(bill)}, &check); err != nil {
		return fail(stderr, err)
	}
	if cfg.JSON {
		return printJSON(stdout, check)
	}
	printBillCheck(stdout, check)
	return 0
}

func printBillCheck(stdout io.Writer, check cost.BillCheck) {
	provider, currency := clean(check.Provider), clean(check.Currency)
	if name := map[string]string{"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud"}[provider]; name != "" {
		provider = name
	}
	fmt.Fprintf(stdout, "%s bill for %s: %d usage lines, %d for network traffic\n", provider, clean(check.MonthName), check.Lines, check.NetworkLines)
	switch {
	case check.MeasuredFrom.IsZero():
		fmt.Fprintln(stdout, "No stored flows from that month to compare with.")
	case !check.ZonesMapped:
		fmt.Fprintln(stdout, "No zone rules apply, so no stored flow can be sorted into these kinds of traffic (probectl cost set-maps).")
	default:
		fmt.Fprintf(stdout, "Measured from stored flows between %s and %s UTC\n", check.MeasuredFrom.UTC().Format("2006-01-02 15:04"), check.MeasuredUntil.UTC().Format("2006-01-02 15:04"))
	}
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintf(w, "TRAFFIC\tBILLED GB\tMEASURED GB\tDIFFERENCE\tBILLED %s\tMEASURED USD\tDIFFERENCE\t\n", currency)
	money := func(format string, value *float64) string {
		if value == nil {
			return "-"
		}
		return fmt.Sprintf(format, *value)
	}
	bothEnds := false
	for _, row := range check.Classes {
		bothEnds = bothEnds || row.BothEndsBilled
		fmt.Fprintf(w, "%s\t%.1f\t%.1f\t%+.1f\t%.2f\t%s\t%s\t\n", clean(string(row.Class)), row.BilledGB, row.MeasuredGB, row.DifferenceGB, row.BilledCost,
			money("%.2f", row.MeasuredCost), money("%+.2f", row.DifferenceCost))
	}
	_ = w.Flush()
	if bothEnds {
		fmt.Fprintf(stdout, "%s bills a transfer between zones at both ends, so its GB are twice the traffic.\n", provider)
	}
	for _, line := range check.Unmatched {
		fmt.Fprintf(stdout, "Not compared: %s, %.1f GB, %.2f %s\n", clean(line.Name), line.GB, line.Cost, currency)
	}
}
