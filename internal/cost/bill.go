// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A bill check sets what a cloud provider billed for network traffic in one
// month beside what the tenant's stored flows say it carried. The bill is a file
// the provider exported and an operator hands over; nothing is fetched and
// nothing of it is kept.

// ErrBill is every reason a file is not a bill this package can read. Its text
// names the reason and never quotes the file.
var ErrBill = errors.New("cost: not a bill export")

func billError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBill, fmt.Sprintf(format, args...))
}

const (
	maxBillUnmatched = 20
	bytesPerGiB      = 1 << 30
)

// Bill is what one export says about network traffic in its month.
type Bill struct {
	Provider string    `json:"provider"` // aws | azure | gcp
	Month    time.Time `json:"-"`
	Currency string    `json:"currency"`
	// Lines are the bill's usage lines, and NetworkLines those that carry traffic.
	// OtherMonths are usage lines of another month, which are left out.
	Lines        int `json:"lines"`
	NetworkLines int `json:"network_lines"`
	OtherMonths  int `json:"other_month_lines"`
	// Classes hold the network lines that match a traffic class the engine prices.
	Classes map[TrafficClass]BilledTraffic `json:"-"`
	// Unmatched are the costliest network lines that match none, such as a CDN or a
	// private circuit, by the provider's own name for them.
	Unmatched []BillLine `json:"unmatched"`
}

// BilledTraffic is the provider's own quantity and charge.
type BilledTraffic struct {
	GB   float64
	Cost float64
}

// BillLine is one kind of network line and its sum.
type BillLine struct {
	Name string  `json:"name"`
	GB   float64 `json:"gb"`
	Cost float64 `json:"cost"`
}

var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

// billRow is one line of any provider's export.
type billRow struct {
	usage    bool // a charge for use, not a tax, a credit or a fee
	day      string
	name     string
	network  bool
	class    TrafficClass // empty when the engine has no such class
	gb, cost float64
	currency string
}

// ParseBill reads a CSV cost export of AWS or Azure, or the newline-delimited
// JSON of Google Cloud's BigQuery billing export, and tells them apart by their
// own column names.
func ParseBill(r io.Reader) (Bill, error) {
	buffered := bufio.NewReaderSize(r, 64<<10)
	first, err := firstByte(buffered)
	if err != nil {
		return Bill{}, billError("the file is empty")
	}
	var rows []billRow
	provider := "gcp"
	if first == '{' {
		rows, err = googleRows(buffered)
	} else {
		provider, rows, err = csvRows(buffered)
	}
	if err != nil {
		return Bill{}, err
	}
	return sumBill(provider, rows)
}

func firstByte(r *bufio.Reader) (byte, error) {
	if mark, err := r.Peek(3); err == nil && string(mark) == "\xef\xbb\xbf" {
		_, _ = r.Discard(3)
	}
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		if !strings.ContainsRune(" \t\r\n", rune(b)) {
			return b, r.UnreadByte()
		}
	}
}

// sumBill adds up the month that most lines belong to.
func sumBill(provider string, rows []billRow) (Bill, error) {
	months := map[string]int{}
	for _, row := range rows {
		if row.usage {
			months[row.day[:7]]++
		}
	}
	if len(months) == 0 {
		return Bill{}, billError("it holds no usage lines")
	}
	month := ""
	for name, lines := range months {
		if month == "" || lines > months[month] || lines == months[month] && name > month {
			month = name
		}
	}
	at, err := time.Parse("2006-01", month)
	if err != nil {
		return Bill{}, billError("its usage dates are not dates")
	}
	bill := Bill{Provider: provider, Month: at, Classes: map[TrafficClass]BilledTraffic{}, Unmatched: []BillLine{}}
	unmatched := map[string]BillLine{}
	for _, row := range rows {
		switch {
		case !row.usage:
			continue
		case row.day[:7] != month:
			bill.OtherMonths++
			continue
		}
		bill.Lines++
		switch {
		case row.currency == "" || row.currency == bill.Currency:
		case bill.Currency != "":
			return Bill{}, billError("it mixes two currencies")
		case !currencyCode.MatchString(row.currency):
			return Bill{}, billError("its currency is not a three-letter code")
		default:
			bill.Currency = row.currency
		}
		if !row.network {
			continue
		}
		bill.NetworkLines++
		if row.class != "" {
			sum := bill.Classes[row.class]
			bill.Classes[row.class] = BilledTraffic{GB: sum.GB + row.gb, Cost: sum.Cost + row.cost}
			continue
		}
		line := unmatched[row.name]
		unmatched[row.name] = BillLine{Name: row.name, GB: line.GB + row.gb, Cost: line.Cost + row.cost}
	}
	for _, line := range unmatched {
		if line.Cost != 0 {
			bill.Unmatched = append(bill.Unmatched, line)
		}
	}
	slices.SortFunc(bill.Unmatched, func(a, b BillLine) int { return cmp.Or(cmp.Compare(b.Cost, a.Cost), cmp.Compare(a.Name, b.Name)) })
	bill.Unmatched = bill.Unmatched[:min(len(bill.Unmatched), maxBillUnmatched)]
	return bill, nil
}

// billColumns finds columns by name, without case, slashes, dots or underscores:
// "lineItem/UsageType", "line_item_usage_type" and "UsageType" style headers
// differ between a provider's own export versions.
type billColumns map[string]int

func plainColumn(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(name))
}

func (c billColumns) index(names ...string) int {
	for _, name := range names {
		if at, ok := c[name]; ok {
			return at
		}
	}
	return -1
}

func csvRows(r io.Reader) (string, []billRow, error) {
	reader := csv.NewReader(r)
	reader.ReuseRecord, reader.LazyQuotes = true, true
	header, err := reader.Read()
	if err != nil {
		return "", nil, billError("it is neither CSV nor one JSON object per line")
	}
	columns := billColumns{}
	for i, name := range header {
		columns[plainColumn(name)] = i
	}
	provider, kind := "aws", awsRow
	if columns.index("metercategory") >= 0 {
		provider, kind = "azure", azureRow
	} else if columns.index("lineitemusagetype") < 0 {
		return "", nil, billError("its columns are not those of an AWS or an Azure cost export")
	}
	read, err := kind(columns)
	if err != nil {
		return "", nil, err
	}
	var rows []billRow
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return provider, rows, nil
		}
		if err != nil {
			return "", nil, billError("line %d is not CSV", len(rows)+2)
		}
		row, err := read(record)
		if err != nil {
			return "", nil, billError("line %d: %s", len(rows)+2, err)
		}
		rows = append(rows, row)
	}
}

// billCells are the columns every CSV export must have.
type billCells struct{ date, name, amount, cost, currency, kind int }

func (c billCells) read(record []string, usage bool) (row billRow, err error) {
	row = billRow{usage: usage, name: strings.TrimSpace(record[c.name])}
	if c.currency >= 0 {
		row.currency = strings.ToUpper(strings.TrimSpace(record[c.currency]))
	}
	if !usage {
		return row, nil
	}
	if row.day, err = billDay(record[c.date]); err != nil {
		return row, err
	}
	if row.gb, err = billNumber(record[c.amount]); err != nil {
		return row, err
	}
	row.cost, err = billNumber(record[c.cost])
	return row, err
}

func billNumber(text string) (float64, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, errors.New("an amount is not a number")
	}
	return value, nil
}

// billDay reads the date forms that the providers' exports use.
func billDay(text string) (string, error) {
	text = strings.TrimSpace(text)
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05 MST", "2006-01-02 15:04:05", time.DateOnly, "01/02/2006"} {
		if at, err := time.Parse(layout, text); err == nil {
			return at.UTC().Format(time.DateOnly), nil
		}
	}
	return "", errors.New("a usage date is not a date")
}

// awsUsage names the charges for use. Taxes, credits, refunds, fees and the lines
// that offset a savings plan are not traffic.
var awsUsage = map[string]bool{"": true, "usage": true, "discountedusage": true, "savingsplancoveredusage": true}

var (
	awsInternet    = regexp.MustCompile(`^([A-Z]{2,4}[0-9]?-)?DataTransfer-Out-Bytes$`)
	awsInterAZ     = regexp.MustCompile(`^([A-Z]{2,4}[0-9]?-)?DataTransfer-Regional-Bytes$`)
	awsInterRegion = regexp.MustCompile(`^[A-Z]{2,4}[0-9]?-[A-Z]{2,4}[0-9]?-AWS-Out-Bytes$`)
	awsInbound     = regexp.MustCompile(`(^|-)(DataTransfer|DataXfer|AWS)-In(-|:|$)`)
	awsTraffic     = regexp.MustCompile(`(^|-)(DataTransfer|DataXfer|AWS)-`)
)

// awsRow reads a Cost and Usage Report, in the slash or the underscore form. Its
// usage types carry the traffic class: https://docs.aws.amazon.com/cur/latest/userguide/cur-data-transfers-charges.html
func awsRow(columns billColumns) (func([]string) (billRow, error), error) {
	cells := billCells{date: columns.index("lineitemusagestartdate"), name: columns.index("lineitemusagetype"),
		amount: columns.index("lineitemusageamount"), cost: columns.index("lineitemunblendedcost"),
		currency: columns.index("lineitemcurrencycode"), kind: columns.index("lineitemlineitemtype")}
	product := columns.index("lineitemproductcode")
	if cells.date < 0 || cells.amount < 0 || cells.cost < 0 {
		return nil, billError("an AWS report needs the usage start date, usage amount and unblended cost columns")
	}
	return func(record []string) (billRow, error) {
		usage := cells.kind < 0 || awsUsage[strings.ToLower(strings.TrimSpace(record[cells.kind]))]
		row, err := cells.read(record, usage)
		if err != nil {
			return row, err
		}
		service := ""
		if product >= 0 {
			service = strings.TrimSpace(record[product])
		}
		switch {
		case !usage || awsInbound.MatchString(row.name) || !awsTraffic.MatchString(row.name):
			return row, nil // inbound traffic is free, and its line repeats an outbound one
		case service == "AmazonCloudFront": // the CDN's egress has the name of a region's
			row.name = service + " " + row.name
		case awsInternet.MatchString(row.name):
			row.class = ClassInternet
		case awsInterAZ.MatchString(row.name):
			row.class = ClassInterAZ
		case awsInterRegion.MatchString(row.name):
			row.class = ClassInterRegion
		}
		row.network = true
		return row, nil
	}, nil
}

// azureRow reads a Cost Management export. The meter names that carry traffic are
// in the Bandwidth category; Microsoft's schema pages do not list them.
func azureRow(columns billColumns) (func([]string) (billRow, error), error) {
	cells := billCells{date: columns.index("date", "usagedatetime"), name: columns.index("metername"),
		amount: columns.index("quantity", "usagequantity"), cost: columns.index("costinbillingcurrency", "pretaxcost", "cost"),
		currency: columns.index("billingcurrencycode", "billingcurrency", "currency"), kind: columns.index("chargetype")}
	category, unit := columns.index("metercategory"), columns.index("unitofmeasure")
	if cells.date < 0 || cells.name < 0 || cells.amount < 0 || cells.cost < 0 {
		return nil, billError("an Azure export needs the date, meter name, quantity and cost columns")
	}
	return func(record []string) (billRow, error) {
		usage := cells.kind < 0 || strings.EqualFold(strings.TrimSpace(record[cells.kind]), "Usage")
		row, err := cells.read(record, usage)
		if err != nil || !usage {
			return row, err
		}
		if unit >= 0 {
			row.gb *= azureUnit(record[unit])
		}
		name := strings.ToLower(row.name)
		switch {
		case !strings.EqualFold(strings.TrimSpace(record[category]), "Bandwidth") && !strings.Contains(name, "data transfer"),
			strings.HasSuffix(name, "data transfer in"):
			return row, nil
		case strings.Contains(name, "inter-availability zone"):
			row.class = ClassInterAZ
		case strings.Contains(name, "intra continent") || strings.Contains(name, "inter continent") || strings.Contains(name, "inter region") || strings.Contains(name, "inter-region"):
			row.class = ClassInterRegion
		case strings.HasSuffix(name, "data transfer out"):
			row.class = ClassInternet
		}
		row.network = true
		return row, nil
	}, nil
}

// azureUnit is how many gigabytes one unit of measure is: "1 GB", "100 GB", "1 TB".
func azureUnit(text string) float64 {
	count, unit, found := strings.Cut(strings.TrimSpace(text), " ")
	size, err := strconv.ParseFloat(count, 64)
	if !found || err != nil || size <= 0 {
		return 1
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(unit)), "TB") {
		size *= 1000
	}
	return size
}

// googleRows reads the standard usage cost table as BigQuery exports it, one JSON
// object per line. CSV cannot hold its nested columns. Google renamed "Egress" to
// "Data Transfer" in its SKU names in December 2023; both forms are read.
func googleRows(r io.Reader) ([]billRow, error) {
	decoder := json.NewDecoder(r)
	var rows []billRow
	for {
		var line struct {
			CostType string `json:"cost_type"`
			SKU      struct {
				Description string `json:"description"`
			} `json:"sku"`
			Start    string     `json:"usage_start_time"`
			Cost     flexNumber `json:"cost"`
			Currency string     `json:"currency"`
			Usage    struct {
				Amount flexNumber `json:"amount"`
				Unit   string     `json:"unit"`
				Priced flexNumber `json:"amount_in_pricing_units"`
			} `json:"usage"`
		}
		if err := decoder.Decode(&line); errors.Is(err, io.EOF) {
			return rows, nil
		} else if err != nil {
			return nil, billError("line %d is not a billing export row", len(rows)+1)
		}
		row := billRow{usage: line.CostType == "" || line.CostType == "regular", name: strings.TrimSpace(line.SKU.Description),
			currency: strings.ToUpper(line.Currency), cost: float64(line.Cost), gb: float64(line.Usage.Priced)}
		if line.Usage.Unit == "bytes" {
			row.gb = float64(line.Usage.Amount) / bytesPerGiB
		}
		if row.usage {
			day, err := billDay(line.Start)
			if err != nil {
				return nil, billError("line %d: %s", len(rows)+1, err)
			}
			row.day = day
			row.network, row.class = googleTraffic(row.name)
		}
		rows = append(rows, row)
	}
}

// flexNumber is a JSON number or a string that holds one.
type flexNumber float64

func (n *flexNumber) UnmarshalJSON(raw []byte) error {
	text := strings.Trim(string(raw), `"`)
	if text == "null" || text == "" {
		return nil
	}
	value, err := billNumber(text)
	*n = flexNumber(value)
	return err
}

func googleTraffic(sku string) (bool, TrafficClass) {
	name := strings.ToLower(sku)
	out := strings.Contains(name, "data transfer") || strings.Contains(name, "egress")
	switch {
	case !out || strings.Contains(name, "data transfer in ") || strings.Contains(name, "ingress") || strings.Contains(name, "intra zone"):
		return false, "" // inbound traffic and traffic inside a zone are free
	case strings.Contains(name, "vpn") || strings.Contains(name, "peering") || strings.Contains(name, "interconnect") || strings.Contains(name, "cdn"):
		return true, ""
	case strings.Contains(name, "inter zone"):
		return true, ClassInterAZ
	case strings.Contains(name, "inter region"):
		return true, ClassInterRegion
	case strings.Contains(name, "internet"):
		return true, ClassInternet
	}
	return true, ""
}
