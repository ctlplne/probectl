// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The sample bills under testdata/bills are made up: the providers' documented
// column names, invented accounts and round figures. Each holds the same month:
// 300 GB to the internet, 500 GB between zones and 50 GB between regions, beside
// free inbound traffic, a compute line and a line that is no usage.
func TestParseBillReadsEveryProvidersExport(t *testing.T) {
	for _, tc := range []struct {
		file, provider                  string
		internet, interAZ, interRegion  float64
		lines, network, other, unlisted int
	}{
		{"aws-cur.csv", "aws", 27, 5, 5, 8, 5, 1, 1},
		{"aws-cur2.csv", "aws", 27, 5, 5, 6, 4, 0, 0},
		{"azure-ea.csv", "azure", 26.1, 5, 1, 6, 4, 0, 0},
		{"azure-mca.csv", "azure", 26.1, 5, 1, 6, 4, 0, 0},
		{"gcp-standard.jsonl", "gcp", 25.5, 5, 5, 7, 5, 0, 1},
	} {
		t.Run(tc.file, func(t *testing.T) {
			file, err := os.Open(filepath.Join("testdata", "bills", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			bill, err := ParseBill(file)
			if err != nil {
				t.Fatal(err)
			}
			if bill.Provider != tc.provider || bill.Currency != "USD" || bill.Month.Format("2006-01") != "2026-11" ||
				bill.Lines != tc.lines || bill.NetworkLines != tc.network || bill.OtherMonths != tc.other || len(bill.Unmatched) != tc.unlisted {
				t.Errorf("bill = %+v", bill)
			}
			for class, want := range map[TrafficClass]BilledTraffic{ClassInternet: {300, tc.internet}, ClassInterAZ: {500, tc.interAZ}, ClassInterRegion: {50, tc.interRegion}} {
				if got := bill.Classes[class]; math.Abs(got.GB-want.GB) > 1e-6 || math.Abs(got.Cost-want.Cost) > 1e-6 {
					t.Errorf("%s = %+v, want %+v", class, got, want)
				}
			}
			if len(bill.Classes) != 3 {
				t.Errorf("classes = %+v", bill.Classes)
			}
		})
	}
}

func TestParseBillRefusesWhatItCannotRead(t *testing.T) {
	const aws = "lineItem/LineItemType,lineItem/UsageStartDate,lineItem/UsageType,lineItem/UsageAmount,lineItem/UnblendedCost,lineItem/CurrencyCode\n"
	for name, tc := range map[string]struct{ file, want string }{
		"nothing":                  {" \n", "the file is empty"},
		"another CSV":              {"name,amount\nx,1\n", "not those of an AWS or an Azure cost export"},
		"a missing column":         {"lineItem/UsageType,lineItem/UsageAmount\nDataTransfer-Out-Bytes,1\n", "needs the usage start date"},
		"an amount that is text":   {aws + "Usage,2026-11-01T00:00:00Z,DataTransfer-Out-Bytes,=cmd(),1,USD\n", "line 2: an amount is not a number"},
		"an infinite amount":       {aws + "Usage,2026-11-01T00:00:00Z,DataTransfer-Out-Bytes,Inf,1,USD\n", "line 2: an amount is not a number"},
		"a date that is none":      {aws + "Usage,yesterday,DataTransfer-Out-Bytes,1,1,USD\n", "line 2: a usage date is not a date"},
		"two currencies":           {aws + "Usage,2026-11-01T00:00:00Z,DataTransfer-Out-Bytes,1,1,USD\nUsage,2026-11-01T00:00:00Z,DataTransfer-Out-Bytes,1,1,EUR\n", "two currencies"},
		"a currency that is none":  {aws + "Usage,2026-11-01T00:00:00Z,DataTransfer-Out-Bytes,1,1,US dollars\n", "not a three-letter code"},
		"only a tax line":          {aws + "Tax,2026-11-01T00:00:00Z,,0,1,USD\n", "no usage lines"},
		"JSON that is no bill row": {"{\"cost\": [1]}\n", "line 1 is not a billing export row"},
		"a short line":             {aws + "Usage,2026-11-01T00:00:00Z\n", "line 2 is not CSV"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseBill(strings.NewReader(tc.file))
			if !errors.Is(err, ErrBill) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "yesterday") || strings.Contains(err.Error(), "cmd") {
				t.Errorf("the error quotes the file: %v", err)
			}
		})
	}
}

func TestBillLinesTakeTheirProvidersClass(t *testing.T) {
	for sku, want := range map[string]TrafficClass{
		"Network Internet Egress from EMEA to Seoul":                        ClassInternet,
		"Network Standard Data Transfer Out to Internet from Seoul":         ClassInternet,
		"Network Inter Region Egress from Singapore to Seoul":               ClassInterRegion,
		"Network Inter Zone Egress in Warsaw":                               ClassInterAZ,
		"Network Data Transfer Out via Carrier Peering Network - Europe":    "",
		"Network Vpn Inter Region Data Transfer Out from Paris to Seoul":    "",
		"Cloud CDN Data Transfer Out to Internet from Americas (Cache Hit)": "",
	} {
		if network, class := googleTraffic(sku); !network || class != want {
			t.Errorf("%q = %v %q, want %q", sku, network, class, want)
		}
	}
	for _, sku := range []string{"N2 Instance Core running in Americas", "Network Internet Data Transfer In from Paris to Seoul",
		"Network Inter Region Ingress from Israel to Santiago", "Network Intra Zone Data Transfer Out"} {
		if network, _ := googleTraffic(sku); network {
			t.Errorf("%q counts as billed traffic", sku)
		}
	}
	for text, want := range map[string]float64{"1 GB": 1, "100 GB": 100, "1 TB": 1000, "GB": 1, "": 1, "-5 GB": 1} {
		if got := azureUnit(text); got != want {
			t.Errorf("unit %q = %v GB, want %v", text, got, want)
		}
	}
}
