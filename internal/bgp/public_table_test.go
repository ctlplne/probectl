// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bgp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// manyRoutesForTest is an archive with a /24 for each number, under 10.0.0.0/8, besides the
// routes of the other tests. Two peers have every route.
func manyRoutesForTest(count int) []byte {
	parts := [][]byte{mrtArchivePeerIndexForTest(), mrtRIBForTest(8, false), mrtRIBForTest(10, false)}
	for i := range count {
		route := bytes.Clone(mrtRIBForTest(8, false))
		number := (i * 7919) % count // out of order, as nothing promises an order
		route[17], route[18], route[19] = 10, byte(number>>8), byte(number)
		parts = append(parts, route)
	}
	return bytes.Join(parts, nil)
}

func TestALaidOutTableAnswersLikeThePassOverTheArchive(t *testing.T) {
	raw := manyRoutesForTest(3000)
	budget := MRTArchiveBudget{ArchiveBytes: int64(len(raw)), Records: 1 << 20, Frame: UpdateFrameBudget{MemoryBytes: 16 << 20, WorkUnits: 16 << 20}}
	policy := PublicVisibilityBaselinePolicy{MinimumIPv4Routes: 1000, MinimumIPv6Routes: 1, WorkingBytes: 64 << 20, PathWorkingBytes: 8 << 20}
	directory := t.TempDir()
	if err := buildPublicTable(t.Context(), bytes.NewReader(raw), budget, policy, directory, "digest"); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(directory, ".table-*")); len(left) != 0 {
		t.Errorf("unfinished files stayed: %v", left)
	}
	if _, err := openPublicTable(directory, "another archive"); !errors.Is(err, errPublicTable) {
		t.Errorf("a table of another archive was opened: %v", err)
	}
	table, err := openPublicTable(directory, "digest")
	if err != nil {
		t.Fatal(err)
	}
	defer table.close()
	if len(table.header.Blocks) < 2 {
		t.Fatalf("the table has %d blocks, too few to prove anything", len(table.header.Blocks)-1)
	}
	for _, question := range [][]string{
		{"10.0.7.0/24"},
		{"10.0.0.0/22", "10.0.1.0/24", "10.11.183.0/24"},
		{"192.0.2.0/24", "192.0.0.0/16", "2001:db8::/32", "2001::/16"},
		{"10.0.7.128/25", "10.0.7.9/32", "10.0.7.0/24", "2001:db8:9::/48"},                                        // reached by a larger one
		{"10.200.0.0/24", "9.0.0.0/8", "203.0.113.0/24", "255.255.255.0/24", "0.0.0.0/32", "::/128", "ffff::/16"}, // nothing there
		{},
	} {
		var prefixes []netip.Prefix
		for _, text := range question {
			prefixes = append(prefixes, netip.MustParsePrefix(text))
		}
		pass, err := ReadPublicVisibilityBaseline(t.Context(), bytes.NewReader(raw), budget, policy, prefixes)
		if err != nil {
			t.Fatal(err)
		}
		quick, err := table.read(t.Context(), budget, policy, prefixes)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(quick.Archive, pass.Archive) || !reflect.DeepEqual(quick.Peers, pass.Peers) || !reflect.DeepEqual(quick.Paths, pass.Paths) ||
			!reflect.DeepEqual(quick.rosters, pass.rosters) || len(quick.Projections) != len(pass.Projections) {
			t.Errorf("%v: the table answers otherwise than the archive\n%+v\n%+v", question, quick, pass)
		}
		for prefix := range pass.Projections {
			if got, want := quick.Projections[prefix].Point(), pass.Projections[prefix].Point(); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: the table says %+v, the archive %+v", prefix, got, want)
			}
		}
	}

	// An address without a route of its own is reached by a larger one.
	for text, want := range map[string]string{"10.0.7.128/25": "10.0.7.0/24", "10.0.7.9/32": "10.0.7.0/24", "2001:db8:9::/48": "2001:db8::/32", "10.0.7.0/24": "", "10.200.0.0/24": ""} {
		prefix := netip.MustParsePrefix(text)
		answer, err := table.read(t.Context(), budget, policy, []netip.Prefix{prefix})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if around := answer.Projections[prefix].Point().Covering; around != nil {
			got = around.Prefix.String()
			if len(around.Origins) == 0 || around.Origins[0].Peers != 2 {
				t.Errorf("%s: the route around it names %+v, want an origin that both peers see", text, around.Origins)
			}
		}
		if got != want {
			t.Errorf("%s is reached by %q, want %q", text, got, want)
		}
	}

	// A prefix with more inside than is followed.
	huge := netip.MustParsePrefix("10.0.0.0/8")
	answer, err := table.read(t.Context(), budget, policy, []netip.Prefix{huge})
	if err != nil {
		t.Fatal(err)
	}
	if point := answer.Projections[huge].Point(); !point.TooManySpecifics || len(point.MoreSpecifics) != maxMoreSpecifics {
		t.Errorf("a /8 with 3000 routes inside: %d followed, too many = %t", len(point.MoreSpecifics), point.TooManySpecifics)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, err := table.read(stopped, budget, policy, []netip.Prefix{huge}); err == nil {
		t.Error("a stopped read gave an answer")
	}
}

func TestADamagedTableIsNoAnswer(t *testing.T) {
	raw := manyRoutesForTest(1200)
	budget := MRTArchiveBudget{ArchiveBytes: int64(len(raw)), Records: 1 << 20, Frame: UpdateFrameBudget{MemoryBytes: 16 << 20, WorkUnits: 16 << 20}}
	policy := PublicVisibilityBaselinePolicy{MinimumIPv4Routes: 1, MinimumIPv6Routes: 1, WorkingBytes: 64 << 20}
	watched := []netip.Prefix{netip.MustParsePrefix("10.0.7.0/24")}
	ask := func(directory string) error {
		table, err := openPublicTable(directory, "digest")
		if err != nil {
			return err
		}
		defer table.close()
		_, err = table.read(t.Context(), budget, policy, watched)
		return err
	}
	for name, damage := range map[string]func(t *testing.T, directory string){
		"nothing": func(*testing.T, string) {},
		"no header": func(t *testing.T, directory string) {
			if err := os.Remove(filepath.Join(directory, publicTableHeaderFile)); err != nil {
				t.Fatal(err)
			}
		},
		"a short index": func(t *testing.T, directory string) {
			if err := os.Truncate(filepath.Join(directory, publicTableIndexFile), publicTableEntrySize*3+1); err != nil {
				t.Fatal(err)
			}
		},
		"a flipped bit in a block": func(t *testing.T, directory string) {
			path := filepath.Join(directory, publicTableRoutesFile)
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			body[len(body)/2] ^= 4
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an offset outside its block": func(t *testing.T, directory string) {
			path := filepath.Join(directory, publicTableIndexFile)
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for at := 21; at < len(body); at += publicTableEntrySize {
				binary.BigEndian.PutUint32(body[at:], 1<<30)
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			if err := buildPublicTable(t.Context(), bytes.NewReader(raw), budget, policy, directory, "digest"); err != nil {
				t.Fatal(err)
			}
			damage(t, directory)
			if err := ask(directory); (name == "nothing") != (err == nil) || err != nil && !errors.Is(err, errPublicTable) {
				t.Errorf("asking a table with %s: %v", name, err)
			}
		})
	}
	directory := t.TempDir()
	if err := buildPublicTable(t.Context(), bytes.NewReader(raw[:len(raw)-1]), budget, policy, directory, "digest"); !errors.Is(err, errMRTArchiveIncomplete) {
		t.Errorf("a cut-off archive was laid out: %v", err)
	}
	if left, _ := os.ReadDir(directory); len(left) != 0 {
		t.Errorf("a failed layout left %v", slices.Collect(func(yield func(string) bool) {
			for _, entry := range left {
				yield(entry.Name())
			}
		}))
	}
}
