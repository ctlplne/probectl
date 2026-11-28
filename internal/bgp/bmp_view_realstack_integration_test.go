// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package bgp_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type physicalBMPSelector struct {
	view          byte
	distinguisher [8]byte
	identifier    [4]byte
}

// The pinned FRR router exports a default Loc-RIB and an imported BGP view
// on one original BMP socket. Read its actual wire bytes before a receiver or
// model can invent selector diversity. FRR can emit an imported view's Route
// Monitoring without a corresponding Peer Up; that cannot authorize a new
// routing generation. The served tenant-bound proof is a separate step.
func TestFRRImportedBMPViewKeepsDistinctPhysicalSelectors(t *testing.T) {
	lab := startRoutingLabNamed(t, "probectl-qa-beta-bmp-views-"+strconv.FormatInt(time.Now().UnixNano()%1e8, 36))
	configureFRRImportedBMPView(t, lab)
	peerUps, updates := captureFRRImportedBMPSelectors(t, lab)
	defaultSelector, importedSelector := physicalImportedSelectors(lab)
	if !peerUps[defaultSelector] || updates[defaultSelector] == 0 || updates[importedSelector] == 0 {
		t.Fatalf("pinned FRR did not emit default Peer Up and two independent Loc-RIB route-monitoring selectors: peer_ups=%v route_monitoring=%v", peerUps, updates)
	}
	t.Logf("real-integration: one FRR BMP socket carried default %s and imported %s route-monitoring selectors; imported peer-up=%t", defaultSelector, importedSelector, peerUps[importedSelector])
}

func configureFRRImportedBMPView(t *testing.T, lab *routingLab) {
	t.Helper()
	const viewPrefix = "10.218.0.0/24"
	lab.docker(t, "exec", lab.container("rtr-a"), "vtysh",
		"-c", "configure terminal", "-c", "router bgp "+strconv.Itoa(rtrAASN)+" view beta-view",
		"-c", "bgp router-id 192.0.2.222", "-c", "no bgp network import-check",
		"-c", "address-family ipv4 unicast", "-c", "network "+viewPrefix,
		"-c", "exit-address-family", "-c", "router bgp "+strconv.Itoa(rtrAASN),
		"-c", "bmp targets probectl", "-c", "bmp monitor ipv4 unicast loc-rib",
		"-c", "bmp import-vrf-view beta-view", "-c", "end")
	viewDeadline := time.Now().Add(15 * time.Second)
	for {
		view := lab.docker(t, "exec", lab.container("rtr-a"), "vtysh", "-c", "show bgp view beta-view ipv4 unicast json")
		if strings.Contains(view, viewPrefix) {
			break
		}
		if time.Now().After(viewDeadline) {
			t.Fatal("independent FRR BGP view did not select its own route")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func captureFRRImportedBMPSelectors(t *testing.T, lab *routingLab) (map[physicalBMPSelector]bool, map[physicalBMPSelector]int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", lab.bmpAddr(t, "rtr-a"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(30 * time.Second)
	var completeAt time.Time
	peerUps := map[physicalBMPSelector]bool{}
	updates := map[physicalBMPSelector]int{}
	for time.Now().Before(deadline) {
		readDeadline := deadline
		if !completeAt.IsZero() && completeAt.Add(3*time.Second).Before(readDeadline) {
			readDeadline = completeAt.Add(3 * time.Second)
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			t.Fatal(err)
		}
		var common [6]byte
		if _, err := io.ReadFull(conn, common[:]); err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				if !completeAt.IsZero() && !time.Now().Before(completeAt.Add(3*time.Second)) {
					return peerUps, updates
				}
				break
			}
			t.Fatal("original FRR BMP socket closed before both selectors", err)
		}
		length := binary.BigEndian.Uint32(common[1:5])
		if common[0] != 3 || length < 6 || length > 1<<20 {
			t.Fatalf("invalid original FRR BMP frame version=%d length=%d", common[0], length)
		}
		body := make([]byte, int(length)-len(common))
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatal("truncated original FRR BMP frame", err)
		}
		if len(body) < 42 || common[5] != 0 && common[5] != 3 {
			continue
		}
		var selector physicalBMPSelector
		selector.view = body[0]
		copy(selector.distinguisher[:], body[2:10])
		copy(selector.identifier[:], body[30:34])
		if selector.view != 3 {
			continue
		}
		if common[5] == 3 {
			peerUps[selector] = true
		} else {
			updates[selector]++
		}
		defaultSelector, importedSelector := physicalImportedSelectors(lab)
		if peerUps[defaultSelector] && updates[defaultSelector] > 0 && updates[importedSelector] > 0 {
			if completeAt.IsZero() {
				completeAt = time.Now()
			}
			if time.Since(completeAt) >= 3*time.Second {
				return peerUps, updates
			}
		}
	}
	t.Fatalf("pinned FRR did not emit default Peer Up and two independent Loc-RIB route-monitoring selectors: peer_ups=%v route_monitoring=%v", peerUps, updates)
	return nil, nil
}

func physicalImportedSelectors(lab *routingLab) (physicalBMPSelector, physicalBMPSelector) {
	defaultSelector := physicalBMPSelector{view: 3}
	copy(defaultSelector.identifier[:], net.ParseIP(lab.ip["rtr-a"]).To4())
	return defaultSelector, physicalBMPSelector{view: 3, identifier: [4]byte{192, 0, 2, 222}}
}

func (s physicalBMPSelector) String() string {
	return fmt.Sprintf("view=%d distinguisher=%x identifier=%s", s.view, s.distinguisher, net.IP(s.identifier[:]).String())
}
