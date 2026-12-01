// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && linux

package bgp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
	"github.com/ctlplne/probectl/internal/topology"
	"github.com/ctlplne/probectl/pkg/sdk"
)

type failureLabPort struct {
	Name  string `json:"ifname"`
	Index uint32 `json:"ifindex"`
	MAC   string `json:"address"`
}

type failureLabRouter struct {
	name, address, community string
	neighborRows             string
	ports                    []failureLabPort
}

type failureLabPrediction struct {
	load sdk.TopologyFailurePortLoad
	span time.Duration
}

func prepareFailureLabSNMP(t *testing.T, lab *routingLab, links []roleRouterLink) []failureLabRouter {
	t.Helper()
	const local = "rtr-a"
	routers := []failureLabRouter{{name: local, address: lab.ip[local]}}
	var localNeighbors strings.Builder
	for _, link := range links {
		out := readFailureLabPort(t, lab, local, link.routerIP, link.peerIP)
		in := readFailureLabPort(t, lab, link.peer, link.peerIP, link.routerIP)
		peer := failureLabRouter{name: link.peer, address: lab.ip[link.peer], ports: []failureLabPort{in}}
		localNeighbors.WriteString(failureLabNeighborRows(out, in, peer.address))
		peer.neighborRows = failureLabNeighborRows(in, out, routers[0].address)
		peer.community = startRouterSNMPWithNeighbors(t, lab, peer.name, "fx11-"+peer.name, "")
		routers = append(routers, peer)
		routers[0].ports = append(routers[0].ports, out)
	}
	routers[0].neighborRows = localNeighbors.String()
	routers[0].community = startRouterSNMPWithNeighbors(t, lab, local, "fx11-"+local, "")
	return routers
}

func quietFailureLabHandoffs(t *testing.T, lab *routingLab, links [2]roleRouterLink, routers []failureLabRouter) {
	t.Helper()
	// Wait for the original IPv4 routes and signed adjacency before changing
	// the peer interfaces. ARP and IPv6 discovery would otherwise count as
	// offered reverse load in the closed IPv4 measurement window.
	local := lab.container(routers[0].name)
	for i, link := range links {
		peer := lab.container(link.peer)
		out, in := routers[0].ports[i], routers[i+1].ports[0]
		lab.docker(t, "exec", peer, "ip", "link", "set", "dev", in.Name, "addrgenmode", "none")
		lab.docker(t, "exec", peer, "ip", "-6", "address", "flush", "dev", in.Name)
		lab.docker(t, "exec", local, "ip", "neighbor", "replace", link.peerIP,
			"lladdr", in.MAC, "nud", "permanent", "dev", out.Name)
		lab.docker(t, "exec", peer, "ip", "neighbor", "replace", link.routerIP,
			"lladdr", out.MAC, "nud", "permanent", "dev", in.Name)
	}
}

func registerFailureLabPeer(t *testing.T, st *shipped.Stack, reg edgeFlowRegistration, peer failureLabRouter) edgeFlowRegistration {
	t.Helper()
	code, body := st.Do(t, reg.cookie, http.MethodPost, "/v1/entities", map[string]string{
		"context_id": reg.contextID, "kind": "device", "label": "fx11-" + peer.name,
	})
	var result struct{ ID string }
	if code != http.StatusCreated || json.Unmarshal(body, &result) != nil || result.ID == "" {
		t.Fatalf("create the owned %s topology device: HTTP %d %.400s", peer.name, code, body)
	}
	reg.deviceID = result.ID
	return reg
}

// The SNMP daemon exposes adjacency rows derived from the lab's kernel ports.
// FRRouting, the signed collectors, and the independent post-failure kernel
// counters run normally. Only the fixture operator interrupts the link.
func TestFRRTopologyWhatIfMatchesIndependentFailoverCounters(t *testing.T) {
	lab := startRoutingLabNamed(t, "probectl-qa-beta-fx11-"+strconv.FormatInt(time.Now().UnixNano()%1e8, 36))
	links := configureTransferStockRoutes(t, lab)
	routers := prepareFailureLabSNMP(t, lab, links[:])
	readTransferStockInterfaces(t, lab, &links, routers[0].community)
	lab.docker(t, "exec", "--user", "0", lab.container("rrc"), "ip", "route", "replace", transferStockAddress+"/32", "via", routers[0].address)
	lab.docker(t, "exec", lab.container("rtr-b"), "ip", "route", "replace", transferStockAddress+"/32", "via", routers[1].address)
	st := shipped.Start(t, shipped.Options{Name: "fx11-failover", TenantBand: 4})
	first := registerEdgeFlowEvidence(t, st, routers[0].address)
	second := registerEdgeFlowEvidence(t, st, routers[0].address, registerSecondRouterTenant(t, st, first))
	lanes := [2]transferStockLane{{reg: first}, {reg: second}}
	defer func() {
		if t.Failed() {
			logFailureLabRouting(t, lab, st, links, lanes)
		}
	}()
	exporterImage := buildRoleRouterExporter(t, lab)
	prepareTransferStockCollectors(t, lab, st, links, routers[0].community, exporterImage, &lanes)
	var devices, counterAgents [2][]string
	for lane, original := range lanes {
		devices[lane] = append(devices[lane], original.reg.deviceID)
		counterAgents[lane] = append(counterAgents[lane], original.counters)
		for _, router := range routers[1:] {
			owned := registerFailureLabPeer(t, st, original.reg, router)
			name := fmt.Sprintf("fx11-%d-%s", lane, router.name)
			agent := startShippedEdgeSNMP(t, st, owned, name, router.address, router.community)
			awaitEdgeSNMPEvidence(t, st, owned, agent, router.address)
			devices[lane] = append(devices[lane], owned.deviceID)
			counterAgents[lane] = append(counterAgents[lane], agent)
		}
	}
	// Advertise the observed neighbors once both ends have current ownership
	// evidence. Unresolved first polls otherwise wait for the agent's normal
	// retry interval. A newly observed neighbor refreshes that fingerprint.
	for _, router := range routers {
		writeRouterSNMPConfig(t, lab, router.name, "fx11-"+router.name, router.community, router.neighborRows)
		lab.docker(t, "restart", "-t", "2", lab.name+"-"+router.name+"-snmp")
	}
	for lane, registered := range lanes {
		awaitFailureLabLinks(t, st, registered.reg, routers, devices[lane], counterAgents[lane], devices[1-lane])
	}
	var peerFlows [2]edgeFlowRegistration
	var peerCollectors [2]string
	for i, lane := range lanes {
		seed := edgeFlowRegistration{tenantID: lane.reg.tenantID, cookie: lane.reg.cookie,
			contextID: lane.reg.contextID, deviceID: devices[i][1], operatorToken: lane.reg.operatorToken}
		peerFlows[i] = registerEdgeFlowEvidence(t, st, routers[1].address, seed)
		requireRoleSourceBinding(t, st, peerFlows[i], map[string]string{
			"agent_id": peerFlows[i].agentID, "source_kind": "flow_exporter", "source_ref": routers[1].address,
			"context_id": lane.reg.contextID, "anchor_entity_id": devices[i][1],
		})
		peerCollectors[i] = startShippedRouterFlow(t, st, lab, peerFlows[i], routers[1].address)
	}
	quietFailureLabHandoffs(t, lab, links, routers)
	warmTransferStockExporters(t, lab, st, links[0], lanes)
	for _, lane := range lanes {
		lab.docker(t, "stop", "-t", "2", lane.exporter)
	}
	packets := [2]int{transferStockPackets / 2, transferStockPackets}
	var predictions [2]failureLabPrediction
	for i := range lanes {
		warmFailureLabPeerExporter(t, lab, st, exporterImage, peerFlows[i], peerCollectors[i], links[0], routers[1].ports[0], i)
		predictions[i] = predictFailureLabTraffic(t, lab, st, links, routers, devices[i], counterAgents[i], &lanes[i], packets[i])
	}
	for i, lane := range lanes {
		assertFailureLabScope(t, st, lane, lanes[1-i], routers[0].address, routers[1].address)
	}
	assertTransferStockKernelPath(t, lab, links[0])
	router := lab.container("rtr-a")
	t.Cleanup(func() { lab.docker(t, "exec", router, "ip", "link", "set", "dev", links[0].iface, "up") })
	lab.docker(t, "exec", router, "ip", "link", "set", "dev", links[0].iface, "down")
	waitFailureLabPath(t, lab, links[1])
	for lane, prediction := range predictions {
		measured, capacity := measureFailureLabSurvivor(t, lab, links[1], packets[lane], prediction.span)
		assertFailureLabUtilization(t, prediction.load, measured, capacity)
	}
}

// A complete link-failure projection must know whether traffic leaves either
// endpoint. Give the reciprocal router its own issued, observed IPFIX source;
// stop its exporter before the measured window so only the original test
// workload contributes rows. The production completeness check stays intact.
func warmFailureLabPeerExporter(t *testing.T, lab *routingLab, st *shipped.Stack, image string,
	reg edgeFlowRegistration, destination string, original roleRouterLink, peer failureLabPort, lane int) {
	t.Helper()
	link := roleRouterLink{name: fmt.Sprintf("fx11-peer-%d", lane), peer: "rtr-a", routerName: original.peer, routerIP: original.peerIP,
		peerIP: original.routerIP, iface: peer.Name, index: peer.Index}
	exporter := startRoleRouterExporterOn(t, lab, image, destination, original.peer, link, "ether src "+peer.MAC)
	emitRoleRouterCapturedTraffic(t, lab, exporter, link, link.routerIP, link.peerIP, "1", false)
	reader := store.NewInterfaceRoleInputs(st.ApplicationReadPool(t))
	scope := entity.Scope{TenantID: reg.tenantID, ContextID: reg.contextID}
	budget := entity.InterfaceRolePolicyBudget{MemoryBytes: 32 << 20, WorkUnits: 32 << 20}
	shipped.Await(t, "reciprocal physical endpoint has current signed flow coverage", 30*time.Second, func() bool {
		ctx := tenancy.WithTenant(t.Context(), tenancy.ID(reg.tenantID))
		var found bool
		err := tenancy.InTenantReadSnapshot(ctx, st.ApplicationReadPool(t), func(ctx context.Context, sc tenancy.Scope) error {
			bindings, err := reader.FlowBindingsInScope(ctx, sc, scope, budget)
			if err != nil {
				return err
			}
			for _, binding := range bindings {
				if binding.Scope == scope && binding.RouterID == reg.deviceID && binding.AgentID == reg.agentID &&
					binding.Exporter == netip.MustParseAddr(lab.ip[original.peer]) && binding.Protocol == flow.ProtoIPFIX &&
					binding.ValidUntil.After(time.Now()) {
					found = true
				}
			}
			return nil
		})
		return err == nil && found
	})
	lab.docker(t, "stop", "-t", "2", exporter)
}

func logFailureLabRouting(t *testing.T, lab *routingLab, st *shipped.Stack, links [2]roleRouterLink, lanes [2]transferStockLane) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	summary, err := exec.CommandContext(ctx, "docker", "exec", lab.container("rtr-a"),
		"vtysh", "-c", "show bgp ipv4 unicast summary json").Output()
	if err != nil {
		t.Logf("fixture IPv4 session summary unavailable: %v", err)
	} else {
		for _, link := range links {
			t.Logf("fixture %s peer %s established=%v",
				link.name, link.peerIP, roleRouterSessionEstablished(summary, link.peerIP))
		}
	}
	rawRoute, routeErr := exec.CommandContext(ctx, "docker", "exec", lab.container("rtr-a"),
		"ip", "-j", "route", "get", transferStockAddress).Output()
	var selected []struct {
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
	}
	status := "unavailable"
	if routeErr == nil && json.Unmarshal(rawRoute, &selected) == nil && len(selected) == 1 {
		status = "other"
		for _, link := range links {
			if selected[0].Gateway == link.peerIP && selected[0].Dev == link.iface {
				status = link.name
			}
		}
	}
	t.Logf("fixture physical route status=%s", status)
	pool := st.ApplicationReadPool(t)
	for _, lane := range lanes {
		logFRRRoutingState(t, pool, lane.reg)
		logRoleRouterPeerAuthority(t, pool, lane.reg)
	}
}

func predictFailureLabTraffic(t *testing.T, lab *routingLab, st *shipped.Stack, links [2]roleRouterLink,
	routers []failureLabRouter, devices, counterAgents []string, lane *transferStockLane, packetCount int) failureLabPrediction {
	t.Helper()
	stage := "workload"
	defer func() {
		if t.Failed() {
			t.Logf("fixture prediction stage=%s", stage)
		}
	}()
	installRoutingLabWorkload(t, lab, packetCount, transferStockPayload, "edge", "rrc")
	stage = "exporter_start"
	lab.docker(t, "start", lane.exporter)
	stage = "exporter_socket"
	shipped.Await(t, "owned exporter control socket", 15*time.Second, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "docker", "exec", lane.exporter, "softflowctl", "-c", "/tmp/softflowd.ctl", "delete-all").Run() == nil
	})
	var windowFrom, windowTo time.Time
	stage = "before_poll"
	lane.before, windowFrom = awaitFailureLabPoll(t, *lane, links, routers, devices, counterAgents, time.Now(), false)
	stage = "payload_send"
	sendRoutingLabPayload(t, lab, "rrc", lab.ip["rrc"], func(counts []byte) { t.Logf("baseline receiver: %s", counts) })
	if t.Failed() {
		t.FailNow()
	}
	stage = "after_poll"
	lane.after, windowTo = awaitFailureLabPoll(t, *lane, links, routers, devices, counterAgents, time.Now(), true)
	stage = "window_order"
	if !windowFrom.Before(windowTo) {
		t.Fatalf("physical endpoint counter window is not ordered: %s to %s", windowFrom, windowTo)
	}
	stage = "counter_witness"
	verifyTransferStockPolls(t, st, lane)
	bytes := packetCount * (transferStockPayload + 28)
	stage = "capture_flush"
	if !routingLabCaptureComplete(t.Context(), lane.exporter, packetCount, bytes) {
		drainTransferStockCapture(t, lab, links[0])
	}
	stage = "capture_complete"
	shipped.Await(t, "stock IPFIX captured the exact baseline payload", 12*time.Second, func() bool {
		return routingLabCaptureComplete(t.Context(), lane.exporter, packetCount, bytes)
	})
	stage = "capture_expire"
	lab.docker(t, "exec", lane.exporter, "softflowctl", "-c", "/tmp/softflowd.ctl", "expire-all")
	stage = "request_build"
	input := failureLabWhatIf(*lane, *lane, routers[0].address, routers[1].address)
	input["traffic_from"] = windowFrom.Format(time.RFC3339Nano)
	input["traffic_to"] = windowTo.Format(time.RFC3339Nano)
	var traffic sdk.TopologyFailureTraffic
	var status int
	defer func() {
		if t.Failed() {
			t.Logf("last topology prediction: HTTP %d, status=%s reason=%s records=%d unattributed=%d",
				status, traffic.Status, traffic.Reason, traffic.FlowRecords, traffic.UnattributedRows)
			t.Logf("complete physical endpoint window: %s to %s", windowFrom.Format(time.RFC3339Nano), windowTo.Format(time.RFC3339Nano))
			t.Logf("source counter bracket: %s %v to %s %v, local interfaces: %v",
				lane.before.started.Format(time.RFC3339Nano), lane.before.octets,
				lane.after.started.Format(time.RFC3339Nano), lane.after.octets, lane.portIDs)
			projection := traffic.Projection
			t.Logf("projected samples=%d, bytes affected=%s rerouted=%s unrouted=%s unresolved=%s",
				projection.Samples, projection.AffectedBytes, projection.ReroutedBytes,
				projection.UnroutedBytes, projection.UnresolvedBytes)
			for _, port := range projection.Ports {
				t.Logf("projected port: %+v", port.Current)
			}
			logTransferStockFlowCaptures(t, st, *lane, links[0].index)
		}
	}()
	stage = "prediction"
	shipped.Await(t, "shipped what-if projects the closed signed traffic window", 40*time.Second, func() bool {
		status, traffic = readFailureLabPrediction(t, st, lane.reg.cookie, input)
		return status == http.StatusOK && traffic.Status == "projected" && traffic.Projection.Complete
	})
	lab.docker(t, "stop", "-t", "2", lane.exporter)
	stage = "prediction_assertions"
	wantBytes := strconv.Itoa(bytes)
	if traffic.ContextId != lane.reg.contextID || traffic.UnattributedRows != 0 || traffic.FlowRecords == 0 ||
		traffic.Projection.AffectedBytes != wantBytes || traffic.Projection.ReroutedBytes != wantBytes {
		t.Fatalf("the prediction did not move only the lane's original %s bytes: %+v", wantBytes, traffic)
	}
	for _, port := range traffic.Projection.Ports {
		if port.InterfaceId == lane.portIDs[1] && port.Direction == "out" && port.Current.AddedBps != "0" {
			return failureLabPrediction{load: port.Current, span: windowTo.Sub(windowFrom)}
		}
	}
	t.Fatalf("the prediction did not add load to the surviving egress %s", lane.portIDs[1])
	return failureLabPrediction{}
}

// Use the failed router's exact witnessed poll pair as the rate window. The
// routers poll independently: intersecting their clocks shortens the flow
// denominator while the failed egress still has its original poll denominator.
// Require a full original capture at every endpoint bracketing that pair;
// the shipped projection must still prove their complete coverage.
func awaitFailureLabPoll(t *testing.T, lane transferStockLane, links [2]roleRouterLink,
	routers []failureLabRouter, devices, agents []string, after time.Time, earliest bool) (transferStockPoll, time.Time) {
	t.Helper()
	if len(routers) == 0 || len(routers) != len(devices) || len(devices) != len(agents) {
		t.Fatal("physical counter sources do not match the fixture routers")
	}
	var poll transferStockPoll
	shipped.Await(t, "current signed counter poll after the lab boundary", 40*time.Second, func() bool {
		now := time.Now()
		var err error
		poll, err = readTransferStockPoll(lane, links, after, now, earliest)
		if err != nil {
			t.Fatal(err)
		}
		if poll.started.IsZero() {
			return false
		}
		for i, router := range routers {
			readFrom, readTo := after, now
			if i > 0 {
				if earliest {
					readFrom = poll.started // right bracket at or after the failed router
				} else {
					// Match the unchanged 40s maximum_poll_gap in failureLabWhatIf.
					readFrom, readTo = poll.started.Add(-40*time.Second), poll.started
					// The peer's previous poll must follow the warmed exporter
					// packet. Otherwise that setup packet enters the physical
					// delta without any demand in the requested traffic window.
					if after.After(readFrom) {
						readFrom = after
					}
				}
			}
			started, err := readFailureLabCounterPoll(lane.reg, router, devices[i], agents[i], readFrom, readTo, earliest)
			if err != nil {
				t.Fatal(err)
			}
			if started.IsZero() {
				return false
			}
			if i == 0 && !started.Equal(poll.started) {
				return false // the selected local capture must have both directions
			}
		}
		return true
	})
	return poll, poll.started
}

// Read only the tenant's exact agent, device, target and live kernel ports.
// A usable poll has one in and one out counter per selected interface in the
// same original capture; partial or competing captures cannot define a window.
func readFailureLabCounterPoll(reg edgeFlowRegistration, router failureLabRouter, deviceID, agentID string,
	from, to time.Time, earliest bool) (time.Time, error) {
	for _, value := range []string{reg.tenantID, reg.contextID, deviceID, agentID, router.address} {
		if !transferStockSQLIdentity.MatchString(value) {
			return time.Time{}, errors.New("counter fixture identity is not canonical")
		}
	}
	if len(router.ports) == 0 {
		return time.Time{}, errors.New("counter fixture has no physical ports")
	}
	indexes := make([]string, len(router.ports))
	for i, port := range router.ports {
		indexes[i] = strconv.FormatUint(uint64(port.Index), 10)
	}
	order := "DESC"
	if earliest {
		order = "ASC"
	}
	statement := fmt.Sprintf(`SELECT capture_key,
 toString(poll_started_unix_nanos) AS started,
 toString(poll_completed_unix_nanos) AS completed,
 toString(if_index) AS interface_text, name
 FROM probectl_device_counters FINAL
 WHERE tenant_id='%s' AND context_id='%s' AND device_id='%s' AND agent_id='%s' AND source_ref='%s'
 AND name IN ('%s','%s') AND if_index IN (%s)
 AND counter_width=64 AND uptime_known=1 AND discontinuity_known=1
 AND interface_speed_known=1 AND interface_speed_bps>0
 AND poll_started_unix_nanos>=%d AND poll_completed_unix_nanos<=%d
 ORDER BY poll_started_unix_nanos %s, capture_key, if_index, name LIMIT 256 FORMAT JSONEachRow`,
		reg.tenantID, reg.contextID, deviceID, agentID, router.address,
		device.MetricIfInOctets, device.MetricIfOutOctets, strings.Join(indexes, ","),
		from.UnixNano(), to.UnixNano(), order)
	body, err := shipped.CHQuery(shipped.CHURL(), statement)
	if err != nil {
		return time.Time{}, fmt.Errorf("read original physical counter history: %w", err)
	}
	type capture struct {
		started, completed int64
		seen               map[uint32]uint8
	}
	captures := map[string]*capture{}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if line == "" {
			continue
		}
		var row struct {
			Key       string `json:"capture_key"`
			Started   string `json:"started"`
			Completed string `json:"completed"`
			Interface string `json:"interface_text"`
			Name      string `json:"name"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return time.Time{}, fmt.Errorf("decode physical counter row: %w", err)
		}
		started, e1 := strconv.ParseInt(row.Started, 10, 64)
		completed, e2 := strconv.ParseInt(row.Completed, 10, 64)
		index, e3 := strconv.ParseUint(row.Interface, 10, 32)
		if e1 != nil || e2 != nil || e3 != nil || started <= 0 || completed < started || len(row.Key) != 64 {
			return time.Time{}, errors.New("invalid original physical counter clock or capture")
		}
		var direction uint8
		switch row.Name {
		case device.MetricIfInOctets:
			direction = 1
		case device.MetricIfOutOctets:
			direction = 2
		default:
			return time.Time{}, errors.New("counter read included a different metric")
		}
		found := false
		for _, port := range router.ports {
			found = found || port.Index == uint32(index)
		}
		if !found {
			return time.Time{}, errors.New("counter read included a different physical interface")
		}
		entry := captures[row.Key]
		if entry == nil {
			entry = &capture{started: started, completed: completed, seen: map[uint32]uint8{}}
			captures[row.Key] = entry
		}
		if entry.started != started || entry.completed != completed || entry.seen[uint32(index)]&direction != 0 {
			return time.Time{}, errors.New("original physical counter capture is competing")
		}
		entry.seen[uint32(index)] |= direction
		if len(entry.seen) == len(router.ports) {
			complete := true
			for _, port := range router.ports {
				complete = complete && entry.seen[port.Index] == 3
			}
			if complete {
				return time.Unix(0, started).UTC(), nil
			}
		}
	}
	return time.Time{}, nil
}

func failureLabWhatIf(source, window transferStockLane, local, peer string) map[string]any {
	return map[string]any{
		"target":     topology.EdgeID("device:"+local, topology.EdgePhysical, "device:"+peer),
		"context_id": source.reg.contextID, "failure_interface_id": source.portIDs[0],
		"traffic_from": window.before.started.Format(time.RFC3339Nano), "traffic_to": window.after.started.Format(time.RFC3339Nano),
		"maximum_poll_gap": "40s",
	}
}

func readFailureLabPrediction(t *testing.T, st *shipped.Stack, cookie string, request map[string]any) (int, sdk.TopologyFailureTraffic) {
	t.Helper()
	code, raw := st.Do(t, cookie, http.MethodPost, "/v1/topology/whatif", request)
	var result struct{ Traffic sdk.TopologyFailureTraffic }
	if code == http.StatusOK {
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatalf("decode the topology prediction: %v", err)
		}
	}
	return code, result.Traffic
}

func assertFailureLabScope(t *testing.T, st *shipped.Stack, own, sibling transferStockLane, local, peer string) {
	t.Helper()
	code, _ := readFailureLabPrediction(t, st, own.reg.cookie, failureLabWhatIf(sibling, sibling, local, peer))
	if code != http.StatusNotFound && code != http.StatusForbidden {
		t.Fatalf("sibling routing context or failure interface was admitted: HTTP %d", code)
	}
	code, empty := readFailureLabPrediction(t, st, own.reg.cookie, failureLabWhatIf(own, sibling, local, peer))
	if code != http.StatusOK || empty.ContextId != own.reg.contextID || empty.FlowRecords != 0 || empty.Projection.ReroutedBytes != "0" {
		t.Fatalf("sibling's private original flowed into an empty owner window: HTTP %d context_match=%t flow_records_zero=%t rerouted_zero=%t",
			code, empty.ContextId == own.reg.contextID, empty.FlowRecords == 0, empty.Projection.ReroutedBytes == "0")
	}
}

func waitFailureLabPath(t *testing.T, lab *routingLab, link roleRouterLink) {
	t.Helper()
	shipped.Await(t, "the lab kernel selects the surviving physical link", 20*time.Second, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		raw, err := exec.CommandContext(ctx, "docker", "exec", lab.container("rtr-a"), "ip", "-j", "-4", "route", "get", transferStockAddress).Output()
		var paths []struct {
			Gateway string `json:"gateway"`
			Device  string `json:"dev"`
		}
		return err == nil && json.Unmarshal(raw, &paths) == nil && len(paths) == 1 &&
			paths[0].Gateway == link.peerIP && paths[0].Device == link.iface
	})
}

func measureFailureLabSurvivor(t *testing.T, lab *routingLab, link roleRouterLink, packetCount int, span time.Duration) (rate, capacity *big.Rat) {
	t.Helper()
	installRoutingLabWorkload(t, lab, packetCount, transferStockPayload, "edge", "rrc")
	readPortValue := func(field string) uint64 {
		t.Helper()
		raw := lab.docker(t, "exec", lab.container("rtr-a"), "cat", "/sys/class/net/"+link.iface+"/"+field)
		value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			t.Fatalf("read surviving kernel %s: %v", field, err)
		}
		return value
	}
	speed := readPortValue("speed")
	if speed == 0 {
		t.Fatal("the surviving kernel interface did not report a speed")
	}
	before, started := readPortValue("statistics/tx_bytes"), time.Now()
	sendRoutingLabPayload(t, lab, "rrc", lab.ip["rrc"], func(counts []byte) { t.Logf("failover receiver: %s", counts) })
	if t.Failed() {
		t.FailNow()
	}
	if wait := time.Until(started.Add(span)); wait > 0 {
		time.Sleep(wait)
	}
	after, elapsed := readPortValue("statistics/tx_bytes"), time.Since(started)
	if after <= before || after-before < uint64(packetCount)*uint64(transferStockPayload+28) {
		t.Fatal("the surviving kernel interface did not transmit the independent receiver's full payload")
	}
	if readPortValue("speed") != speed {
		t.Fatal("surviving kernel speed changed while measuring the replay")
	}
	return transferStockRate(after-before, elapsed), new(big.Rat).Mul(new(big.Rat).SetUint64(speed), big.NewRat(1_000_000, 1))
}

func assertFailureLabUtilization(t *testing.T, prediction sdk.TopologyFailurePortLoad, measured, physicalCapacity *big.Rat) {
	t.Helper()
	projected, ok := new(big.Rat).SetString(prediction.ProjectedBps)
	capacity, capacityOK := new(big.Rat).SetString(prediction.CapacityBps)
	if !ok || !capacityOK || projected.Sign() <= 0 || capacity.Sign() <= 0 || measured.Sign() <= 0 {
		t.Fatalf("comparison requires positive measured and projected load with a known physical speed: %+v", prediction)
	}
	if capacity.Cmp(physicalCapacity) != 0 {
		t.Fatalf("the projection used %s bps but the surviving kernel link reports %s bps", capacity, physicalCapacity)
	}
	predictedUtilization, haveUtilization := new(big.Rat).SetString(prediction.UtilizationRatio)
	if !haveUtilization || predictedUtilization.Cmp(new(big.Rat).Quo(projected, physicalCapacity)) != 0 {
		t.Fatalf("the reported utilization does not match its projected rate and physical speed: %+v", prediction)
	}
	gap := new(big.Rat).Abs(new(big.Rat).Sub(projected, measured))
	utilizationGap := new(big.Rat).Quo(gap, physicalCapacity)
	relativeGap := new(big.Rat).Quo(gap, measured)
	t.Logf("survivor utilization: predicted=%s measured=%s gap=%s percentage points, %s relative percent",
		predictedUtilization.FloatString(8), new(big.Rat).Quo(measured, physicalCapacity).FloatString(8),
		new(big.Rat).Mul(utilizationGap, big.NewRat(100, 1)).FloatString(8),
		new(big.Rat).Mul(relativeGap, big.NewRat(100, 1)).FloatString(2))
	if utilizationGap.Cmp(big.NewRat(5, 100)) > 0 || relativeGap.Cmp(big.NewRat(5, 100)) > 0 {
		t.Fatal("the prediction differs from independent surviving-link utilization by more than five points or five percent relative")
	}
}

func awaitFailureLabLinks(t *testing.T, st *shipped.Stack, reg edgeFlowRegistration,
	routers []failureLabRouter, own, agents, sibling []string) {
	t.Helper()
	if len(routers) != len(own) || len(own) != len(agents) {
		t.Fatal("physical links do not match their owned counter sources")
	}
	pool := st.ApplicationReadPool(t)
	registry := store.NewEntityRegistry(pool)
	counters := store.NewDeviceCounterCaptures(pool)
	scope := entity.Scope{TenantID: reg.tenantID, ContextID: reg.contextID}
	ctx := tenancy.WithTenant(t.Context(), tenancy.ID(scope.TenantID))
	var last error
	defer func() {
		if t.Failed() && last != nil {
			t.Logf("reciprocal physical link lookup: %v", last)
		}
	}()
	shipped.Await(t, "current kernel-derived physical links in the tenant's routing context", 45*time.Second, func() bool {
		var current []store.ClientReportPhysicalLink
		fromDevices := make(map[string]string)
		last = tenancy.InTenantReadSnapshot(ctx, pool, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			current, err = registry.CurrentPhysicalLinksInContext(ctx, sc, scope, 1<<20,
				func(context.Context, entity.ContextRecord, string, string) error { return nil })
			if err != nil {
				return err
			}
			for _, link := range current {
				// Physical receipts are anchored to a local interface and a
				// remote device. Read the local parent through its current
				// authenticated counter binding.
				port, err := counters.CurrentInterfaceInScope(ctx, sc, scope, link.FromEntityID)
				if err != nil {
					return err
				}
				if port.InterfaceID != link.FromEntityID || port.IfIndex != link.LocalIfIndex {
					return fmt.Errorf("the physical receipt no longer matches its original interface")
				}
				for i, deviceID := range own {
					if port.Source.DeviceID == deviceID &&
						(port.Source.AgentID != agents[i] || port.Source.SourceRef != routers[i].address) {
						return fmt.Errorf("the physical receipt selected a different signed counter source")
					}
				}
				fromDevices[link.FromEntityID] = port.Source.DeviceID
			}
			return nil
		})
		if last != nil {
			return false
		}
		for _, item := range current {
			if item.TenantID != scope.TenantID || item.ContextID != scope.ContextID {
				t.Fatal("the physical link left its owning tenant context")
			}
			for _, foreign := range sibling {
				if fromDevices[item.FromEntityID] == foreign || item.ToEntityID == foreign {
					t.Fatal("the physical link references a sibling tenant device")
				}
			}
		}
		for i := 1; i < len(routers); i++ {
			local, peer := routers[0].ports[i-1], routers[i].ports[0]
			if !containsFailureLabLink(current, fromDevices, own[0], own[i], local, peer) ||
				!containsFailureLabLink(current, fromDevices, own[i], own[0], peer, local) {
				last = fmt.Errorf("missing current reciprocal link between %s and %s (saw %d current links)",
					routers[0].name, routers[i].name, len(current))
				return false
			}
		}
		return true
	})
}

func containsFailureLabLink(links []store.ClientReportPhysicalLink, fromDevices map[string]string, fromID, toID string, from, to failureLabPort) bool {
	for _, link := range links {
		if fromDevices[link.FromEntityID] == fromID && link.ToEntityID == toID && link.LocalIfIndex == from.Index &&
			link.LocalPort == from.Name && link.RemotePort == to.Name && link.Chassis == to.MAC {
			return true
		}
	}
	return false
}

// Read the two ends independently. The SNMP fixture publishes the observed
// cable mapping as CDP rows. Its counters still come from the live kernel.
func readFailureLabPort(t *testing.T, lab *routingLab, router, local, remote string) failureLabPort {
	t.Helper()
	container := lab.container(router)
	raw := lab.docker(t, "exec", container, "ip", "-j", "-4", "route", "get", remote, "from", local)
	var paths []struct {
		Device  string `json:"dev"`
		Gateway string `json:"gateway"`
	}
	if err := json.Unmarshal([]byte(raw), &paths); err != nil || len(paths) != 1 || paths[0].Gateway != "" || paths[0].Device == "" {
		t.Fatalf("%s does not reach its observed neighbor on a directly connected port: %s", router, raw)
	}
	raw = lab.docker(t, "exec", container, "ip", "-j", "link", "show", "dev", paths[0].Device)
	var ports []failureLabPort
	if err := json.Unmarshal([]byte(raw), &ports); err != nil || len(ports) != 1 || ports[0].Index == 0 || ports[0].Name != paths[0].Device {
		t.Fatalf("%s did not report one live kernel port for its neighbor: %s", router, raw)
	}
	mac, err := net.ParseMAC(ports[0].MAC)
	if err != nil || len(mac) != 6 {
		t.Fatalf("%s returned an invalid Ethernet address for %s", router, ports[0].Name)
	}
	ports[0].MAC = mac.String()
	return ports[0]
}

func failureLabNeighborRows(local, peer failureLabPort, peerAddress string) string {
	return fmt.Sprintf(`override .1.3.6.1.4.1.9.9.23.1.2.1.1.4.%d.1 octet_str %q
override .1.3.6.1.4.1.9.9.23.1.2.1.1.6.%d.1 octet_str %q
override .1.3.6.1.4.1.9.9.23.1.2.1.1.7.%d.1 octet_str %q
`, local.Index, peerAddress, local.Index, peer.MAC, local.Index, peer.Name)
}
