// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// egressWatch is a container that owns a network namespace and writes down where
// the processes in it try to go (egresswatch). What is watched joins it, so the
// watch is up before the first packet of a boot and survives a restart.
type egressWatch struct {
	name, image, bin string
	subnets          []netip.Prefix
}

// startEgressWatch starts a namespace on the run's network, with the ports that
// what runs in it would have published itself.
func (c *controlImage) startEgressWatch(t *testing.T, name string, publish ...string) *egressWatch {
	t.Helper()
	w := &egressWatch{name: c.project + "-" + name + "-egress", image: c.image, bin: "/work/egresswatch"}
	w.bin = c.path(t, filepath.Join(c.work, "egresswatch"))
	root := repoRoot(t)
	arch := strings.TrimSpace(runCmdOutput(t, root, nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	runCmd(t, root, []string{"GOOS=linux", "GOARCH=" + arch, "CGO_ENABLED=0"},
		"go", "build", "-o", filepath.Join(c.work, "egresswatch"), "./test/e2e/egresswatch")
	for _, subnet := range strings.Fields(runCmdOutput(t, root, nil, "docker", "network", "inspect", "-f",
		"{{range .IPAM.Config}}{{.Subnet}} {{end}}", c.network)) {
		w.subnets = append(w.subnets, netip.MustParsePrefix(subnet))
	}
	args := []string{"run", "-d", "--name", w.name, "--network", c.network, "--network-alias", name, "--user", "0",
		"--cap-drop", "ALL", "--cap-add", "NET_RAW", "--read-only", "-v", c.work + ":" + containerWorkDir + ":ro",
		"--entrypoint", w.bin}
	for _, p := range publish {
		args = append(args, "-p", p)
	}
	runCmd(t, root, nil, "docker", append(args, c.image)...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", w.name).Run() })
	waitFor(t, "the egress watch", 30*time.Second, func() bool { return len(w.contacts(t)) > 0 })
	return w
}

func (w *egressWatch) contacts(t *testing.T) []string {
	t.Helper()
	return strings.Split(strings.TrimSpace(runCmdOutput(t, ".", nil, "docker", "logs", w.name)), "\n")
}

// outside returns the contacts that left the run's own containers: an address off
// its network, or a name that the configuration does not hold.
func (w *egressWatch) outside(t *testing.T, configuration string) (out []string) {
	t.Helper()
	for _, line := range w.contacts(t) {
		what, to, _ := strings.Cut(line, " ")
		inside := what == "watching"
		switch what {
		case "dns":
			inside = to != "" && strings.Contains(configuration, to)
		case "tcp", "udp", "icmp":
			host := to
			if at, err := netip.ParseAddrPort(to); err == nil {
				host = at.Addr().String()
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				inside = ip.IsLoopback() || ip.IsMulticast()
				for _, subnet := range w.subnets {
					inside = inside || subnet.Contains(ip)
				}
			}
		}
		if !inside {
			out = append(out, line)
		}
	}
	return out
}

// staysInside fails when anything in the namespace tried to leave
// (docs/guardrails.md G7-2). It then makes one attempt of each kind itself, so an
// empty list can only mean that nothing was tried.
func (w *egressWatch) staysInside(t *testing.T, who, configuration string) {
	t.Helper()
	if out := w.outside(t, configuration); len(out) != 0 {
		t.Fatalf("%s tried to leave its network by default: %s", who, strings.Join(out, ", "))
	}
	var reached []string
	for _, line := range w.contacts(t)[1:] {
		if !strings.Contains(line, " 127.0.0.") { // Docker's resolver answers there, on a new port each time
			reached = append(reached, line)
		}
	}
	t.Logf("%s reached only its own services: %s", who, strings.Join(reached, ", "))
	runCmd(t, ".", nil, "docker", "run", "--rm", "--network", "container:"+w.name,
		"--volumes-from", w.name, "--entrypoint", w.bin, w.image, "-poke")
	waitFor(t, "the watch to see a planted attempt", 10*time.Second, func() bool {
		seen := strings.Join(w.outside(t, configuration), "\n")
		return strings.Contains(seen, "tcp 192.0.2.1:9") && strings.Contains(seen, "dns phone-home.invalid")
	})
}

// proveAgentStaysInside runs the same enrolled agent once more, in a container
// inside an egress watch, until it delivers a new result. It returns that
// result's time.
func proveAgentStaysInside(t *testing.T, root string, ctl *controlImage, config string, latest func() (time.Time, bool)) time.Time {
	t.Helper()
	watch := ctl.startEgressWatch(t, "agent")
	arch := strings.TrimSpace(runCmdOutput(t, root, nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	binary, file := filepath.Join(ctl.work, "probectl-agent-linux"), filepath.Join(ctl.work, "canary-agent-container.yaml")
	runCmd(t, root, []string{"GOOS=linux", "GOARCH=" + arch, "CGO_ENABLED=0"}, "go", "build", "-o", binary, "./cmd/probectl-agent")
	writeFile(t, file, config)
	before, _ := latest()
	name := ctl.project + "-agent"
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("---- containerized agent log tail ----\n%s", containerLogTail(name))
		}
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
	runCmd(t, root, nil, "docker", "run", "-d", "--name", name, "--network", "container:"+watch.name,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:size=16m,mode=1777",
		"-v", ctl.work+":"+containerWorkDir, "--entrypoint", ctl.path(t, binary), ctl.image, "-config", ctl.path(t, file))
	var observed time.Time
	waitFor(t, "the containerized agent to deliver a newer result", 60*time.Second, func() bool {
		var ok bool
		observed, ok = latest()
		return ok && observed.After(before)
	})
	watch.staysInside(t, "the agent", config)
	runCmd(t, root, nil, "docker", "rm", "-f", name)
	return observed
}
