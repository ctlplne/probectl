// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/agent"
)

// Whoever has an agent beside a router needs one command on that computer, and is told what to say to the router.
func TestTheAgentTakesTheRoutesOfTheRouterBesideIt(t *testing.T) {
	host, _ := joinTestHost(t, true)
	var ran []string
	service := func(listens bool) { // what it does after a restart
		ran = nil
		host.run = func(name string, args ...string) error {
			if ran = append(ran, strings.Join(append([]string{name}, args...), " ")); !listens || args[0] != "restart" {
				return nil
			}
			setting, err := os.ReadFile(host.routesFile())
			if err != nil {
				return err
			}
			_, address, _ := strings.Cut(string(setting), "PROBECTL_AGENT_ROUTES_LISTEN=")
			listener, err := net.Listen("tcp", strings.TrimSpace(address))
			if err == nil {
				t.Cleanup(func() { _ = listener.Close() })
			}
			return err
		}
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	_ = free.Close()
	_, port, _ := net.SplitHostPort(address)

	var out bytes.Buffer
	if err := runRoutes([]string{"on"}, &out, host); err == nil || !strings.Contains(err.Error(), "join it first") {
		t.Fatalf("without an agent: %v", err)
	}
	if err := runJoin([]string{"--server", "https://control.example", "--ca-pin", strings.Repeat("ab", 32), "--routes"}, strings.NewReader(joinTestToken), &out, host); err != nil {
		t.Fatal(err)
	}
	if setting, err := os.ReadFile(host.routesFile()); err != nil || string(setting) != routesDropIn(agent.DefaultRoutesListen) || !strings.Contains(out.String(), "bmp connect 127.0.0.1 port 1790") {
		t.Fatalf("joined with --routes: %q (%v), and the person reads %q", setting, err, out.String())
	}

	out.Reset()
	service(false)
	if err := runRoutes([]string{"on", "--listen", address}, &out, host); err == nil || !strings.Contains(err.Error(), "journalctl -u probectl-agent") {
		t.Fatalf("a service that does not listen: %v", err)
	}
	service(true)
	if err := runRoutes([]string{"on", "--listen", address}, &out, host); err != nil {
		t.Fatal(err)
	}
	if want := "systemctl daemon-reload; systemctl enable probectl-agent; systemctl restart probectl-agent"; strings.Join(ran, "; ") != want {
		t.Errorf("ran %q, want %q", ran, want)
	}
	if !strings.Contains(out.String(), "bmp connect 127.0.0.1 port "+port+" ") {
		t.Errorf("the person reads %q", out.String())
	}
	for _, args := range [][]string{nil, {"maybe"}, {"on", "--listen", "0.0.0.0:1790"}, {"on", "off"}} {
		if err := runRoutes(args, &out, host); err == nil {
			t.Errorf("%q was taken", args)
		}
	}
	service(false)
	if err := runRoutes([]string{"off"}, &out, host); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(host.routesFile()); !errors.Is(err, os.ErrNotExist) {
		t.Error("the setting is still there")
	}
}
