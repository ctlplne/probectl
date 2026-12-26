// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/ctlplne/probectl/internal/agent"
)

// routesDropIn hands the packaged service where the router on this computer finds it. The config file stays as its
// owner wrote it.
func routesDropIn(listen string) string {
	return `# Written by "probectl-agent routes on". The router on this computer tells its routes
# to this address (BMP). "probectl-agent routes off" takes it back.
[Service]
Environment=PROBECTL_AGENT_ROUTES_LISTEN=` + listen + "\n"
}

func (h joinHost) routesFile() string {
	return filepath.Join(filepath.Dir(h.dropInFile), "routes.conf")
}

// runRoutes lets the packaged agent hear the router on its own computer, or ends that:
//
//	probectl-agent routes on
func runRoutes(args []string, stdout io.Writer, host joinHost) error {
	fs := flag.NewFlagSet("routes", flag.ContinueOnError)
	listen := fs.String("listen", agent.DefaultRoutesListen, "the address on this computer that the router connects to")
	if len(args) == 0 {
		return errors.New(`routes: say "on" or "off"`)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("routes: %q is not understood", fs.Arg(0))
	}
	switch args[0] {
	case "off":
		if err := os.Remove(host.routesFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("routes: this needs root (sudo): %w", err)
		}
		if err := host.restart(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "The agent does not take routes any more. Remove the BMP target from the router, too.")
		return nil
	case "on":
	default:
		return errors.New(`routes: say "on" or "off"`)
	}
	if err := (agent.RoutesConfig{Listen: *listen}).Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(host.configFile); err != nil {
		return fmt.Errorf("routes: this computer has no agent yet; join it first, with --routes: %w", err)
	}
	_, gid, err := accountIDs(host.account)
	if err != nil {
		return err
	}
	if err := writeOwned(host.routesFile(), routesDropIn(*listen), 0o644, host.admin, gid); err != nil {
		return err
	}
	if err := host.restart(); err != nil {
		return err
	}
	for deadline := time.Now().Add(host.wait); time.Now().Before(deadline); time.Sleep(host.wait / 90) {
		if conn, err := net.DialTimeout("tcp", *listen, time.Second); err == nil {
			_ = conn.Close()
			tellTheRouter(stdout, *listen)
			return nil
		}
	}
	return fmt.Errorf("routes: %s does not listen on %s. Its log says why: journalctl -u %s -n 20", host.service, *listen, host.service)
}

// tellTheRouter says what is left to do, in the words of the most common router on Linux. What the router chose comes
// first: told later, FRRouting 10.3 leaves out its choices until something changes.
func tellTheRouter(stdout io.Writer, listen string) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil {
		return
	}
	fmt.Fprintf(stdout, `The agent waits for the router on %s. Now let the router connect to it. For FRRouting:

  sudo vtysh -c 'configure terminal' -c 'router bgp' -c 'bmp targets probectl' \
    -c 'bmp monitor ipv4 unicast loc-rib' -c 'bmp monitor ipv6 unicast loc-rib'

  sudo vtysh -c 'configure terminal' -c 'router bgp' -c 'bmp targets probectl' \
    -c 'bmp monitor ipv4 unicast post-policy' -c 'bmp monitor ipv6 unicast post-policy' \
    -c 'bmp connect %s port %d min-retry 1000 max-retry 30000' -c 'end' -c 'write memory'

An older FRRouting, such as 8.4, answers "Unknown command" to the first one. Go on with the second: only which of its
routes the router uses stays unknown. If it does not know the word bmp at all, add "-M bmp" to bgpd_options in
/etc/frr/daemons and restart it.
The console shows the router under Planes, BGP within a minute.
`, listen, addr.Addr(), addr.Port())
}
