// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestObserveOnlyReadsTheCompiledProgram(t *testing.T) {
	object := func(kind cebpf.ProgramType, attach cebpf.AttachType, calls ...asm.BuiltinFunc) *cebpf.CollectionSpec {
		var ins asm.Instructions
		for _, call := range calls {
			ins = append(ins, call.Call())
		}
		ins = append(ins, asm.Mov.Imm(asm.R0, 0), asm.Return())
		return &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{"watch": {Name: "watch", Type: kind, AttachType: attach, Instructions: ins}}}
	}
	for name, good := range map[string]*cebpf.CollectionSpec{
		"a tracepoint":     object(cebpf.TracePoint, cebpf.AttachNone, asm.FnMapLookupElem, asm.FnRingbufReserve, asm.FnRingbufSubmit),
		"a user probe":     object(cebpf.Kprobe, cebpf.AttachNone, asm.FnProbeReadUser),
		"a fexit program":  object(cebpf.Tracing, cebpf.AttachTraceFExit, asm.FnGetCurrentPidTgid),
		"a socket listing": object(cebpf.Tracing, cebpf.AttachTraceIter, asm.FnSockFromFile),
	} {
		if err := observeOnly(good); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
	for name, bad := range map[string]struct {
		spec *cebpf.CollectionSpec
		says string
	}{
		"writes to a process":           {object(cebpf.Kprobe, cebpf.AttachNone, asm.FnMapLookupElem, asm.FnProbeWriteUser), "ProbeWriteUser"},
		"redirects a packet":            {object(cebpf.TracePoint, cebpf.AttachNone, asm.FnRedirect), "Redirect"},
		"a helper nobody reviewed":      {object(cebpf.TracePoint, cebpf.AttachNone, asm.FnTracePrintk), "not on the observe-only list"},
		"sits in the packet path":       {object(cebpf.XDP, cebpf.AttachNone), "not an observation hook"},
		"changes a function's result":   {object(cebpf.Tracing, cebpf.AttachModifyReturn), "not an observation hook"},
		"decides a security question":   {object(cebpf.LSM, cebpf.AttachLSMMac), "not an observation hook"},
		"an object with nothing inside": {&cebpf.CollectionSpec{}, "no program"},
	} {
		if err := observeOnly(bad.spec); err == nil || !strings.Contains(err.Error(), bad.says) {
			t.Errorf("a program that %s = %v, want a refusal naming %q", name, err, bad.says)
		}
	}
}
