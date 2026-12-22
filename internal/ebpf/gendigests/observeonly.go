// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"fmt"
	"maps"
	"slices"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// observers are the kernel helpers a shipped program may call: they read the
// kernel and write to the program's own maps and ring buffers. The list is
// closed. A program that needs another helper stops the build here, and adding
// it is a decision about docs/guardrails.md G7-8: these programs observe, and
// nothing they do can change traffic, a process or memory.
var observers = map[asm.BuiltinFunc]bool{
	asm.FnMapLookupElem:              true,
	asm.FnMapUpdateElem:              true,
	asm.FnMapDeleteElem:              true,
	asm.FnProbeRead:                  true,
	asm.FnProbeReadStr:               true,
	asm.FnProbeReadKernel:            true,
	asm.FnProbeReadKernelStr:         true,
	asm.FnProbeReadUser:              true,
	asm.FnProbeReadUserStr:           true,
	asm.FnKtimeGetNs:                 true,
	asm.FnGetSmpProcessorId:          true,
	asm.FnGetCurrentPidTgid:          true,
	asm.FnGetCurrentUidGid:           true,
	asm.FnGetCurrentComm:             true,
	asm.FnGetCurrentTask:             true,
	asm.FnGetCurrentCgroupId:         true,
	asm.FnSockFromFile:               true,
	asm.FnRingbufReserve:             true,
	asm.FnRingbufSubmit:              true,
	asm.FnRingbufDiscard:             true,
	asm.FnRingbufOutput:              true,
	asm.FnRingbufQuery:               true,
	asm.FnPerfEventOutput:            true,
	asm.FnSeqWrite:                   true, // an iterator's own output file
	asm.FnGetFuncIp:                  true,
	asm.FnGetAttachCookie:            true,
	asm.FnGetNsCurrentPidTgid:        true,
	asm.FnGetCurrentAncestorCgroupId: true,
}

// observeOnly checks one compiled object: every program attaches to an
// observation hook, and every call it makes is on the list. It reads the
// compiled instructions, so it also sees what a macro or a header brought in.
func observeOnly(spec *cebpf.CollectionSpec) error {
	if len(spec.Programs) == 0 {
		return fmt.Errorf("it holds no program")
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		program := spec.Programs[name]
		if !observationHook(program) {
			return fmt.Errorf("program %s attaches as %s/%s, which is not an observation hook", name, program.Type, program.AttachType)
		}
		for i := range program.Instructions {
			ins := &program.Instructions[i]
			switch {
			case ins.IsKfuncCall():
				return fmt.Errorf("program %s calls the kernel function %s directly", name, ins.Reference())
			case ins.IsBuiltinCall() && !observers[asm.BuiltinFunc(ins.Constant)]:
				return fmt.Errorf("program %s calls %s, which is not on the observe-only list", name, asm.BuiltinFunc(ins.Constant))
			}
		}
	}
	return nil
}

// observationHook reports whether a program can only watch. A fentry, fexit or
// iterator program shares its type with fmod_ret, which changes what a kernel
// function returns, so the attach type decides.
func observationHook(p *cebpf.ProgramSpec) bool {
	switch p.Type {
	case cebpf.TracePoint, cebpf.RawTracepoint, cebpf.Kprobe:
		return true
	case cebpf.Tracing:
		return slices.Contains([]cebpf.AttachType{cebpf.AttachTraceFEntry, cebpf.AttachTraceFExit, cebpf.AttachTraceIter, cebpf.AttachTraceRawTp}, p.AttachType)
	default:
		return false
	}
}
