// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package siem

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// Trouble is why the SIEM did not take what was sent, in a word for each cause that somebody can
// do something about.
type Trouble string

const (
	TroubleCertificate Trouble = "certificate"      // its certificate is not one that this server trusts
	TroubleName        Trouble = "name_not_found"   // its name leads nowhere
	TroubleRefused     Trouble = "refused"          // nothing listens at the address
	TroubleTimeout     Trouble = "timeout"          // it did not answer in time
	TroubleNetwork     Trouble = "network"          // it could not be reached for another reason
	TroubleStatus      Trouble = "http_status"      // it answered with an error
	TroubleReceipt     Trouble = "not_acknowledged" // it did not say that it has every event
)

// SendError is a delivery that failed. It never names the destination: a URL can hold a credential
// outside the Authorization header.
type SendError struct {
	Trouble Trouble
	Status  int // with TroubleStatus
}

func (e *SendError) Error() string {
	switch e.Trouble {
	case TroubleStatus:
		return fmt.Sprintf("siem: delivery returned HTTP %d", e.Status)
	case TroubleReceipt:
		return "siem: the receipt does not acknowledge every event"
	default:
		return "siem: delivery transport failed: " + string(e.Trouble)
	}
}

func transportTrouble(err error) *SendError {
	var name *net.DNSError
	var slow net.Error
	switch {
	case crypto.IsCertificateError(err):
		return &SendError{Trouble: TroubleCertificate}
	case errors.As(err, &name):
		return &SendError{Trouble: TroubleName}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &SendError{Trouble: TroubleRefused}
	case errors.As(err, &slow) && slow.Timeout():
		return &SendError{Trouble: TroubleTimeout}
	default:
		return &SendError{Trouble: TroubleNetwork}
	}
}

// Failing is a destination that has not taken anything since a time.
type Failing struct {
	SendError
	Since time.Time
}

// note remembers why deliveries fail, until one succeeds.
func (fw *Forwarder) note(err error) {
	var failed *SendError
	if !errors.As(err, &failed) {
		if err == nil {
			fw.failing.Store(nil)
		}
		return
	}
	now := &Failing{SendError: *failed, Since: time.Now()}
	if before := fw.failing.Load(); before != nil {
		now.Since = before.Since
	}
	fw.failing.Store(now)
}

// Failing returns why the last delivery failed, or nil after one that succeeded.
func (fw *Forwarder) Failing() *Failing { return fw.failing.Load() }
