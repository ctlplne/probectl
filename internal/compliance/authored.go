// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Tenant-authored policies. A tenant declares its own segmentation policies, and
// they judge only that tenant's traffic, beside the deployment's policy files
// where a deployment may have any.

// Limits of one authored policy. A flow is checked against every zone and rule.
const (
	maxAuthoredZones    = 100
	maxAuthoredCIDRs    = 1000
	maxAuthoredRules    = 200
	maxAuthoredText     = 500
	maxAuthoredMappings = 20
)

var authoredName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateAuthored checks a policy that a tenant wrote, with the same parser as a
// policy file, and returns it ready to judge traffic.
func ValidateAuthored(p Policy) (Policy, error) {
	refuse := func(format string, args ...any) (Policy, error) {
		return Policy{}, fmt.Errorf("compliance: "+format, args...)
	}
	if !authoredName.MatchString(p.Name) {
		return refuse("a policy name holds 1 to 63 lower-case letters, digits and dashes")
	}
	if len(p.Zones) > maxAuthoredZones || len(p.Rules) > maxAuthoredRules {
		return refuse("a policy holds at most %d zones and %d rules", maxAuthoredZones, maxAuthoredRules)
	}
	cidrs := 0
	for _, zone := range p.Zones {
		cidrs += len(zone.CIDRs)
		if !plainText(zone.Name) {
			return refuse("a zone name is at most %d characters on one line", maxAuthoredText)
		}
	}
	if cidrs > maxAuthoredCIDRs {
		return refuse("a policy holds at most %d address ranges", maxAuthoredCIDRs)
	}
	for _, rule := range p.Rules {
		if !plainText(rule.ID) || !plainText(rule.Description) || len(rule.Frameworks) > maxAuthoredMappings {
			return refuse("a rule's texts are at most %d characters on one line, with at most %d framework mappings", maxAuthoredText, maxAuthoredMappings)
		}
		for framework, control := range rule.Frameworks {
			if framework == "" || !plainText(framework) || !plainText(control) {
				return refuse("a framework mapping is at most %d characters on one line", maxAuthoredText)
			}
		}
	}
	raw, err := yaml.Marshal(p)
	if err != nil {
		return refuse("the policy cannot be stored: %w", err)
	}
	return ParsePolicy(raw)
}

func plainText(s string) bool {
	return len(s) <= maxAuthoredText && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// SetTenantPolicies replaces the policies that tenant wrote and reports whether
// they changed. A change starts the tenant's verdicts anew: where stored flows can
// be read back, a rebuild judges them by the new policies up to now and live
// traffic counts from now; without them only what a changed policy had counted is
// dropped.
func (e *Engine) SetTenantPolicies(tenant string, policies []Policy) bool {
	if tenant == "" {
		return false
	}
	policies = clonePolicies(policies)
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.authored[tenant]
	if slices.EqualFunc(old, policies, func(a, b Policy) bool { return reflect.DeepEqual(a, b) }) {
		return false
	}
	if len(policies) == 0 {
		delete(e.authored, tenant)
	} else {
		e.authored[tenant] = policies
	}
	e.version[tenant]++
	if !e.handover.IsZero() {
		delete(e.tenants, tenant)
		e.since[tenant] = e.clock().UTC()
		return true
	}
	for _, p := range slices.Concat(old, policies) {
		if !slices.ContainsFunc(old, func(q Policy) bool { return reflect.DeepEqual(p, q) }) ||
			!slices.ContainsFunc(policies, func(q Policy) bool { return reflect.DeepEqual(p, q) }) {
			e.tenant(tenant).forget(p.Name)
		}
	}
	return true
}

func (ts *tenantState) forget(policy string) {
	for key := range ts.rules {
		if strings.HasPrefix(key, policy+"|") {
			delete(ts.rules, key)
		}
	}
	for key := range ts.zonesSeen {
		if strings.HasPrefix(key, policy+"|") {
			delete(ts.zonesSeen, key)
		}
	}
}

// PolicyVersion counts the changes of tenant's own policies, so that a rebuild
// runs again after each.
func (e *Engine) PolicyVersion(tenant string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.version[tenant]
}

// DeploymentPolicies are the names that the deployment's own policies hold for
// tenant.
func (e *Engine) DeploymentPolicies(tenant string) map[string]bool {
	names := map[string]bool{}
	for _, p := range e.deploymentPolicies(tenant) {
		names[p.Name] = true
	}
	return names
}

func (e *Engine) deploymentPolicies(tenant string) []Policy {
	if e.tenantPolicies != nil {
		return e.tenantPolicies[tenant]
	}
	return e.policies
}

// handoverFor is when tenant's flow-plane traffic began to count live. The caller
// holds e.mu.
func (e *Engine) handoverFor(tenant string) time.Time {
	if at := e.since[tenant]; at.After(e.handover) {
		return at
	}
	return e.handover
}
