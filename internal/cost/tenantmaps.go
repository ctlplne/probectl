// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

// TenantMaps is one tenant's own zone, owner and budget maps (FX-48, F41), in
// the wire formats of PROBECTL_COST_ZONES, PROBECTL_COST_SERVICES and
// PROBECTL_COST_BUDGETS. Bound to one tenant, they cannot cross-attribute
// another tenant's traffic, so every deployment profile accepts them.
type TenantMaps struct {
	Zones    string `json:"zones"`
	Services string `json:"services"`
	Budgets  string `json:"budgets"`
}

// TenantRules is a tenant's validated maps (ParseTenantMaps).
type TenantRules struct {
	mapper  *Mapper
	budgets []Budget
	set     bool
}

// ParseTenantMaps validates a tenant's maps with the deployment's parsers. All
// three empty is valid and means "no maps of its own".
func ParseTenantMaps(m TenantMaps) (TenantRules, error) {
	zones, err := ParseZoneRules(m.Zones)
	if err != nil {
		return TenantRules{}, err
	}
	owners, err := ParseOwnerRules(m.Services)
	if err != nil {
		return TenantRules{}, err
	}
	budgets, err := ParseBudgets(m.Budgets)
	if err != nil {
		return TenantRules{}, err
	}
	if len(zones) == 0 && len(owners) == 0 && len(budgets) == 0 {
		return TenantRules{}, nil
	}
	return TenantRules{mapper: NewMapper(zones, owners), budgets: budgets, set: true}, nil
}

// SetTenantRules replaces tenant's own maps. Rules with nothing set return the
// tenant to the deployment's maps. Totals already counted stay as they were;
// later flows use the new maps.
func (e *Engine) SetTenantRules(tenant string, rules TenantRules) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !rules.set {
		delete(e.tenantRules, tenant)
		return
	}
	e.tenantRules[tenant] = rules
}

// rulesFor is tenant's own maps when it has any, else the deployment's. The
// caller holds e.mu.
func (e *Engine) rulesFor(tenant string) (*Mapper, []Budget) {
	if rules, ok := e.tenantRules[tenant]; ok {
		return rules.mapper, rules.budgets
	}
	return e.mapper, e.budgets
}
