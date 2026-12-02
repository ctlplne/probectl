// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store/chclient"
)

// WithExplorerInterfaces attaches tenant-scoped device metadata at startup.
func (c *ClickHouse) WithExplorerInterfaces(source ExplorerInterfaceSource) *ClickHouse {
	c.explorerInterfaces = source
	return c
}

// explorerQueryRows is the common bounded POST transport for structured plans.
// Bound values never appear in an HTTP URL, diagnostic body or public error.
func (c *ClickHouse) explorerQueryRows(ctx context.Context, target Target, lane chclient.ReadLane, tenant, sql string, params chParams, external ...explorerExternalData) ([]map[string]any, error) {
	sql, responseLimit, err := batchQueryLimits(ctx, tenant, sql)
	if err != nil {
		return nil, err
	}
	remaining := explorerBudgetFor(ctx).MemoryBytes / 4
	seen := map[explorerExternalKind]bool{}
	for _, data := range external {
		if _, _, err := data.specification(); err != nil {
			return nil, err
		}
		if seen[data.kind] {
			return nil, ErrTagQueryScope
		}
		seen[data.kind] = true
		if int64(len(data.rows)) > remaining {
			return nil, ErrExplorerBudget
		}
		remaining -= int64(len(data.rows))
	}
	// Multipart keeps bounded filter/metadata values out of URLs. It also avoids
	// the HTTP URI ceiling for a large, but permitted, interface-name mapping.
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("query", sql+" FORMAT JSONEachRow"); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := form.WriteField("param_"+key, params[key]); err != nil {
			return nil, err
		}
	}
	for _, data := range external {
		name, _, _ := data.specification()
		part, err := form.CreateFormFile(name, name)
		if err != nil {
			return nil, err
		}
		if _, err := part.Write(data.rows); err != nil {
			return nil, err
		}
	}
	if err := form.Close(); err != nil {
		return nil, err
	}
	endpoint := c.laneBase(lane, target.BaseURL) + "/?" + tenantSettingName + "=" + url.QueryEscape(tenant) + "&wait_end_of_query=1"
	for _, data := range external {
		name, structure, _ := data.specification()
		endpoint += "&" + name + "_format=JSONEachRow&" + name + "_structure=" + url.QueryEscape(structure)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", form.FormDataContentType())
	response, err := lane.Conn.DoBudgetedQuery(lane.Key, request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, err := chclient.ReadResponseBodyBounded(response.Body, responseLimit)
	if err != nil {
		return nil, err
	}
	if response.StatusCode/100 != 2 {
		// Server errors can contain SQL or literal values. Public errors/logs use
		// only the code; never echo the raw ClickHouse body or bound metadata.
		code := response.Header.Get("X-ClickHouse-Exception-Code")
		if code == "158" || code == "159" || code == "160" || code == "202" || code == "241" || code == "307" || code == "396" || code == "191" {
			return nil, ErrExplorerBudget
		}
		if code == "395" && seen[externalSeasonalClocks] && seen[externalSeasonalWindows] {
			// ClickHouse may frame the code with extra request metadata. Match
			// the first exception message without forwarding any returned text.
			_, message, _ := bytes.Cut(raw, []byte("DB::Exception: "))
			if bytes.HasPrefix(message, []byte(seasonalMembershipBudgetMessage)) {
				return nil, ErrExplorerBudget
			}
		}
		return nil, fmt.Errorf("flow query store status %d (code %s)", response.StatusCode, code)
	}
	// ClickHouse does not track every small allocation against max_memory_usage.
	// The response is resident before decoding, so reject it when it alone exceeds
	// the remaining query memory budget, without exposing any partial rows.
	if int64(len(raw)) > explorerBudgetFor(ctx).MemoryBytes {
		return nil, ErrExplorerBudget
	}
	if err := chargeBatchResponse(ctx, tenant, response.Header, int64(len(raw))); err != nil {
		return nil, err
	}
	rows, err := chclient.Decode(raw)
	if err != nil {
		return nil, errors.New("flow query store returned an invalid response")
	}
	return rows, nil
}

// Compiled queries materialize these code-owned columns once at the scoped
// input. Repeating the full formatter in every predicate exceeds parser limits.
func explorerAddressExpr(column string) string {
	return "__probectl_address_" + column
}

func explorerCanonicalAddressSQL(column string) string {
	canonical := "ifNull(toString(toIPv6OrNull(" + column + "))," + column + ")"
	// ClickHouse also prints IPv4-compatible ordinary IPv6 in dotted form.
	// Go's netip uses two hex words there, while true mapped addresses unmap.
	tail := "substring(" + canonical + ",3)"
	number := "IPv4StringToNumOrDefault(" + tail + ")"
	compatible := "concat('::'," + explorerAddressHexWord("bitShiftRight("+number+",16)") + ",':'," + explorerAddressHexWord("bitAnd("+number+",65535)") + ")"
	mapped := "replaceRegexpOne(" + canonical + ",'^::ffff:([0-9]+[.][0-9]+[.][0-9]+[.][0-9]+)$','\\\\1')"
	return "if(startsWith(" + canonical + ",'::') AND isIPv4String(" + tail + ")," + compatible + "," + mapped + ")"
}

func explorerAddressHexWord(number string) string {
	return "replaceRegexpOne(lower(hex(toUInt16(" + number + "))),'^0+([0-9a-f])','\\\\1')"
}

func explorerFieldExprWithParams(field flow.QueryField, params chParams) string {
	if field.Derived == "tenant_tag" {
		if params == nil || field.TagID == "" || field.TagKey == "" {
			return "''"
		}
		name := "tag_key_" + strings.ReplaceAll(field.TagID, "-", "")
		if subject, key, qualified := strings.Cut(field.TagKey, "."); qualified {
			name += "_" + subject
			switch subject {
			case "in_interface", "out_interface":
				column := "in_if"
				if subject == "out_interface" {
					column = "out_if"
				}
				params[name] = key
				return "ifNull(tag_values[concat('interface.',toString(" + column + "),'.',{" + name + ":String})],'')"
			case "src_prefix", "dst_prefix":
				params[name] = key
				return prefixTagValueSQL(subject, name)
			case "device", "agent":
			default:
				return "''"
			}
		}
		params[name] = field.TagKey
		return "ifNull(tag_values[{" + name + ":String}],'')"
	}
	column := field.Column
	switch field.Derived {
	case "flow_routing":
		return routingQueryFieldSQL(field, params)
	case "flow_kubernetes":
		if _, _, ok := flow.KubernetesQueryField(field.Name); ok && params != nil {
			parameter := "kube_field_" + field.Name
			params[parameter] = field.Name
			return "nullIf(kube.kube_values[{" + parameter + ":String}],'')"
		}
		return "CAST(NULL,'Nullable(String)')"
	case "in_if_role":
		return "ifNull(nullIf(in_roles.role_value,''),'other')"
	case "out_if_role":
		return "ifNull(nullIf(out_roles.role_value,''),'other')"
	case "src_prefix", "dst_prefix":
		address := explorerAddressExpr(column)
		return "if(isIPv4String(" + address + "),concat(toString(tupleElement(IPv4CIDRToRange(toIPv4OrDefault(" + address + "),{prefix4:UInt8}),1)),'/',toString({prefix4:UInt8})),if(isIPv6String(" + address + "),concat(toString(tupleElement(IPv6CIDRToRange(toIPv6OrDefault(" + address + "),{prefix6:UInt8}),1)),'/',toString({prefix6:UInt8})),''))"
	case "dscp":
		return "bitShiftRight(tos,2)"
	case "tcp_flag_names":
		return "if(tcp_flags=0,'NONE',arrayStringConcat(arrayMap(x->x.1,arrayFilter(x->bitAnd(tcp_flags,x.2)!=0,[('FIN',1),('SYN',2),('RST',4),('PSH',8),('ACK',16),('URG',32),('ECE',64),('CWR',128)])),','))"
	case "in_if_name", "out_if_name":
		return "if(arrayFirst(x->x.1=exporter AND x.2=" + column + ",JSONExtract({interfaces:String},'Array(Tuple(String, UInt32, String))')).3!='',arrayFirst(x->x.1=exporter AND x.2=" + column + ",JSONExtract({interfaces:String},'Array(Tuple(String, UInt32, String))')).3,concat('unmapped:',exporter,'#',toString(" + column + ")))"
	}
	if field.Type == flow.QueryAddress {
		return explorerAddressExpr(column)
	}
	return column
}

func explorerGroupExprWithParams(field flow.QueryField, params chParams) string {
	expression := explorerFieldExprWithParams(field, params)
	if field.Type == flow.QueryTimestamp {
		return "concat(formatDateTime(" + expression + ",'%Y-%m-%dT%H:%i:%S','UTC'),if(toUnixTimestamp64Milli(" + expression + ")%1000=0,'',concat('.',replaceRegexpOne(leftPad(toString(toUnixTimestamp64Milli(" + expression + ")%1000),3,'0'),'0+$',''))),'Z')"
	}
	return "ifNull(toString(" + expression + "),'')"
}

func explorerPredicateSQL(predicate flow.QueryPredicate, index int, params chParams) (string, error) {
	return explorerPredicateSQLWithVocabulary(predicate, index, params, flow.QueryVocabulary{})
}

func explorerPredicateSQLWithVocabulary(predicate flow.QueryPredicate, index int,
	params chParams, vocabulary flow.QueryVocabulary) (string, error) {
	field, ok := vocabulary.Lookup(predicate.Field)
	if !ok {
		return "", errors.New("unsupported flow field")
	}
	expression := explorerFieldExprWithParams(field, params)
	result, err := explorerPredicateExpressionSQL(predicate, index, params, field, expression)
	if err == nil && field.Derived == "flow_routing" && field.Type == flow.QueryUnsigned {
		// Match the in-memory predicate's two-valued result before a nested
		// exclude/NOT is applied. SQL NULL must not erase unknown traffic.
		result = "ifNull(" + result + ",0)"
	}
	return result, err
}

func explorerPredicateExpressionSQL(predicate flow.QueryPredicate, index int, params chParams, field flow.QueryField, expression string) (string, error) {
	typ := "String"
	if field.Derived == "flow_kubernetes" && flow.KubernetesMatchesUnknown(predicate) {
		expression = "ifNull(" + expression + ",'')"
	}
	if field.Type == flow.QueryUnsigned {
		typ = "UInt64"
		if field.Derived == "flow_routing" && (predicate.Op == flow.QueryEqual || predicate.Op == flow.QueryNotEqual || predicate.Op == flow.QueryIn || predicate.Op == flow.QueryNotIn) {
			// Blank is unknown; decimal zero remains a real, distinct value.
			// Values were canonicalized to exact uint32 decimal or blank.
			expression = "ifNull(toString(" + expression + "),'')"
			typ = "String"
		}
	}
	if field.Type == flow.QueryTimestamp {
		typ = "DateTime64(9,'UTC')"
	}
	bound := []string{}
	for i, value := range predicate.Values {
		name := fmt.Sprintf("filter_%d_%d", index, i)
		if field.Type == flow.QueryTimestamp {
			ts, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return "", err
			}
			value = ts.Format("2006-01-02 15:04:05.999999999")
		}
		params[name] = value
		bound = append(bound, "{"+name+":"+typ+"}")
	}
	join := func(op string) string {
		parts := []string{}
		for _, v := range bound {
			parts = append(parts, expression+op+v)
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	}
	switch predicate.Op {
	case flow.QueryContains, flow.QueryNotContains:
		op := ">0"
		if predicate.Op == flow.QueryNotContains {
			op = "=0"
		}
		return "positionCaseInsensitiveUTF8(toString(" + expression + ")," + bound[0] + ")" + op, nil
	case flow.QueryRegex, flow.QueryNotRegex:
		result := "match(toString(" + expression + ")," + bound[0] + ")"
		if predicate.Op == flow.QueryNotRegex {
			result = "NOT " + result
		}
		return result, nil
	case flow.QueryGreater:
		return "(" + expression + ">" + bound[0] + ")", nil
	case flow.QueryLess:
		return "(" + expression + "<" + bound[0] + ")", nil
	case flow.QueryBitAnd:
		column := expression
		if field.Type == flow.QueryFlags {
			column = "tcp_flags"
			name := fmt.Sprintf("bit_mask_%d", index)
			params[name] = predicate.Values[0]
			return "bitAnd(" + column + ",{" + name + ":UInt8})!=0", nil
		}
		return "bitAnd(" + column + "," + bound[0] + ")!=0", nil
	case flow.QueryEqual, flow.QueryIn:
		return join("="), nil
	case flow.QueryNotEqual, flow.QueryNotIn:
		return "NOT " + join("="), nil
	case flow.QueryBetween:
		return "(" + expression + ">=" + bound[0] + " AND " + expression + "<=" + bound[1] + ")", nil
	case flow.QueryNotBetween:
		return "NOT (" + expression + ">=" + bound[0] + " AND " + expression + "<=" + bound[1] + ")", nil
	case flow.QueryCIDR, flow.QueryNotCIDR:
		parts := []string{}
		for _, v := range bound {
			parts = append(parts, "("+expression+"!='' AND isIPAddressInRange(if("+expression+"='','0.0.0.0',"+expression+"),"+v+"))")
		}
		result := "(" + strings.Join(parts, " OR ") + ")"
		if predicate.Op == flow.QueryNotCIDR {
			result = "NOT " + result
		}
		return result, nil
	case flow.QueryHasAnyFlag, flow.QueryHasNoFlag:
		mask := 0
		for _, name := range predicate.Values {
			for bit, flag := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"} {
				if name == flag {
					mask |= 1 << bit
				}
			}
		}
		name := fmt.Sprintf("flag_mask_%d", index)
		params[name] = strconv.Itoa(mask)
		op := "!="
		if predicate.Op == flow.QueryHasNoFlag {
			op = "="
		}
		return "bitAnd(tcp_flags,{" + name + ":UInt8})" + op + "0", nil
	default:
		return "", errors.New("unsupported flow operator")
	}
}

var explorerTablePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)
