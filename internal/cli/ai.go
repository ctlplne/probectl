// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/i18n"
)

func cmdAI(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "ask" {
		return cmdSurface(cfg, surfaceCommands["ai"], args, stdout, stderr)
	}
	return aiAsk(cfg, args[1:], stdout, stderr)
}

// aiAsk parses every Ask invocation once so the ordinary and local-handoff
// paths accept the same boolean spellings without leaking a specialized flag
// into the generic parser. Either successful path calls the same tenant-scoped
// endpoint exactly once.
func aiAsk(cfg Config, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai ask", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bodyRaw := fs.String("body", "", i18n.T(cfg.Locale, "cli.ai.handoff.body_help", nil))
	handoff := fs.Bool("handoff", false, i18n.T(cfg.Locale, "cli.ai.handoff.flag_help", nil))
	query := queryFlag{}
	fs.Var(&query, "query", i18n.T(cfg.Locale, "cli.ai.handoff.query_help", nil))
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: probectl ai ask [options] \"What is wrong right now?\"")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// A question in plain words gets an answer in plain words; a request body gets the whole answer as JSON.
	inWords := *bodyRaw == "" && len(fs.Args()) > 0
	if inWords {
		if i := slices.IndexFunc(fs.Args(), func(arg string) bool { return strings.HasPrefix(arg, "--") }); i >= 0 {
			fmt.Fprintf(stderr, "put %s before the question\n", fs.Args()[i])
			return 2
		}
		raw, err := json.Marshal(map[string]string{"question": strings.Join(fs.Args(), " ")})
		if err != nil {
			return fail(stderr, err)
		}
		*bodyRaw, args = string(raw), nil
	} else {
		args = fs.Args()
	}
	if !*handoff {
		if len(args) > 0 {
			fmt.Fprintf(stderr, "unexpected args: %s\n", strings.Join(args, " "))
			return 2
		}
		body, err := parseBody(*bodyRaw)
		if err != nil {
			fmt.Fprintln(stderr, "invalid --body: "+err.Error())
			return 2
		}
		if inWords && !cfg.JSON {
			var answer ai.Answer
			if err := newClient(cfg).do(http.MethodPost, withQueryValues("/v1/ai/ask", query), body, &answer); err != nil {
				return fail(stderr, err)
			}
			printAnswer(stdout, answer)
			return 0
		}
		var out any
		if err := newClient(cfg).do(
			http.MethodPost,
			withQueryValues("/v1/ai/ask", query),
			body,
			&out,
		); err != nil {
			return fail(stderr, err)
		}
		return printGeneric(stdout, out, cfg.JSON, http.MethodPost)
	}
	if cfg.JSON {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.json_conflict", nil))
		return 2
	}
	if len(query) > 0 {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.query_conflict", nil))
		return 2
	}
	if len(args) > 0 {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.unexpected", map[string]string{
			"args": strings.Join(args, " "),
		}))
		return 2
	}
	if strings.TrimSpace(*bodyRaw) == "" {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.body_required", nil))
		return 2
	}
	body, err := parseBody(*bodyRaw)
	if err != nil {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.invalid_body", map[string]string{
			"error": err.Error(),
		}))
		return 2
	}
	request, ok := body.(map[string]any)
	if !ok {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.object_required", nil))
		return 2
	}
	question, ok := request["question"].(string)
	if !ok || strings.TrimSpace(question) == "" {
		fmt.Fprintln(stderr, i18n.T(cfg.Locale, "cli.ai.handoff.question_required", nil))
		return 2
	}

	var answer ai.Answer
	if err := newClient(cfg).do(http.MethodPost, "/v1/ai/ask", request, &answer); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprint(stdout, ai.RenderHandoff(answer, cfg.Locale))
	return 0
}

// printAnswer shows an answer as text: what it says, what that rests on, and how sure it is.
func printAnswer(w io.Writer, a ai.Answer) {
	fmt.Fprintln(w, a.RootCause)
	for i, f := range a.Findings {
		if i == 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, "  - "+f.Statement)
	}
	sources := fmt.Sprintf("%d sources", len(a.Evidence))
	if len(a.Evidence) == 1 {
		sources = "1 source"
	}
	fmt.Fprintf(w, "\nHow sure: %s. Answered by %s from %s; --json before \"ai\" shows them.\n", a.Confidence, a.Model, sources)
}
