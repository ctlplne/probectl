// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package i18n holds the small server/CLI message catalog. The web app has its
// own TypeScript catalog for bundled UI strings; this package keeps Go callers
// from scattering hard-coded operator-facing messages.
package i18n

import "strings"

const DefaultLocale = "en"

var supported = map[string]bool{
	"en": true,
	"es": true,
	"ar": true,
}

var catalog = map[string]map[string]string{
	"en": {
		"api.error.internal":               "Internal error",
		"api.error.bad_request":            "Bad request",
		"api.error.validation":             "Validation failed",
		"api.error.unauthorized":           "Authentication required",
		"api.error.forbidden":              "Forbidden",
		"api.error.not_found":              "Not found",
		"api.error.conflict":               "Conflict",
		"api.error.unavailable":            "Service unavailable",
		"api.error.rate_limited":           "Rate limited",
		"api.error.too_large":              "Payload too large",
		"cli.error.unknown":                "unknown command {command}",
		"cli.usage":                        englishUsage,
		"cli.ai.handoff.body_help":         "Ask JSON request body",
		"cli.ai.handoff.flag_help":         "render the answer as a local Markdown handoff",
		"cli.ai.handoff.query_help":        "query parameter k=v (repeatable; unavailable with --handoff)",
		"cli.ai.handoff.json_conflict":     "ai ask: --handoff cannot be combined with --json",
		"cli.ai.handoff.query_conflict":    "ai ask: --handoff cannot be combined with --query",
		"cli.ai.handoff.unexpected":        "ai ask: unexpected arguments: {args}",
		"cli.ai.handoff.body_required":     "ai ask: --handoff requires --body with one Ask JSON object",
		"cli.ai.handoff.invalid_body":      "ai ask: invalid --body: {error}",
		"cli.ai.handoff.object_required":   "ai ask: --body must be one JSON object",
		"cli.ai.handoff.question_required": "ai ask: --body requires a non-empty question",
	},
	"es": {
		"api.error.internal":               "Error interno",
		"api.error.bad_request":            "Solicitud incorrecta",
		"api.error.validation":             "Validacion fallida",
		"api.error.unauthorized":           "Autenticacion requerida",
		"api.error.forbidden":              "Prohibido",
		"api.error.not_found":              "No encontrado",
		"api.error.conflict":               "Conflicto",
		"api.error.unavailable":            "Servicio no disponible",
		"api.error.rate_limited":           "Limite de tasa excedido",
		"api.error.too_large":              "Carga demasiado grande",
		"cli.error.unknown":                "comando desconocido {command}", //nolint:misspell // Spanish locale copy.
		"cli.usage":                        spanishUsage,
		"cli.ai.handoff.body_help":         "cuerpo JSON de la solicitud Ask",
		"cli.ai.handoff.flag_help":         "representa la respuesta como una entrega Markdown local",
		"cli.ai.handoff.query_help":        "parámetro de consulta k=v (repetible; no disponible con --handoff)",
		"cli.ai.handoff.json_conflict":     "ai ask: --handoff no se puede combinar con --json",
		"cli.ai.handoff.query_conflict":    "ai ask: --handoff no se puede combinar con --query",
		"cli.ai.handoff.unexpected":        "ai ask: argumentos inesperados: {args}", //nolint:misspell // Spanish locale copy.
		"cli.ai.handoff.body_required":     "ai ask: --handoff requiere --body con un objeto JSON de Ask",
		"cli.ai.handoff.invalid_body":      "ai ask: --body no válido: {error}",
		"cli.ai.handoff.object_required":   "ai ask: --body debe ser un objeto JSON",
		"cli.ai.handoff.question_required": "ai ask: --body requiere una pregunta no vacía",
	},
	"ar": {
		"cli.ai.handoff.body_help":         "نص طلب Ask بصيغة JSON",
		"cli.ai.handoff.flag_help":         "اعرض الإجابة كتسليم Markdown محلي",
		"cli.ai.handoff.query_help":        "معامل استعلام k=v (قابل للتكرار؛ غير متاح مع --handoff)",
		"cli.ai.handoff.json_conflict":     "ai ask: لا يمكن الجمع بين --handoff و --json",
		"cli.ai.handoff.query_conflict":    "ai ask: لا يمكن الجمع بين --handoff و --query",
		"cli.ai.handoff.unexpected":        "ai ask: معاملات غير متوقعة: {args}",
		"cli.ai.handoff.body_required":     "ai ask: يتطلب --handoff تمرير كائن Ask بصيغة JSON عبر --body",
		"cli.ai.handoff.invalid_body":      "ai ask: قيمة --body غير صالحة: {error}",
		"cli.ai.handoff.object_required":   "ai ask: يجب أن تكون --body كائن JSON واحدا",
		"cli.ai.handoff.question_required": "ai ask: تتطلب --body سؤالا غير فارغ",
	},
}

// Resolve normalizes a requested locale such as "es-MX" or "en_US.UTF-8" to a
// shipped catalog locale, falling back to English.
func Resolve(raw string) string {
	locale := strings.ToLower(strings.TrimSpace(raw))
	if locale == "" {
		return DefaultLocale
	}
	for _, sep := range []string{"_", "-", "."} {
		if i := strings.Index(locale, sep); i >= 0 {
			locale = locale[:i]
		}
	}
	if supported[locale] {
		return locale
	}
	return DefaultLocale
}

// T returns a localized message for key. Missing locales/keys fall back to
// English, then the key itself so callers fail visibly in tests.
func T(locale, key string, vars map[string]string) string {
	resolved := Resolve(locale)
	if msg, ok := lookup(resolved, key); ok {
		return render(msg, vars)
	}
	if msg, ok := lookup(DefaultLocale, key); ok {
		return render(msg, vars)
	}
	return key
}

// ErrorMessage localizes a stable API error code while preserving the caller's
// fallback for unknown/custom codes.
func ErrorMessage(locale, code, fallback string) string {
	key := "api.error." + strings.ToLower(strings.TrimSpace(code))
	if msg, ok := lookup(Resolve(locale), key); ok {
		return render(msg, nil)
	}
	if msg, ok := lookup(DefaultLocale, key); ok {
		return render(msg, nil)
	}
	if strings.TrimSpace(fallback) != "" {
		return fallback
	}
	return T(locale, "api.error.internal", nil)
}

func lookup(locale, key string) (string, bool) {
	m, ok := catalog[locale]
	if !ok {
		return "", false
	}
	msg, ok := m[key]
	return msg, ok
}

func render(template string, vars map[string]string) string {
	out := template
	for key, value := range vars {
		out = strings.ReplaceAll(out, "{"+key+"}", value)
	}
	return out
}

const englishUsage = `probectl - control-plane CLI

Usage:
  probectl [global flags] <command> [args]

Commands:
  api <method> <path>            call any JSON /v1 API path directly
  test list                      list synthetic tests
  test get <id>                  show one test
  test create --name --type ...  create a test
  test update <id> --body JSON   update a test
  test delete <id>               delete a test
  test bundle                    download test bundle metadata
  test path <id> [--body JSON]   get or recompute a test path
  agent list                     list agents
  agent get <id>                 show one agent
  agent patch <id> --body JSON   patch an agent
  agent enroll-token --body JSON create an enrollment token
  agent ci <id>                  show CMDB CIs for an agent
  agent revoke <id>              revoke an agent
  agent delete <id>              deregister an agent
  rollout create --body JSON     plan a signed staged fleet rollout
  rollout advance|verify <id>    step or verify one rollout wave
  rollout halt|resume <id>       stop or resume a rollout with an operator note
  lifecycle subject-export --subject ID [--redact]
                                stream a tenant-scoped subject export tar.gz
  lifecycle subject-erase --subject ID --confirm ID [--reason TEXT]
                                erase a subject inside the current tenant
  collector register --body JSON register a bus collector identity
  dnstap submit --help           submit reduced closed-file resolver evidence over mTLS
  dnstap listen --help           send a resolver's live dnstap minutes over mTLS
  vantage deploy --dir ROOT      plan a tenant-owned cloud vantage (add --apply to deploy)
  install plan --file INTENT      create a staged, signed-package site deployment
  verify-bundle <file>           verify a signed auditor bundle or evidence export offline
  Resource groups (generated from the served API surface):
{surface_commands}
  version                        print the CLI version

Global flags:
  --url <url>       API base URL (env PROBECTL_API_URL, default https://localhost:8443)
  --token <token>   Bearer auth token (env PROBECTL_API_TOKEN)
  --tenant <uuid>   tenant scope (env PROBECTL_TENANT)
  --ca-file <path>  PEM CA bundle that verifies the control plane (env PROBECTL_CA_FILE; default: OS trust store)
  --request-timeout <duration> positive HTTP request budget (env PROBECTL_CLI_REQUEST_TIMEOUT; default: route budget)
  --download-timeout <duration> positive download budget (env PROBECTL_CLI_DOWNLOAD_TIMEOUT; default: 15m)
  --max-response-bytes <n> complete JSON response budget (env PROBECTL_CLI_MAX_RESPONSE_BYTES; default: 33554432)
  --json            output JSON instead of a table

'test create' flags:
  --name <name>     required
  --type <type>     required: {probe_types}
  --target <target> required (except noop), e.g. host:port or an address
  --interval <sec>  default 60
  --timeout <sec>   default 3
  --param k=v       repeatable
  --disabled        create the test disabled

Examples:
  probectl --url https://control.example --tenant 00000000-0000-0000-0000-000000000001 test create --name checkout-http --type http --target https://checkout.example/health --interval 60
  probectl --tenant 00000000-0000-0000-0000-000000000001 agent enroll-token --body '{"name":"edge-canary-1","ttl_seconds":3600}'
  probectl --tenant 00000000-0000-0000-0000-000000000001 audit verify
  probectl --tenant 00000000-0000-0000-0000-000000000001 lifecycle subject-erase --subject user:ada@example.com --confirm user:ada@example.com --reason "requested deletion"

Raw resource flags:
  --query k=v       repeatable query parameter for resource/api commands
  --body JSON       JSON request body for create/update/action commands
`

//nolint:misspell // Spanish locale copy intentionally uses Spanish words.
const spanishUsage = `probectl - CLI del plano de control

Uso:
  probectl [flags globales] <comando> [args]

Comandos:
  api <metodo> <ruta>            llama directamente una ruta JSON /v1
  test list                      lista pruebas sinteticas
  test get <id>                  muestra una prueba
  test create --name --type ...  crea una prueba
  test update <id> --body JSON   actualiza una prueba
  test delete <id>               elimina una prueba
  test bundle                    descarga metadatos del paquete de pruebas
  test path <id> [--body JSON]   obtiene o recalcula la ruta de una prueba
  agent list                     lista agentes
  agent get <id>                 muestra un agente
  agent patch <id> --body JSON   modifica un agente
  agent enroll-token --body JSON crea un token de enrolamiento
  agent ci <id>                  muestra CIs de CMDB para un agente
  agent revoke <id>              revoca un agente
  agent delete <id>              desregistra un agente
  rollout create --body JSON     planea un rollout escalonado firmado
  rollout advance|verify <id>    avanza o verifica una ola del rollout
  rollout halt|resume <id>       detiene o reanuda con una nota de operador
  lifecycle subject-export --subject ID [--redact]
                                transmite un export tenant-scoped en tar.gz
  lifecycle subject-erase --subject ID --confirm ID [--reason TEXT]
                                borra un sujeto dentro del tenant actual
  collector register --body JSON registra una identidad de colector de bus
  dnstap submit --help           envia evidencia DNS reducida mediante mTLS
  dnstap listen --help           envia minutos DNS en vivo de un resolvedor mediante mTLS
  vantage deploy --dir ROOT      planea una sonda en la nube del tenant (--apply para desplegar)
  install plan --file INTENT      crea un despliegue por etapas de sitios
  verify-bundle <file>           verifica sin conexion un paquete o evidencia firmada
  Grupos de recursos (generados desde la superficie API servida):
{surface_commands}
  version                        imprime la version de la CLI

Flags globales:
  --url <url>       URL base de API (env PROBECTL_API_URL, default https://localhost:8443)
  --token <token>   token Bearer de API (env PROBECTL_API_TOKEN)
  --tenant <uuid>   alcance de tenant (env PROBECTL_TENANT)
  --ca-file <path>  paquete CA en PEM que verifica el plano de control (env PROBECTL_CA_FILE; por defecto: almacen de confianza del SO)
  --request-timeout <duracion> plazo HTTP positivo (env PROBECTL_CLI_REQUEST_TIMEOUT; por defecto: plazo de la ruta)
  --download-timeout <duracion> plazo de descarga positivo (env PROBECTL_CLI_DOWNLOAD_TIMEOUT; por defecto: 15m)
  --max-response-bytes <n> bytes de respuesta JSON completa (env PROBECTL_CLI_MAX_RESPONSE_BYTES; por defecto: 33554432)
  --json            salida JSON en vez de tabla

Flags de 'test create':
  --name <name>     requerido
  --type <type>     requerido: {probe_types}
  --target <target> requerido (excepto noop), por ejemplo host:port o una direccion
  --interval <sec>  default 60
  --timeout <sec>   default 3
  --param k=v       repetible
  --disabled        crea la prueba desactivada

Ejemplos:
  probectl --url https://control.example --tenant 00000000-0000-0000-0000-000000000001 test create --name checkout-http --type http --target https://checkout.example/health --interval 60
  probectl --tenant 00000000-0000-0000-0000-000000000001 agent enroll-token --body '{"name":"edge-canary-1","ttl_seconds":3600}'
  probectl --tenant 00000000-0000-0000-0000-000000000001 audit verify
  probectl --tenant 00000000-0000-0000-0000-000000000001 lifecycle subject-erase --subject user:ada@example.com --confirm user:ada@example.com --reason "requested deletion"

Flags de recursos raw:
  --query k=v       parametro query repetible para comandos resource/api
  --body JSON       cuerpo JSON para comandos create/update/action
`
