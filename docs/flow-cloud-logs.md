# Cloud flow logs: AWS, Azure and GCP

> - **Kind:** Concept
> - **What it is:** How `probectl-flow-agent` imports cloud flow logs (AWS VPC Flow Logs, Azure NSG and VNet flow logs, Google Cloud VPC Flow Logs) from a local file, from one object in your cloud storage, or from a storage notification queue, and how it keeps credentials, [TLS](glossary.md#tls) (Transport Layer Security), [tenant](glossary.md#tenant) binding and replays safe.
> - **Why it exists:** Router flow arrives over [UDP](glossary.md#tcp-and-udp) (User Datagram Protocol) from exporters you control. Cloud flow logs sit in your own cloud account, so probectl must read them with your credentials over the internet. A cloud operator needs to know what that read can reach, what it stores and what happens when it fails.
> - **Use it when:** You bring VPC or VNet flow logs into the flow plane, you review the security of that outbound read, or you debug an import that stopped.
> - **Read before:** [Flow analytics](flow.md), which owns router flow export, the collector's tenant binding and the bus path.
> - **Read after:** [Configuration](configuration.md#flow-collector-probectl-flow-agent), which lists every `cloud_import` key, and [Secrets integration](secrets.md), which owns the `credential_ref` formats.

## Cloud flow logs

A cloud provider writes flow logs (AWS Virtual Private Cloud (VPC) Flow Logs, Azure network security group (NSG) and virtual network (VNet) flow logs, Google Cloud VPC Flow Logs) as files in a storage bucket. probectl does not
receive them on a socket. The flow collector, `probectl-flow-agent`, reads them in a
**one-shot import**. It reads one source, publishes the normalized records to the
[message bus](glossary.md#message-bus) and exits. It does not loop. Run it again, for example
from a scheduler, to read the next export.

The import code lives in [`internal/flow/cloudflow`](../internal/flow/cloudflow). The
agent chooses one of three sources in `cloud_import`
([`cloud_import_config.go`](../internal/flow/cloud_import_config.go) lines 25-30). The
three are mutually exclusive
([`Validate`](../internal/flow/cloud_import_config.go) lines 77-92).

| Source | Config | What the agent reads | Credentials |
| --- | --- | --- | --- |
| Local file | `path` (or `PROBECTL_FLOW_CLOUD_FILE`; `-` reads standard input) | A file you already downloaded. | None. No cloud read happens. The agent still opens the configured bus, which can be [Kafka](glossary.md#kafka) or [NATS](glossary.md#nats). |
| One object | `object` | One named object in your Amazon Simple Storage Service (S3) bucket, Azure Blob Storage container or Google Cloud Storage (GCS) bucket. | One `credential_ref`. |
| Notification queue | `queue` | Up to ten notices from a queue that lists new exports, then each new object. | Two `credential_ref` values: one for the queue, one for storage. |

All three sources use the same parsers and the same publishing path. The provider
names are `aws_vpc_flow_logs`, `azure_nsg_flow_logs`, `azure_vnet_flow_logs` and
`gcp_vpc_flow_logs`
([`model.go`](../internal/flow/model.go) lines 20-27). Each parsed record keeps the
cloud's exporter identity (an AWS interface ID, an Azure resource ID and MAC address,
or a GCP subnetwork label) and sets `flow_protocol` to the provider name
([`cloudflow.go`](../internal/flow/cloudflow/cloudflow.go) lines 347, 506, 599, 615-625;
[`azure_vnet.go`](../internal/flow/cloudflow/azure_vnet.go) lines 61-62, 94-104).

### How an import runs

1. The agent loads its YAML and environment, then validates `cloud_import`. A remote
   import (object or queue) needs a `kafka` or `nats` bus
   ([`config.go`](../internal/flow/config.go) line 312). The `memory` bus is refused.
2. The agent opens the bus and builds an emitter bound to the one `tenant_id` in its
   configuration ([`main.go`](../cmd/probectl-flow-agent/main.go) line 100).
3. For an object or queue source, the agent creates a secrets resolver from its
   environment ([`main.go`](../cmd/probectl-flow-agent/main.go) line 208).
4. For each object it reads, the collector resolves the credential, sends one HTTPS GET,
   and stages the response in a private temporary file. It checks gzip integrity and
   the file framing before it publishes any record
   ([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) lines 74-94).
5. The scan pass normalizes each record, stamps the tenant and publishes batches of
   1,000 records (256 for Azure log files)
   ([`cloudflow.go`](../internal/flow/cloudflow/cloudflow.go) lines 94-150).
6. For an object or queue import, the agent flushes the bus client and waits for the
   broker to acknowledge. Only then does it report success and, for a queue, write the
   replay marker ([`main.go`](../cmd/probectl-flow-agent/main.go) lines 230, 238-250;
   [`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) lines 117-123). The
   local-file path calls `Emit`, logs and returns with no flush
   ([`main.go`](../cmd/probectl-flow-agent/main.go) lines 178-201).

The [control plane](glossary.md#control-plane) then reads `probectl.flow.events` with its ordinary flow consumer.
[Flow analytics](flow.md#trust-and-tenant-binding) owns that path.

## Running example: a local AWS export

This example imports the repository's AWS fixture for
tenant `11111111-1111-4111-8111-111111111111`. The fixture has one
flow line:

```text
2 123456789012 eni-0abc1234 10.10.0.5 10.20.0.9 51514 443 6 11 2048 1782820800 1782820860 ACCEPT OK
```

Run the agent from the repository root. It uses a `memory` bus here only so the
example needs no broker. The agent warns that nothing consumes that bus.

```sh
PROBECTL_FLOW_TENANT=11111111-1111-4111-8111-111111111111 \
PROBECTL_FLOW_AGENT_ID=flow-edge-1 \
PROBECTL_FLOW_BUS_MODE=memory \
PROBECTL_FLOW_NETFLOW_ENABLED=false PROBECTL_FLOW_IPFIX_ENABLED=false \
PROBECTL_FLOW_SFLOW_ENABLED=false \
PROBECTL_FLOW_CLOUD_PROVIDER=aws_vpc_flow_logs \
PROBECTL_FLOW_CLOUD_FILE=internal/flow/cloudflow/testdata/aws-vpc-flow.log \
go run ./cmd/probectl-flow-agent
```

The real output at this commit. The warning text and the `time` and `component`
(`probectl-flow-agent`) fields are shortened or left out, the warning's `finding` field
is left out, and the `path` value is shortened to its last part:

```text
{"level":"WARN","msg":"bus mode is the VOLATILE in-process memory bus: telemetry is DROPPED unless a consumer runs in THIS process ...","bus_mode":"memory"}
{"level":"INFO","msg":"flow: cloud import complete","provider":"aws_vpc_flow_logs","path":".../aws-vpc-flow.log","records":1,"malformed":0,"tenant":"11111111-1111-4111-8111-111111111111"}
```

The agent exits with status 0. `records` counts published rows. `malformed` counts lines
the parser skipped. A valid import with `malformed` above zero still succeeds; see
[Errors and partial imports](#errors-and-partial-imports).

The next two outputs use this minimal object configuration, saved as `collector.yaml`
and selected with `PROBECTL_FLOW_CONFIG`. The bus here is `nats` to a placeholder broker.

```yaml
apiVersion: probectl.io/flow-agent/v1
tenant_id: 11111111-1111-4111-8111-111111111111
agent_id: flow-edge-1
bus: {mode: nats, brokers: [nats.example.com:4222]}
netflow: {enabled: false}
ipfix: {enabled: false}
sflow: {enabled: false}
cloud_import:
  provider: aws_vpc_flow_logs
  object:
    bucket: customer-flow-exports
    key: AWSLogs/111122223333/vpcflowlogs/eu-west-1/example.log.gz
    region: eu-west-1
    expected_owner: "111122223333"
    credential_ref: plaintext-access-key
```

A remote import fails before any cloud call when the credential is not a secret
reference. With the plaintext `credential_ref` above, the agent stops at validation:

```text
probectl-flow-agent: flow: cloud object credential_ref must reference a configured secrets backend
```

Change `credential_ref` to `env:AWS_FLOW_READ_CREDENTIAL` and leave that variable unset.
Validation passes and the run stops at the first read, with a message that names no
secret. This case needs a Kafka or NATS bus with bus TLS, or the developer-only flag
`PROBECTL_FLOW_BUS_ALLOW_PLAINTEXT=true` (the output below used the flag). Without
either, the run stops earlier with the durable-bus or bus-TLS refusal listed under
[Errors and partial imports](#errors-and-partial-imports).

```text
probectl-flow-agent: cloudflow: object credential could not be resolved
```

## Credentials, TLS and tenant binding

A remote import is outbound access that uses your cloud credentials. This table states,
for each provider, what the code does.

| Question | AWS | Azure | GCP |
| --- | --- | --- | --- |
| What credential does `credential_ref` hold? | JSON with `access_key_id`, `secret_access_key` and optional `session_token`. | A current OAuth (Open Authorization) access token for Blob (and, for a queue, Queue) storage. | A current OAuth access token for Cloud Storage (and, for a queue, Pub/Sub). |
| How does the credential reach the provider? | The request is signed with AWS Signature Version 4. The headers carry the signature. | `Authorization: Bearer` header. | `Authorization: Bearer` header. |
| Where does the request go? | `s3.<region>.amazonaws.com`, or `sqs.<region>.amazonaws.com` for a queue. A `cn-` region uses the `.amazonaws.com.cn` suffix. | `<account>.blob.core.windows.net`, or `<account>.queue.core.windows.net` for a queue. | `storage.googleapis.com`, or `pubsub.googleapis.com` for a queue. |
| How is the read scoped? | `X-Amz-Expected-Bucket-Owner` carries the 12-digit account ID. A version pins the `versionId` query. | `versionid` query when a version is set. | `generation` query when a version is set. |

The rules that hold for all three providers:

- **The configuration holds a reference, not a secret.** `credential_ref` must parse as
  a secret reference such as `env:NAME` or `vault:...`. A literal value, or a value with
  the `literal:` prefix, is refused when the configuration validates
  ([`cloud_import_config.go`](../internal/flow/cloud_import_config.go) lines 113, 153;
  [`secrets.go`](../internal/secrets/secrets.go) lines 77-83). The
  [secrets page](secrets.md#secret-references) lists the supported backends.
- **The collector resolves the credential on every read.** It uses the uncached
  resolver, so a revoked credential stops the next read and nothing persists in a lease
  ([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) line 99;
  [`secrets.go`](../internal/secrets/secrets.go) lines 201-207). It zeroes the byte
  buffers when the request ends. An Azure or GCP token is also copied into a Go string
  for the header, and that copy is not zeroed (`pull_object.go` line 127). A credential
  over 32 KiB is rejected (`pull_object.go` lines 30, 104).
- **The credential never enters a URL or an error.** Tokens go in the `Authorization`
  header, and AWS credentials go in signature headers. The cloudflow error
  strings are fixed text such as `object credential could not be resolved` and
  `object request returned HTTP 403`
  ([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) lines 101, 158-175).
  The AWS S3 read reports through the object-store package instead; see
  [Errors and partial imports](#errors-and-partial-imports).
  The collector never writes a credential to a log line: the import logs only the
  provider, record counts and tenant ([`main.go`](../cmd/probectl-flow-agent/main.go)
  lines 221-234).
- **The collector validates the server certificate.** Every request uses
  `crypto.HardenedHTTPClient`: TLS 1.2 or later, [AEAD](glossary.md#aead) (authenticated encryption) cipher suites, the system root
  store, and no `InsecureSkipVerify`
  ([`tls.go`](../internal/crypto/tls.go) lines 40-53, 181-198;
  [`pull_object.go`](../internal/flow/cloudflow/pull_object.go) line 50). S3 requests use the
  same client, and the S3 store refuses a non-HTTPS endpoint except on a loopback test
  address ([`s3.go`](../internal/objectstore/s3.go) lines 55, 63-65). The client honors the
  standard `HTTPS_PROXY` and `NO_PROXY` environment variables
  ([`tls.go`](../internal/crypto/tls.go) line 190). The cloud client has no setting for a custom [CA](glossary.md#ca) (certificate authority) bundle.
- **The collector follows no redirect.** The transfer client returns the redirect
  response itself, and any status other than 200 is an error. A redirect to another
  bucket cannot receive your token
  ([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) lines 49-53, 174-176;
  `TestCloudObjectPullStagesCompleteProviderReads` in
  [`pull_object_test.go`](../internal/flow/cloudflow/pull_object_test.go) lines 189-194).
  The S3 read applies the same rule ([`s3.go`](../internal/objectstore/s3.go) line 197).
- **The tenant comes from the collector, never the payload.** `tenant_id` is required
  in the collector configuration ([`config.go`](../internal/flow/config.go) lines 98,
  286-287). Every parser stamps that value onto the record and ignores any tenant field
  in the log ([`cloudflow.go`](../internal/flow/cloudflow/cloudflow.go) lines 94-97,
  345, 504, 597). The bus emitter keys each message with the same tenant
  ([`emit.go`](../internal/flow/emit.go) line 67). `TestEmitPublishesTenantBoundCloudRecords`
  and `TestConnectorRefusesMissingTenant` pass. A ClickHouse-backed test,
  `TestCloudObjectPullKeepsCredentialsAndOverlappingFlowRowsTenantScoped`
  ([`pull_object_isolation_test.go`](../internal/flow/cloudflow/pull_object_isolation_test.go)),
  feeds each tenant an object whose body names the other tenant and checks that each
  tenant reads back only its own row. It needs `PROBECTL_FLOWSTORE_URL` and has not been run for this page.

Run one collector configuration per tenant, each with its own cloud identity and bus
credentials. The control plane re-verifies the tenant on the bus; read
[Flow analytics](flow.md#trust-and-tenant-binding) for that check and for per-tenant bus
lanes.

The code makes these requests, and each identity needs only the permission that allows
them: an S3 `GetObject` GET ([`s3.go`](../internal/objectstore/s3.go) line 204) or a
Blob or Cloud Storage object GET ([`pull_object.go`](../internal/flow/cloudflow/pull_object.go)
lines 126-169) for an object; an `AmazonSQS.ReceiveMessage` call
([`queue_aws.go`](../internal/flow/cloudflow/queue_aws.go) line 43), an Azure Queue Peek
([`queue_azure.go`](../internal/flow/cloudflow/queue_azure.go) line 32) or a Pub/Sub `:pull`
([`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) line 170) for a queue.

| Source | AWS | Azure | GCP |
| --- | --- | --- | --- |
| Object | `s3:GetObject` or `s3:GetObjectVersion` on the approved scope | **Storage Blob Data Reader** on the container | `storage.objects.get` on the bucket or object |
| Queue | `sqs:ReceiveMessage` on one standard queue | **Storage Queue Data Message Reader** on one queue | `pubsub.subscriptions.consume` on one pull subscription |

The permission and role names in this table are unverified here: they come from the
provider's documentation, and this repository does not test them against a real account.

## Pull from customer object storage

Set `cloud_import.object` in place of `path`. The
[configuration page](configuration.md#flow-collector-probectl-flow-agent) lists the fields
(`bucket`, `key`, `version`, `region`, `expected_owner`, `account`, `credential_ref`).

Inside, the collector sends one GET for the configured key and applies these rules
([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) lines 97-195):

- **Version pin.** If you set `version` and the response carries a version header, it must match, and a
  mismatch is an error. A response with no version header passes the check
  ([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) line 177;
  [`s3.go`](../internal/objectstore/s3.go) line 214). A pinned AWS read needs an immutable S3 version ID; the
  reserved value `null` is refused, because S3 can overwrite a `null` version in
  place ([`cloud_import_config.go`](../internal/flow/cloud_import_config.go) lines
  134-138). An Azure version must parse as an RFC 3339 timestamp, and a GCS generation
  must be a positive integer (lines 139-146).
- **Size.** The response and its decoded gzip content each have a 64 MiB limit.
  A longer `Content-Length`, a body past the limit, or a body that ends short of its
  declared length is an error (lines 183-190, 264-270).
- **Staging.** The collector reads the whole response, checks gzip integrity and
  validates the file framing before it publishes the first record (lines 74-94,
  197-250). A line longer than 2 MiB in an AWS or GCP export stops the import before
  any record is published ([`cloudflow.go`](../internal/flow/cloudflow/cloudflow.go) lines
  200-205).
- **Records.** The scan pass counts and skips individual malformed records. A successful
  run waits for the Kafka or NATS broker to acknowledge the batches
  ([`main.go`](../cmd/probectl-flow-agent/main.go) lines 230, 238-250).

Each tenant's collector uses its own secret reference, cloud read identity and bus
credentials. The log payload cannot change the tenant, the credentials or the source.

Reference documents for the provider requests:
[Amazon S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) ·
[S3 versioning-suspended buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/AddingObjectstoVersionSuspendedBuckets.html) ·
[Azure Get Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob) ·
[Google Cloud Storage objects.get](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/get)

The tests drive provider-shaped responses through a stub [HTTP](glossary.md#http) (Hypertext Transfer Protocol) transport. No test in
this package contacts a real cloud account, so real-account verification is pending.

## Pull cloud storage notifications

Set `cloud_import.queue` for a dedicated queue or subscription that receives a notice
for each new export. The collector reads one batch of notices, filters them, then reads
each accepted object with the object path above. The queue and the storage use separate
credentials.

| Provider | Queue call and scope | Accepted notice |
| --- | --- | --- |
| AWS | Amazon Simple Queue Service (SQS) `ReceiveMessage`, 10 messages, visibility timeout 0, wait 5 seconds, on one standard queue. | Direct Amazon S3 `ObjectCreated:*` records, event version `2.x`, with a version ID or an entity tag (ETag). |
| Azure | Queue Storage `peekonly`, 10 messages. Peek leaves visibility unchanged. | Event Grid or CloudEvents `Microsoft.Storage.BlobCreated` with a URL in the configured storage account and an ETag. |
| GCP | Pub/Sub `:pull`, `maxMessages` 10. Pull creates a delivery lease. | Cloud Storage `OBJECT_FINALIZE` with an object generation. |

Sources:
[`queue_aws.go`](../internal/flow/cloudflow/queue_aws.go) lines 32-37, 108;
[`queue_azure.go`](../internal/flow/cloudflow/queue_azure.go) lines 31-32, 169-174;
[`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) lines 164-200.

A notice is in scope only when its bucket equals the configured bucket, its key sits
under the configured `prefix` and is longer than the prefix, it carries a revision (a
version, generation or ETag), and its event time parses and is no more than five minutes
in the future ([`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) lines
266-282). Only the key and the revision come from the notice. The bucket, account,
region and credentials come from your configuration. An out-of-scope notice is counted
in `out_of_scope` and never read.

The collector pins the read to the notice's version or generation when the notice has
one, and sends `If-Match` with the notice's ETag when the notice has one. A notice with
both sends both ([`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) line 111;
[`s3.go`](../internal/objectstore/s3.go) lines 193-203). A replacement at the same key
therefore cannot satisfy an earlier notice
([`pull_object.go`](../internal/flow/cloudflow/pull_object.go) lines 162-164, 180-182;
`TestNativeCloudQueuesPinAWSAndAzureObjectReads` in
[`queue_aws_azure_test.go`](../internal/flow/cloudflow/queue_aws_azure_test.go)).

### Polling, limits and the replay cursor

The collector does not acknowledge or delete a message, and it does not manage queue
retention. Those stay with the queue owner. SQS and Pub/Sub can redeliver the same
messages. Azure Peek returns the first visible messages again on every poll, so the
queue owner must expire or remove old messages, or later exports stay outside the ten
message window. Use a dedicated AWS queue, and account for its redrive policy, which
can move a repeatedly received message to a dead-letter queue. A poll sees only the
notices the provider delivers.

| Limit | Value | Source |
| --- | --- | --- |
| Messages per poll | 10 | [`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) line 26 |
| Notices per poll, skipped notices included | 64 | line 27 |
| Notification response size | 1 MiB | line 28 |
| Queue read timeout | 25 seconds | line 29 |
| Whole queue run | 3 minutes | line 30 |
| One object read | 90 seconds | [`pull_object.go`](../internal/flow/cloudflow/pull_object.go) line 31 |
| Object size, wire and decoded | 64 MiB each | line 29 |
| Replay markers per source | 65,536 | [`queue_checkpoint.go`](../internal/flow/cloudflow/queue_checkpoint.go) line 26 |
| Replay marker age | 32 days | line 27 |

A batch with more than ten messages, or more than 64 notices, is refused before any
object is fetched ([`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) line 239;
[`queue_aws.go`](../internal/flow/cloudflow/queue_aws.go) lines 88-90;
[`queue_azure.go`](../internal/flow/cloudflow/queue_azure.go) lines 133-135;
`TestCloudQueueBudgetsIncludeSkippedNotices`). The
[configuration page](configuration.md#flow-collector-probectl-flow-agent) also states the
queue budgets, the marker cap and the `state_dir` rules.

The replay cursor is a state directory, not a queue position. The collector requires an absolute `state_dir` whose permission
bits allow no group or other access (`mode & 0077` must be zero,
[`queue_checkpoint.go`](../internal/flow/cloudflow/queue_checkpoint.go) line 46); it does
not check the owner. For each tenant and
source the collector makes a subdirectory named by a hash of the tenant, provider and
scope. Inside it, one empty file per read object, named by a hash of the key and
revision, is a marker
([`queue_checkpoint.go`](../internal/flow/cloudflow/queue_checkpoint.go) lines 40-72,
96-99). The collector writes a marker only after the broker acknowledges that object's
batches. On the next poll it skips an object whose marker exists and counts it in
`replayed`. It deletes markers older than 32 days.

A non-blocking file lock in the state directory stops two collectors from polling the
same tenant source at once. The second one stops with `another collector is polling this
tenant's queue` ([`queue_lock_unix.go`](../internal/flow/cloudflow/queue_lock_unix.go)
lines 25-28). The lock exists only on Linux, macOS and the BSDs; other platforms return
an error and cannot run a queue import ([`queue_lock_unsupported.go`](../internal/flow/cloudflow/queue_lock_unsupported.go)).
The directory name digests the tenant, provider and scope, not the agent ID, so replay
protection holds across agent IDs but not across tenants, providers or scopes.
Markers hold no credentials and no object names. If you lose the directory, the next
poll reads every notice again and can publish the same flow records a second time.

The tests use provider-shaped responses and a local [ClickHouse](glossary.md#clickhouse). Real-account
verification is pending. Reference documents:
[SQS ReceiveMessage](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html) ·
[Azure Peek Messages](https://learn.microsoft.com/en-us/rest/api/storageservices/peek-messages) ·
[Pub/Sub pull](https://docs.cloud.google.com/pubsub/docs/reference/rest/v1/projects.subscriptions/pull)

## What each parser reads

| Provider | Input shape | What the parser keeps | Source |
| --- | --- | --- | --- |
| `aws_vpc_flow_logs` | Text lines in the AWS default version 2 field order, optionally gzip. Blank lines and `#` lines are ignored. | A line needs at least 14 space-separated fields. A row whose `log-status` (field 14) is not `OK` is ignored without being counted as malformed. A `REJECT` row (field 13) is dropped, because a denied packet is not delivered traffic. | [`cloudflow.go`](../internal/flow/cloudflow/cloudflow.go) lines 282-298 |
| `azure_nsg_flow_logs` | JSON, either a `records` envelope or a single record, with `flowTuples` strings. | A tuple needs at least 8 comma-separated fields. A tuple whose decision (field 8) is `D` is dropped. Counts come from the optional fields after the decision. One bad tuple makes its whole line malformed. | `cloudflow.go` lines 388-405, 432-465, 467-490 |
| `azure_vnet_flow_logs` | One `PT1H.json` object with a `records` array, optionally gzip. | Versions 2, 4 and 5 (13 fields, 16 fields for version 5). Only `FlowLogFlowEvent` records. One bad tuple is counted and the rest of the record continues. | [`azure_vnet.go`](../internal/flow/cloudflow/azure_vnet.go) lines 38-60, 107-121 |
| `gcp_vpc_flow_logs` | One JSON log entry per line, optionally gzip. | Addresses, ports and protocol come from `jsonPayload.connection`. Bytes and packets come from `jsonPayload.bytes_sent` and `packets_sent`. Start and end come from `start_time` and `end_time`, and `timestamp` is the fallback for both. | `cloudflow.go` lines 543-600 (time: 576-592) |

Gzip is detected from the first two bytes, not from the file name, so a local file, stdin
and a downloaded object all work the same way (`cloudflow.go` lines 208-211). A line
that is not valid for its provider is counted in `malformed` and skipped.

Two size caps exist and they apply on different paths. Line-based input (AWS, GCP and
local NSG JSON lines) is limited to 2 MiB per line
(`cloudflow.go` lines 200-205). The Azure object path (VNet, and NSG objects read from
storage) reads records from one JSON document and limits each record to 4 MiB
([`azure_export.go`](../internal/flow/cloudflow/azure_export.go) line 17).

## Azure VNet flow logs

For Azure VNet, feed a complete `PT1H.json` object and select `azure_vnet_flow_logs`.
The parser reads the `records` array in order and handles `flowLogVersion` 2, 4 and 5
([`azure_vnet.go`](../internal/flow/cloudflow/azure_vnet.go) lines 44-51).

- A tuple whose state is `B` (begin) or `D` (deny) contributes no delivered traffic
  (lines 115-117).
- Each tuple can produce two rows, one per direction. A direction with zero packets and
  zero bytes produces no row (lines 148-172).
- The tuple clock gives the observation time, as ten-digit seconds or thirteen-digit
  milliseconds (lines 175-189).
- Version 2 and 4 tuples have 13 fields. Version 5 tuples have 16 fields (lines 44-49).
- A malformed record or tuple is counted and skipped. Invalid JSON, or a decoded object
  past 64 MiB, stops the import
  ([`azure_export.go`](../internal/flow/cloudflow/azure_export.go) lines 21-31).
- Each record is limited to 4 MiB (`azure_export.go` line 17); see the size caps above.
- During a local streaming import, batches already published stay published.

The tests use schema-based fixtures
([`azure_vnet_test.go`](../internal/flow/cloudflow/azure_vnet_test.go)). Real Azure
Storage verification is pending. Format reference:
[Microsoft VNet flow-log format](https://learn.microsoft.com/en-us/azure/network-watcher/vnet-flow-logs-overview)

## Errors and partial imports

| You see | What happened | What to do |
| --- | --- | --- |
| `flow: a remote cloud import requires a durable Kafka or NATS bus` | `object` or `queue` with `memory` bus mode. | Use `kafka` or `nats`. |
| `a networked bus without TLS is refused` | A networked bus without TLS to the brokers. | Enable bus TLS. [Flow analytics](flow.md#failure-modes) lists this error. |
| `flow: cloud object credential_ref must reference a configured secrets backend` | The `credential_ref` is not a secret reference. | Use `env:NAME` or another reference from [Secrets integration](secrets.md#secret-references). |
| `cloudflow: object credential could not be resolved` | The backend returned an error or no value. | Check the backend and that the variable exists in the collector's environment. |
| Azure or GCP: `cloudflow: object request returned HTTP 401` or `403` | The provider rejected the token or the role. | Issue a fresh token, or check the role. The collector does not refresh tokens or retry. |
| AWS: `objectstore: S3 GetObject status 403` (any status other than 200 or 404) | S3 rejected the signature, role or bucket owner, or answered with a redirect (3xx). | Check the credential, role, `region` and `expected_owner`. |
| AWS: `objectstore: not found` | HTTP 404: the key or version does not exist. | Check `bucket`, `key` and `version`. |
| AWS: `objectstore: s3 request: ...` | The request failed before a response (the wrapped error is the transport error, so the text varies). | Check network, proxy and certificates. |
| Azure or GCP: `cloudflow: object request returned HTTP 404` or `3xx` | The object, version or generation is missing, or the provider tried to redirect. | Check `bucket`, `key` and `version`. |
| Azure or GCP: `cloudflow: provider returned a different object version` or `entity tag` | The response version or ETag differs from the pin. | Read the object again with its current revision. |
| AWS: `objectstore: unexpected S3 object version` or `unexpected S3 object entity tag` | The same check on the S3 path. | Read the object again with its current revision. |
| `objectstore: object exceeds byte limit` | The export passed 64 MiB on the wire or decoded. | Split the export. |
| `another collector is polling this tenant's queue` | Another run holds the lock. | Wait for it, or fix overlapping schedules. |
| `queue state directory must be private to the collector account` | `state_dir` allows group or other access. | `chmod 0700` the directory. |
| `queue checkpoint is full` | 65,536 live markers. | Wait for markers to pass 32 days, or use a new `state_dir`. |

### What a failure leaves behind

- **Before publishing.** A network, credential, status, version, size or framing error
  stops the object before any record reaches the bus. The process exits with an error.
- **Malformed records.** The scan pass skips a malformed line or tuple, counts it in
  `malformed` and keeps going. The import still succeeds.
- **Publishing.** The agent publishes in batches. If the bus fails partway, batches that
  the bus accepted stay published. The agent then reports `delivery acknowledgement` or
  `delivery failed` and exits with an error
  ([`main.go`](../cmd/probectl-flow-agent/main.go) lines 238-250). No replay marker is
  written, so a later poll reads the notice again.
- **A queue run with several objects.** One failed object is recorded and the loop
  moves on. The run returns all failures together as one error. An object that finished
  and was acknowledged keeps its marker. A bus acknowledgement failure, a checkpoint
  failure, or the three-minute deadline ends the run at once
  ([`pull_queue.go`](../internal/flow/cloudflow/pull_queue.go) lines 85-126).
- **No retry.** The code has no retry or backoff. A scheduler runs the next attempt.
