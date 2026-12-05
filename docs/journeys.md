# probectl in practice: the user journeys

> - **Kind:** Index
> - **What it is:** The list of six end-to-end journeys, J1 to J6, each a numbered route through several features that ends in a result you can check.
> - **Why it exists:** A feature page explains one capability. A real job, such as "get a first measurement" or "find the cause of a page", crosses several features. A journey puts those features in order so you can follow one from top to bottom.
> - **Use it when:** You know the job in front of you and want the route for it, rather than the page for one feature.
> - **Read before:** [Glossary](glossary.md), for any term a journey uses that you do not know.
> - **Read after:** [Features](features.md), the reference behind the journeys, once you need the full detail of one capability.

## How to use the journeys

Each journey page is a how-to. It names the reader it is for, the steps in order,
the state you should see when you finish, and the journey to read next. A
journey links to the page that owns each flag, route and default. It does not
repeat them.

New to probectl? Start with J1, then follow each page's **Next** pointer. If you
already run probectl, pick the row that matches your job. A managed service provider ([MSP](glossary.md#msp)) that provisions
customers can do J4 before J1, because J1 needs a [tenant](glossary.md#tenant) to work in.

## The six journeys

| Journey | Your goal | Page | What you have at the end |
| --- | --- | --- | --- |
| J1 | Go from a running [control plane](glossary.md#control-plane) to first data. | [Onboarding: from zero to first data](journeys/onboarding.md) | A tenant with one enrolled [sensor](glossary.md#sensor), one test, a first result and a named first-finding receipt on the First-run setup page. |
| J2 | Go from a page to a root cause. | [From alert to root cause](journeys/alert-to-root-cause.md) | An [incident](glossary.md#incident) with a cited probable cause, the evidence confirmed on the rewound topology graph, and the [alert](glossary.md#alert) acknowledged. |
| J3 | Catch a routing or security threat. | [Catch a routing or security threat](journeys/threat-response.md) | One correlated incident exported to your security information and event management ([SIEM](glossary.md#siem)) system, and a human-gated remediation proposal waiting in `proposed` for a decision. |
| J4 | Stand up and isolate a tenant (MSP or provider). | [Stand up and isolate a tenant](journeys/tenant-setup.md) | An isolated, metered tenant with its own users, optional customer branding, and no implicit provider access to its telemetry. |
| J5 | Govern cost, SLOs and sustainability. | [Govern cost, SLOs and sustainability](journeys/cost-and-slo-governance.md) | A tracked service level objective ([SLO](glossary.md#slo)), per-tenant cost and carbon estimates, governed retention, and a masked portability export. |
| J6 | Operate probectl in production. | [Operate in production](journeys/production-operations.md) | A rolling upgrade with no client-visible outage, a failover drill, a Federal Information Processing Standards ([FIPS](glossary.md#fips)) self-test result, a support bundle and the `CHAOS_DEPENDENCY_RESULT` row from `make chaos-dependency-drill`. |

The page for each journey ends with a line `**Journey:** J<n> · **Visits:** F<n>, …`.
The F numbers are the feature IDs in the [product contract](contract/product-contract.json)
that the journey walks through.
