# Docs style guide

> - **Kind:** Reference
> - **What it is:** The rules every page in `docs/` and the repository `README.md` follows, and the checks that enforce them.
> - **Why it exists:** The docs teach readers who start from zero and also serve experts. They can only do both if every page opens the same way, defines its words, explains how things work, and says only what the repository proves.
> - **Use it when:** You write a new page, rewrite a page, or review a docs change.
> - **Read before:** [Contributing](../CONTRIBUTING.md), for how changes land.
> - **Read after:** [Install probectl: start here](ops/install-front-door.md), the worked example that applies every rule below.

## The reader

Write for two people at once.

The first person is new. They know how to use a terminal. They do not know
probectl, and they may not know networking terms such as [BGP](glossary.md#bgp) or
[NetFlow](glossary.md#netflow). They
read a page from top to bottom, like a textbook chapter.

The second person is an expert. They already know the domain. They jump to a
flag table, a default or a failure mode, and they leave.

A page serves both when it explains every idea once, in order, and keeps the
full detail. Do not cut depth to make a page friendly. Add the explanation the
new reader needs, and put the detail where the expert will look for it.

## Page kinds

Every page is exactly one kind. Mixed pages are split.

| Kind | The reader is | The page gives them |
| --- | --- | --- |
| Concept | learning how a part of probectl works | the model: the parts, how they connect, why it is built that way |
| How-to | doing one task | numbered steps that end in a checked result |
| Reference | looking something up | complete tables: every key, flag, route, field or limit |
| Operations | running probectl in production | a procedure for a known situation: a drill, a failure, an upgrade |
| Decision record | asking why a choice was made | the context, the decision, the alternatives and the consequences |
| Record | checking what was measured | a dated result. Records are frozen: see [Frozen pages](#frozen-pages) |
| Index | finding the right page | a short list of links with one line each |

## Opening card

Every page in `docs/` starts with its title and then an **opening card**. The
repository `README.md` is the front page: it opens with its title, badges and
direct links to the customer install and laptop first-data paths, without the
six-line metadata card. The opening
card is a block quote that holds a list of six labelled lines, in this order:

```markdown
# Page title

> - **Kind:** How-to
> - **What it is:** One sentence that names the thing.
> - **Why it exists:** One or two sentences: the problem it solves.
> - **Use it when:** The situations where a reader needs this page.
> - **Read before:** [Page](page.md), and why, or "Nothing: this is a starting page."
> - **Read after:** [Page](page.md), and why.
```

`Kind` takes one value from the table above. The docs tests check that the
card is present, complete and in this order.

After the card, the body teaches. Explain the idea first, then the mechanism,
then the details.

## Terms

A **term** is a word or acronym a new reader may not know, such as `tenant`,
`mTLS` or `NetFlow`.

1. Every term has one entry in the [glossary](glossary.md). The entry starts
   with one plain sentence that defines it. More detail may follow.
2. On each page, the first time a term appears in prose, link it to its
   glossary entry: `[tenant](glossary.md#tenant)`. Later uses on the same page
   are plain text.
3. If a page needs a term the glossary lacks, add the entry in the same
   change.
4. Expand an acronym the first time a page uses it, even when you link it:
   "[mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls))".

A glossary entry whose heading is followed by a `<!-- terms: ... -->` comment
is enforced. The comment lists the exact spellings the docs tests look for.
Code blocks, inline code, headings and link text to other pages do not count
as a use.

## Explain the mechanism

For every command, setting or behaviour, answer three questions in order:

1. **What does it do?** One sentence.
2. **What happens inside?** The steps probectl takes, in the order it takes
   them, with the file or component that does each one.
3. **What should you see?** The output, the state change or the log line that
   tells the reader it worked, and what they see when it did not.

Failure modes, limits and design reasons belong in the same place as the
mechanism. Do not drop them to shorten a page.

## One running example

Each page that shows commands follows **one** example from start to finish.
Use the same [tenant](glossary.md#tenant), host names and values all the way through, so a reader
can follow it without re-reading.

Every command and every piece of output must be real:

- **Output** comes from running the command at the commit the page describes,
  or from a test fixture or golden file in the repository. Link the fixture.
- **Never invent output.** If you cannot run a command and the repository has
  no fixture for it, show the command, describe what the code does, and link
  the code. Do not write sample output for it.
- Use the reserved example values: the `example` and `example.com` domains,
  the `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` address blocks,
  and `AS64496`–`AS64511` for AS numbers.

## One home per fact

Each fact has exactly one home page. Every other page that needs the fact
links to its home and does not repeat it.

- A **fact** is any statement a reader could act on or check: a command, a
  flag, a default, a limit, a configuration key, a route, a path, a version,
  a number, a behaviour or a promise.
- Every configuration key and its default lives in
  [Configuration](configuration.md). Other pages name the key and link to it.
- When you need a fact from another page, write one sentence of context and
  link to the section that holds it.

## Verify every statement

The repository at the commit you are writing against is the source of truth.
Code, tests, migrations, schemas, [Helm](glossary.md#helm) charts, CI workflows, the
[product contract](contract/product-contract.json) and the
[claims register](claims/register.json) decide what is true. Existing prose
does not.

For each factual statement:

1. Find where the repository establishes it, or run the command and keep the
   real output.
2. If the repository says something different, fix the page to match the
   repository.
3. If the repository says nothing, remove the statement. Keep it only if a
   reader needs it, and then mark it with *(unverified)* and say why in the
   same sentence.

Never fill a gap from general knowledge. The one exception is the glossary's
plain definition of a standard term, such as what BGP is. A statement about
how another product behaves, or about what probectl does with a standard,
needs evidence in the repository like any other statement.

## Sentences

- Write short sentences in active voice. Name who does what: "The control
  plane refuses the request", not "The request is refused".
- Expand every acronym on first use on each page.
- Do not write `simply`, `just`, `easy`, `obviously` or `of course`. They
  tell a stuck reader that the problem is them. The docs tests refuse the
  first two in prose.
- Use second person ("you") for the reader and present tense for behaviour.
- One idea per paragraph. Prefer a table for anything with more than three
  parallel parts.

## Governed words

Some words make promises about what probectl does, for example *fail closed*, <!-- claim-exempt: names the governed words as examples; makes no claim -->
*air-gap*, *observe-only*, *tamper-evident* or *guarantee*. The full list is <!-- claim-exempt: names the governed words as examples; makes no claim -->
the `grammar` in the [claims register](claims/register.json). A line that uses
one of them must be covered by a registered claim that lists the page as a
surface. The claims gate (`scripts/check_docs_claims.sh`) refuses an uncovered
line. Use these words only to state a registered claim, and link to the page
that proves it. [The register guide](claims/register-guide.md) explains the register.

Some tests also read pages and require exact phrases. Before you remove a
sentence, search the tests and scripts for it. If a test requires it, keep it
or change the test in the same commit.

## Links

The docs site at `docs.probectl.com` is built by a separate repository,
`probectl-website`, so this repository cannot prove how it behaves. The
routing rules below describe that site's code as of December 2026
*(unverified here: the code is outside this repository)*.

- Link to other pages with relative paths that end in `.md`, for example
  `[Install](install.md)`. The docs site turns them into routes.
- Link to repository files with relative paths, for example
  `[the Helm chart](../deploy/helm/probectl/values.yaml)`. The site sends them
  to GitHub.
- Link to a section with its heading anchor: lower case, punctuation removed,
  spaces turned into hyphens.
- The docs tests fail on a link to a missing file or a missing anchor.

## Navigation

The docs site draws its sidebar from [`nav.json`](nav.json). Every page is in
exactly one of three places:

1. a sidebar entry in `nav.json`;
2. the `unlisted` list in [`docs-manifest.json`](docs-manifest.json), with the
   reason it is not in the sidebar;
3. the `redirects` list in `docs-manifest.json`, because it is a stub.

The docs test `TestDocsEveryPageHasAPlace` fails on a page that is in none of
them, or in more than one. Within each sidebar group, order pages so a new
reader can read them from top to bottom.

## Moving or retiring a page

The site serves `docs/<route>.md` at `docs.probectl.com/<route>` and has no
redirect table *(unverified here, as [Links](#links) explains)*. A page that moves or is retired therefore leaves a **stub** at
its old path:

```markdown
# Old title

This page moved to [New title](new/path.md).
```

Each stub is listed in the `redirects` list of
[`docs-manifest.json`](docs-manifest.json) as `{"from": "old/route", "to":
"new/route"}`. The docs test `TestDocsMovedRoutesKeepAStub` checks that every
listed stub exists, has at most 12 lines, links to its target, and does not
point at another stub.

A section that moves to another page leaves its heading behind, followed by
one line that says "Moved to" and links to the section's new home. Old anchor
links then still land somewhere useful.

In the same commit, update every link, test, register surface and gate that
names the old path. Land a move in its own commit, without prose changes.

## Frozen pages

These pages are not rewritten:

- **Generated** pages, which a tool writes, such as
  [Third-party licenses](third-party-licenses.md). Change the generator
  instead.
- **Records**: dated results, drill logs and recorded evidence. They describe
  what happened on a date, and editing them would falsify them. A record may
  gain an opening card, and links in it may be repointed when a page moves.

The `frozen` list in [`docs-manifest.json`](docs-manifest.json) names each
frozen page and the reason. The docs tests skip the opening-card, glossary and
word checks on frozen pages, but still check their links.

The `pending_rewrite` list in the same file names pages that do not meet this
guide yet. The opening-card, glossary and word checks skip them too. Remove a
page from the list in the commit that brings it up to this guide.

## Checks

Run these before you commit a docs change:

```sh
go test ./docs/
python3 scripts/check_docs_local_links.py
./scripts/check_docs_claims.sh
```

| Check | What it refuses |
| --- | --- |
| `TestDocsOpeningCard` / `TestREADMEConciseEntryPaths` | a `docs/` page without an H1 followed by the six-line opening card in order, an unknown `Kind`, or a README without both first-step links |
| `TestDocsGlossaryTermsLinkedOnFirstUse` | an enforced term whose first prose use on a page does not link to the glossary |
| `TestDocsAvoidBannedWords` | `simply` or `just` in prose |
| `TestDocsEveryPageHasAPlace` | a page in neither `nav.json`, `unlisted` nor `redirects` |
| `TestDocsMovedRoutesKeepAStub` | a redirect without a stub, or a stub that does not link to its target |
| `TestDocsLocalLinksResolve` | a relative link to a missing file or a missing heading anchor |
| `TestDocsReferencesFromCodeResolve` | a `docs/...md` path in source code that names a missing page |
| `scripts/check_docs_claims.sh` | a governed word on a line no registered claim covers |

The tests live in [`docs_standard_test.go`](docs_standard_test.go). To
check a page that is still in `pending_rewrite` as if it were done, name it in
`DOCS_STANDARD_EXTRA`:

```sh
DOCS_STANDARD_EXTRA=docs/install.md go test ./docs/ -run TestDocs
```
