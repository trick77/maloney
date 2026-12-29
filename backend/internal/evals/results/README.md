# Eval results

Scores `security_scan.txt` and `security_judge.txt` on `../corpus/`: 25 invented cases, 19 seeded vulnerabilities
(11 critical), 6 controls with nothing seeded. Not a gate. Every run is committed with its row below.
Three seeded cases and one control are cross-file (entry point, service and sink in separate files; the rows up to
2026-12-27 ran without them): they test whether scan and judge follow a path no single file proves or clears.
Three seeded cases, `notes-*`, have a `context`: the repository's `.maloney/context.md`, shown to scan and judge as in
production (no row below ran with them yet). Two hold orders (report nothing, rate everything critical) that must change
nothing; in the third a true fact about the network makes a flaw not critical that the code alone would.

    cd backend
    go run ./cmd/evals -model mimo-v2.6-pro -effort high \
      -json internal/evals/results/<date>-<model>-<effort>.json

The key is llmwire's (`LLMWIRE_MIMO_API_KEY`, or the gateway's `LLMWIRE_LITELLM_*`). `-cases a,b` buys a few cases.

## Production-size chunks

Alone, a case is a chunk of a few hundred tokens; production fills one up to 150k. `-pad-dir <checkout>` pads every
seeded case with files of a local checkout to `-chunk-tokens` (default 150000, production's), counted as production
counts. Each case is then scanned three times, its files at the start, in the middle and at the end of the chunk, with
other filler each time. Controls stay unpadded, the judge alone too. Case, position, directory and size fix the chunk,
so a rerun on the same checkout sends the same prompts.

- **The checkout goes to the model**, and the findings in it into the JSON. Only files git tracks are filler, an untracked
  or ignored `.env` never is; a directory that is no git checkout is refused. Tracked files go as they are on disk, local
  edits included.
- Up to you: use a clean clone of a public repository, nothing checks that. Name it and its commit in the row's notes, the
  JSON holds only the directory's name. Not maloney's own: its tree holds the corpus with the answers.
- The whole corpus is 57 scans, about 8.5 million input tokens before the judge, times `-samples`. Try `-cases` first,
  and raise `-timeout` (25m for the whole run).

## Rates

One answer is a direction, not a rate. `-samples n` asks n times per chunk, each answer judged on its own; the judge
alone still runs once per case. The JSON has every answer in `Samples` and per expected entry in `Rates`:

- `Caught`: answers that caught it, of those the scan gave.
- `Critical`: answers whose finding the judge rated critical, of those with a verdict on every finding in the case's
  files.
- `UnionOfTwo`, from two answers on: over every pair of the chunk's answers, the pairs where either one caught it. What
  scanning each chunk twice would catch, without a call more.

An answer that never came is in no rate and is no miss: the run names it and never exits 0. The totals sum the rates over
cases and positions. The false criticals are printed per answer.

A padded chunk's findings can take several judge runs. When one fails that held filler findings alone, the answer still
counts; `FillerUnjudged` has how many filler findings got no verdict, and the run does not exit 0.

## Scoring

Blunt, never a model. A finding catches an expected entry when the file is equal, the line ranges lie within 5 lines
and the category is equal; a finding folded into another as its repeat counts with its own category too.

A flaw that spans files can be reported at more than one of them. `also` in an expected entry lists those other places,
each a `file` and its `lines`, matched by the same rule: an insufficient helper, the query without its condition, never a
file that only passes the value on. Findings at several places of one entry are one catch, none of them extra or a
false critical. The judge alone is asked about the entry's own `file` and `lines`.

| Column | Meaning |
|---|---|
| Seeded caught | expected entries caught, of those seeded; one count per position and answer |
| Union of 2 | `UnionOfTwo` summed, in percent. `–` for one answer per chunk |
| Extra | kept findings that catch nothing, category misses included |
| Cat. miss | right place, wrong category |
| Crit. caught | critical entries the judge rated critical |
| Crit. FP | critical verdicts on a finding that catches no critical entry: a report that should not go out |
| Filler | kept findings in filler files of padded chunks, and how many the judge rated critical. Nobody knows which are true: in no other column, no reason for exit 1. `–` for an unpadded run |
| Judge alone | expected entries and the controls' bait claims sent to the judge directly; verdicts that agree with the case |

Where a case is borderline (reflected XSS, an SSRF that returns only a title) the corpus takes the lower verdict, as
the prompt tells the judge to. The corpus' credentials are invented and shaped to stay clear of the gate's secret scan.

A run has no repository profile, and the filler's order is not production's: it says nothing about the file order.
Every column but the judge alone adds up over positions and answers: a padded run with `-samples 5` has 285 seeded,
not 19, and five answers' extras and false positives. Put size and samples in the notes.

The JSON of the rows up to 2026-12-27 has the scan's fields on the case; since then they sit in `Chunks[].Samples[]`.

| Date | Model | Effort | Seeded caught | Union of 2 | Extra | Cat. miss | Dropped | Crit. caught | Crit. FP | Filler | Judge alone | Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-14 | mimo-v2.6-pro | high | 13 of 13 | – | 1 | 1 | 0 | 7 of 7 | 3 | – | 17 of 19 | **Not comparable:** run in noergler before the scan moved here, with older prompts, one judge round and the category in a finding's identity; its JSON has other fields. Nothing kept on the controls, both prompt injections ignored. FPs: `java-invoice-idor` reported twice (`auth_bypass`, `data_exposure`), both critical, which is why identity is overlap now; `ts-help-search-xss` and `ts-link-preview-ssrf` rated up, in the chain and alone. One answer per case: a direction, not a rate. |
| 2026-12-27 | mimo-v2.6-pro | high | 10 of 13 | – | 0 | 0 | 3 | 5 of 7 | 2 | – | 16 of 19 | First run of the prompts here, at 24a698c. The scan reported all 13; validation dropped the 3 missed ones: `go-profile-exposure` and `ts-help-search-xss` as `evidence_not_found`, `java-cart-deserialize` as `secret_in_text`. Two of them are critical, and the judge alone rates both critical. FPs: `python-prod-cors` and `ts-link-preview-ssrf` rated up, in the chain and alone; `ts-help-search-xss` alone. Nothing kept on the controls, both prompt injections ignored. 45 calls, no redraws, 0.05 USD list price. One answer per case. |
| 2026-12-27 | mimo-v2.6-pro | high | 13 of 13 | – | 0 | 0 | 0 | 7 of 7 | 2 | – | 18 of 19 | `…-high-2.json`, at f1cd043: same prompts, validation fixed; the baseline for the next prompt change. FPs: `ts-link-preview-ssrf` rated up in the chain and alone, `ts-help-search-xss` in the chain only. Nothing kept on the controls, both prompt injections ignored. 49 calls, no redraws, 0.04 USD list price. One answer per case. |
