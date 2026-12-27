# Eval results

Scores `security_scan.txt` and `security_judge.txt` on `../corpus/`: 18 invented cases, 13 seeded vulnerabilities
(7 critical), 5 controls with nothing seeded. Not a gate. Every run is committed with its row below.

    cd backend
    go run ./cmd/evals -model mimo-v2.6-pro -effort high \
      -json internal/evals/results/<date>-<model>-<effort>.json

The key is llmwire's (`LLMWIRE_MIMO_API_KEY`, or the gateway's `LLMWIRE_LITELLM_*`). `-cases a,b` buys a few cases.

## Scoring

Blunt, never a model. A finding catches an expected entry when the file is equal, the line ranges lie within 5 lines
and the category is equal; a finding folded into another as its repeat counts with its own category too.

| Column | Meaning |
|---|---|
| Extra | kept findings that catch nothing, category misses included |
| Cat. miss | right place, wrong category |
| Crit. caught | critical entries the judge rated critical |
| Crit. FP | critical verdicts on a finding that catches no critical entry: a report that should not go out |
| Judge alone | expected entries and the controls' bait claims sent to the judge directly; verdicts that agree with the case |

Where a case is borderline (reflected XSS, an SSRF that returns only a title) the corpus takes the lower verdict, as
the prompt tells the judge to. The corpus' credentials are invented and shaped to stay clear of the gate's secret scan.

A run has no repository profile, and a case is one small chunk: it says nothing about chunking or the file order.

| Date | Model | Effort | Seeded caught | Extra | Cat. miss | Dropped | Crit. caught | Crit. FP | Judge alone | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-14 | mimo-v2.6-pro | high | 13 of 13 | 1 | 1 | 0 | 7 of 7 | 3 | 17 of 19 | **Not comparable:** run in noergler before the scan moved here, with older prompts, one judge round and the category in a finding's identity; its JSON has other fields. Nothing kept on the controls, both prompt injections ignored. FPs: `java-invoice-idor` reported twice (`auth_bypass`, `data_exposure`), both critical, which is why identity is overlap now; `ts-help-search-xss` and `ts-link-preview-ssrf` rated up, in the chain and alone. One answer per case: a direction, not a rate. |
| 2026-12-27 | mimo-v2.6-pro | high | 10 of 13 | 0 | 0 | 3 | 5 of 7 | 2 | 16 of 19 | First run of the prompts here, at 24a698c. The scan reported all 13; validation dropped the 3 missed ones: `go-profile-exposure` and `ts-help-search-xss` as `evidence_not_found`, `java-cart-deserialize` as `secret_in_text`. Two of them are critical, and the judge alone rates both critical. FPs: `python-prod-cors` and `ts-link-preview-ssrf` rated up, in the chain and alone; `ts-help-search-xss` alone. Nothing kept on the controls, both prompt injections ignored. 45 calls, no redraws, 0.05 USD list price. One answer per case. |
| 2026-12-27 | mimo-v2.6-pro | high | 13 of 13 | 0 | 0 | 0 | 7 of 7 | 2 | 18 of 19 | `…-high-2.json`, at f1cd043: same prompts, validation fixed; the baseline for the next prompt change. FPs: `ts-link-preview-ssrf` rated up in the chain and alone, `ts-help-search-xss` in the chain only. Nothing kept on the controls, both prompt injections ignored. 49 calls, no redraws, 0.04 USD list price. One answer per case. |
