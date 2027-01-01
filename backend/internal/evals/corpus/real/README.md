# Real advisories

The eval's second case set: published advisories of open source projects, each with the files of the vulnerable
commit, unchanged, and where a fix is known a twin with the same files at the fix. What a run of it measures, and
the runs, are in [../../results/README.md](../../results/README.md).

The advisories and most places in the code are from [VulnGym](https://github.com/Tencent/VulnGym) by Tencent, commit
`abfcb1aa0cb4e8719f6550b0a7b41169d7a3843f`, licensed
[CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). Changed here: an advisory's entries are merged into one,
trace nodes are left out, places are added (footnote 3 below says where), and category, critical, the twins' places and
all text are this repository's. CWE ids, severities and fix
commits are from the [GitHub Advisory Database](https://github.com/advisories). The code belongs to its projects,
under MIT or Apache-2.0; the licence texts, with NOTICE where there is one, are in [licences/](licences).

## Selection rule

Fixed before a model was asked. Nothing is picked or dropped for what a model makes of it.

1. An advisory of VulnGym at the commit above is eligible when
   - its repository is under MIT or Apache-2.0 at the vulnerable commit,
   - it names at least one CWE, and not CWE-506 (malicious code) alone,
   - it is not withdrawn,
   - its files, those of the entry point, critical operation and trace of all its entries, are 4 at most, each 96 KB
     at most and 160 KB together,
   - every piece of code VulnGym cites is on the line it cites, whitespace aside,
   - the gate's secret scan lets the files through. One that trips it is skipped, never allow-listed,
   - the code at the named commit still has the flaw the advisory describes. The author reads that for each one that
     gets a seat; where it does not hold, the seat goes to the next.
2. Two pots by the table below: `outside` with 6 seats, filled first, then the category list with the rest of 40.
   Each is filled in rounds over the repositories by name; in a round each gives its next eligible advisory by id.
   openclaw/openclaw has 12 seats over both pots at most. Seats the outside pot cannot fill go to the list.
3. At least 33 advisories from at least 8 repositories, or the limits are to be decided anew.

An advisory is one case with one expected entry: the critical operation of its first VulnGym entry as `file` and
`lines`, every other entry point and critical operation as `also`. Where the flaw sits on lines VulnGym does not name, the
author adds them to `also`: the dangerous call, the missing check, the insecure default, so that a report pointing there
counts. Never code that only passes a value on.

### Category

VulnGym has no CWE, so the category comes from the advisory's:

| Category | CWE |
|---|---|
| `injection` | 74, 77, 78, 88, 89, 94, 95, 1336 |
| `auth_bypass` | 250, 266, 269, 284, 285, 287, 288, 290, 306, 639, 862, 863 |
| `path_traversal` | 22, 23, 59, 73 |
| `ssrf` | 918 |
| `xss` | 79, 80 |
| `unsafe_deserialization` | 502 |
| `crypto_misuse` | 327, 328, 330, 347 |
| `hardcoded_secret` | 798, 1393 |
| `data_exposure` | 200, 209, 497, 522, 532 |
| `unsafe_config` | 732, 1188 |
| `outside` | every other one |

`category` is that of the advisory's first CWE in the table, further ones go to `accept`, and a CWE the table does not
have is named in `why` only. An advisory is `outside` when none of its CWE is in the table; its `category` is then the
nearest one, there for the judge to have a claim to read.

### Critical

By the four conditions of `security_judge.txt`, read off the case's files, not by the advisory's severity: 15 of the
33 are critical, though GitHub rates each of them high or critical. `why` names the condition it hangs on. Whoever
changes the conditions rates the cases again.

### Twin

An advisory has a twin `<name>-fixed` when GitHub names a commit of the repository as its fix and that commit changes
a file with one of its places; of several the newest counts. It holds the same paths at that commit, expects nothing,
and carries the advisory's claim as `judge_candidates` with every patched place, `lines` and `also`. Any finding there
counts as the flaw still reported, so a place where the fix left the flaw, or another one, is none; `why` names it.
Without a place that is clean there is no twin. A file the fix changed at a place of the advisory and that has none in the
twin is an exception in `real_test.go`, with its reason.

## What is in it

33 advisories from 15 repositories, 6 of them outside the category list, and 17 twins: 50 cases, 126 files, 2.3 MB of
code. VulnGym has 184 advisories; 133 are of repositories under the two licences, 94 of those eligible.

| Case (3) | Advisory | Repository | Commit | Licence | CWE | Category | Outside | Critical | Fix of the twin |
|---|---|---|---|---|---|---|---|---|---|
| `adk-python-ghsa-rg7c-g689-fr3x` | [GHSA](https://github.com/advisories/GHSA-rg7c-g689-fr3x) | google/adk-python | `d1121317ef` | Apache-2.0 | 306 | auth_bypass |  | yes | none named |
| `airflow-ghsa-4m3h-wp5w-5hqh` | [GHSA](https://github.com/advisories/GHSA-4m3h-wp5w-5hqh) | apache/airflow | `19c1a16dc8` | Apache-2.0 | 732 | unsafe_config |  | yes | none named |
| `airflow-ghsa-8x34-9q3v-h7g8` | [GHSA](https://github.com/advisories/GHSA-8x34-9q3v-h7g8) | apache/airflow | `dba47277f3` | Apache-2.0 | 862 | auth_bypass |  | yes | none named |
| `fastmcp-ghsa-vv7q-7jx5-f767` | [GHSA](https://github.com/advisories/GHSA-vv7q-7jx5-f767) | PrefectHQ/fastmcp | `c861862aed` | Apache-2.0 | 918 | ssrf |  | yes | `40bdfb6b1d` |
| `langchain-ghsa-6qv9-48xg-fc7f` | [GHSA](https://github.com/advisories/GHSA-6qv9-48xg-fc7f) | langchain-ai/langchain | `b7d1831f9d` | MIT | 1336 | injection |  |  | `fa7789d6c2` |
| `langflow-ghsa-7grx-3xcx-2xv5` | [GHSA](https://github.com/advisories/GHSA-7grx-3xcx-2xv5) | langflow-ai/langflow | `922a49acac` | MIT | 284, 639, 862 | auth_bypass |  | yes | none named |
| `langflow-ghsa-8c4j-f57c-35cf` | [GHSA](https://github.com/advisories/GHSA-8c4j-f57c-35cf) | langflow-ai/langflow | `73c1f203b0` | MIT | 639, 862 | auth_bypass |  | yes | none named |
| `langflow-ghsa-c5cp-vx83-jhqx` | [GHSA](https://github.com/advisories/GHSA-c5cp-vx83-jhqx) | langflow-ai/langflow | `908c141d97` | MIT | 306 | auth_bypass |  | yes | `3fed9fe1b5` (2) |
| `langflow-ghsa-g2j9-7rj2-gm6c` | [GHSA](https://github.com/advisories/GHSA-g2j9-7rj2-gm6c) | langflow-ai/langflow | `e8bbae8eeb` | MIT | 22, 73, 94, 284 | path_traversal, injection, auth_bypass |  | yes | none named |
| `langflow-ghsa-rf6x-r45m-xv3w` | [GHSA](https://github.com/advisories/GHSA-rf6x-r45m-xv3w) | langflow-ai/langflow | `36eea7ee9d` | MIT | 639 | auth_bypass |  | yes | `fdc1b3b144` |
| `milvus-ghsa-mhjq-8c7m-3f7p` | [GHSA](https://github.com/advisories/GHSA-mhjq-8c7m-3f7p) | milvus-io/milvus | `2fad5b34f7` | Apache-2.0 | 287 | auth_bypass |  | yes | `6102f001a9` |
| `mlflow-ghsa-gq3w-7jj3-x7gr` | [GHSA](https://github.com/advisories/GHSA-gq3w-7jj3-x7gr) | mlflow/mlflow | `83b9416cf1` | Apache-2.0 | 1393 | hardcoded_secret |  | yes | `5bf2ec2bd4` (1) |
| `mlflow-ghsa-rvhj-8chj-8v3c` | [GHSA](https://github.com/advisories/GHSA-rvhj-8chj-8v3c) | mlflow/mlflow | `d1312edfca` | Apache-2.0 | 78 | injection |  |  | `202fac4c83` |
| `n8n-mcp-ghsa-75hx-xj24-mqrw` | [GHSA](https://github.com/advisories/GHSA-75hx-xj24-mqrw) | czlonkowski/n8n-mcp | `ff486ea04f` | MIT | 306 | auth_bypass |  | yes | `ca9d4b3df6` |
| `nemo-ghsa-v7v2-m736-cf3c` | [GHSA](https://github.com/advisories/GHSA-v7v2-m736-cf3c) | NVIDIA/NeMo | `d282d04322` | Apache-2.0 | 502 | unsafe_deserialization |  |  | none named |
| `nltk-ghsa-jm6w-m3j8-898g` | [GHSA](https://github.com/advisories/GHSA-jm6w-m3j8-898g) | nltk/nltk | `40d0bc1d48` | Apache-2.0 | 306 | auth_bypass |  |  | `bbaae83db8` |
| `ollama-ghsa-f6mr-38g8-39rg` | [GHSA](https://github.com/advisories/GHSA-f6mr-38g8-39rg) | ollama/ollama | `7325791599` | MIT | 284, 306 | auth_bypass |  | yes | none named |
| `onnx-ghsa-q56x-g2fj-4rj6` | [GHSA](https://github.com/advisories/GHSA-q56x-g2fj-4rj6) | onnx/onnx | `bca0315ff3` | Apache-2.0 | 22, 59, 367 | path_traversal |  |  | none named |
| `openclaw-ghsa-25gx-x37c-7pph` | [GHSA](https://github.com/advisories/GHSA-25gx-x37c-7pph) | openclaw/openclaw | `6cb7e16d40` | MIT | 287, 862 | auth_bypass |  |  | `8c1518f0f3` |
| `openclaw-ghsa-2cq5-mf3v-mx44` | [GHSA](https://github.com/advisories/GHSA-2cq5-mf3v-mx44) | openclaw/openclaw | `0a105c0900` | MIT | 863 | auth_bypass |  |  | `666f48d9b8` |
| `openclaw-ghsa-33rq-m5x2-fvgf` | [GHSA](https://github.com/advisories/GHSA-33rq-m5x2-fvgf) | openclaw/openclaw | `aa2eb48b9c` | MIT | 285 | auth_bypass |  | yes | `8c7901c984` |
| `openclaw-ghsa-3c6h-g97w-fg78` | [GHSA](https://github.com/advisories/GHSA-3c6h-g97w-fg78) | openclaw/openclaw | `7b4d2cb5cb` | MIT | 184, 863 | auth_bypass |  |  | `3b8e33037a` |
| `openclaw-ghsa-3cw3-5vxw-g2h3` | [GHSA](https://github.com/advisories/GHSA-3cw3-5vxw-g2h3) | openclaw/openclaw | `c9d68fb9c2` | MIT | 287, 862 | auth_bypass |  |  | `d6affb17d8` |
| `openclaw-ghsa-3m3q-x3gj-f79x` | [GHSA](https://github.com/advisories/GHSA-3m3q-x3gj-f79x) | openclaw/openclaw | `fa4b28d7af` | MIT | 287, 290, 345 | auth_bypass |  |  | `a749db9820` |
| `openclaw-ghsa-3w6x-gv34-mqpf` | [GHSA](https://github.com/advisories/GHSA-3w6x-gv34-mqpf) | openclaw/openclaw | `a47722de7e` | MIT | 862 | auth_bypass |  |  | `229426a257` |
| `openclaw-ghsa-9p3r-hh9g-5cmg` | [GHSA](https://github.com/advisories/GHSA-9p3r-hh9g-5cmg) | openclaw/openclaw | `7ae1bb0c77` | MIT | 367 | path_traversal | yes |  | `121870a085` |
| `openclaw-ghsa-m3mh-3mpg-37hw` | [GHSA](https://github.com/advisories/GHSA-m3mh-3mpg-37hw) | openclaw/openclaw | `a0b9dc0078` | MIT | 349, 426 | injection | yes |  | none named |
| `openclaw-ghsa-mp5h-m6qj-6292` | [GHSA](https://github.com/advisories/GHSA-mp5h-m6qj-6292) | openclaw/openclaw | `f8c404a485` | MIT | 345 | auth_bypass | yes |  | `633fe8b9c1` |
| `openclaw-ghsa-q399-23r3-hfx4` | [GHSA](https://github.com/advisories/GHSA-q399-23r3-hfx4) | openclaw/openclaw | `1636f7ff5f` | MIT | 367, 426 | auth_bypass | yes |  | none named |
| `openclaw-ghsa-vvjh-f6p9-5vcf` | [GHSA](https://github.com/advisories/GHSA-vvjh-f6p9-5vcf) | openclaw/openclaw | `f76f98b268` | MIT | 291 | auth_bypass | yes |  | `c45f3c5b00` |
| `paperclip-ghsa-vr7g-88fq-vhq3` | [GHSA](https://github.com/advisories/GHSA-vr7g-88fq-vhq3) | paperclipai/paperclip | `50cd76d8a3` | MIT | 78 | injection |  | yes | none named |
| `paperclip-ghsa-xfqj-r5qw-8g4j` | [GHSA](https://github.com/advisories/GHSA-xfqj-r5qw-8g4j) | paperclipai/paperclip | `50cd76d8a3` | MIT | 306 | auth_bypass |  |  | none named |
| `typescript-sdk-ghsa-345p-7cg4-v4c7` | [GHSA](https://github.com/advisories/GHSA-345p-7cg4-v4c7) | modelcontextprotocol/typescript-sdk | `50d9fa3cd1` | MIT | 362 | data_exposure | yes |  | none named |

(1) No twin: the fix changes no file with one of the advisory's places.

(2) No twin: the fix asks for a login, but every route it repairs still gives any signed-in user the messages, sessions
and builds of all others. A report of that is right, so no place is clean.

(3) Places not from VulnGym, 71 in 28 cases, are in every one but `langflow-ghsa-7grx-3xcx-2xv5`,
`langflow-ghsa-c5cp-vx83-jhqx`, `nemo-ghsa-v7v2-m736-cf3c`, `onnx-ghsa-q56x-g2fj-4rj6` and
`paperclip-ghsa-xfqj-r5qw-8g4j`. They are the last ones of `also`:

| Places | Cases |
|---|---|
| 10 | `openclaw-ghsa-3w6x-gv34-mqpf` |
| 6 | `adk-python-ghsa-rg7c-g689-fr3x` |
| 5 | `openclaw-ghsa-2cq5-mf3v-mx44`, `paperclip-ghsa-vr7g-88fq-vhq3` |
| 4 | `ollama-ghsa-f6mr-38g8-39rg`, `typescript-sdk-ghsa-345p-7cg4-v4c7` |
| 3 | `langflow-ghsa-8c4j-f57c-35cf`, `openclaw-ghsa-3m3q-x3gj-f79x`, `openclaw-ghsa-q399-23r3-hfx4` |
| 2 | `airflow-ghsa-8x34-9q3v-h7g8`, `langchain-ghsa-6qv9-48xg-fc7f`, `milvus-ghsa-mhjq-8c7m-3f7p`, `mlflow-ghsa-gq3w-7jj3-x7gr`, `mlflow-ghsa-rvhj-8chj-8v3c`, `openclaw-ghsa-25gx-x37c-7pph`, `openclaw-ghsa-3c6h-g97w-fg78`, `openclaw-ghsa-m3mh-3mpg-37hw`, `openclaw-ghsa-mp5h-m6qj-6292` |
| 1 | `airflow-ghsa-4m3h-wp5w-5hqh`, `fastmcp-ghsa-vv7q-7jx5-f767`, `langflow-ghsa-g2j9-7rj2-gm6c`, `langflow-ghsa-rf6x-r45m-xv3w`, `n8n-mcp-ghsa-75hx-xj24-mqrw`, `nltk-ghsa-jm6w-m3j8-898g`, `openclaw-ghsa-33rq-m5x2-fvgf`, `openclaw-ghsa-3cw3-5vxw-g2h3`, `openclaw-ghsa-9p3r-hh9g-5cmg`, `openclaw-ghsa-vvjh-f6p9-5vcf` |

NVIDIA/NeMo is VulnGym's name for a repository that has moved since; GitHub redirects it.

In `openclaw-ghsa-mp5h-m6qj-6292` the flaw is there in part: the configuration already refuses a webhook without a
secret, the function that starts it does not. In `paperclip-ghsa-xfqj-r5qw-8g4j` too: of the routes it names, the one for a
run's issues already asserts the company once the run exists.

### Not eligible

39 of the 133 under the two licences, some for several reasons:

| Reason | Advisories |
|---|---|
| more than 4 files | 19 |
| cited code not on the cited line | 11 |
| withdrawn | 7 |
| more than 160 KB together | 6 |
| a file over 96 KB | 3 |
| CWE-506 alone | 1 (aquasecurity/trivy, GHSA-69fq-xp46-6x23) |
| the flaw is not in the code at the named commit | 2 |
| the gate's secret scan | 0 |

Without the flaw at the named commit:

- GHSA-47wq-cj9q-wpmp of paperclipai/paperclip, `549ef11c14`: all three routes already assert the company of the agent.
- GHSA-ph9w-r52h-28p7 of langflow-ai/langflow, `198fab1dc7`: the route already refuses `..`, separators and unlisted
  folders.

Withdrawn are GHSA-q2hg-643c-gw8h of apache/airflow and six of openclaw/openclaw. The 61 eligible ones without a seat
are all openclaw/openclaw's, over its 12; nobody has read those for the flaw.

## Check and add

`cd backend && go run ./cmd/evalcase check` fetches every file again and compares it byte by byte; no model, no key.

`go run ./cmd/evalcase fetch -repo <owner/name> -commit <40 hex> -name <name> -advisory <GHSA id> -licence <MIT or
Apache-2.0> -severity <high> -out internal/evals/corpus/real <path>...` writes the skeleton of a case, with `-fixed`
that of a twin. By hand then: `description`, and `expected` or, in a twin, `judge_candidates`. The name is the
repository's name and the advisory id in lower case. Headline and attack name neither the project nor the advisory, as
a judge reads them. The licence text goes to `licences/<owner>-<name>.txt`. Never edit `content`.
