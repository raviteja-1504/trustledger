# Benchmark harness

How the numbers on [/benchmarks](https://trustledgerapp.dev/benchmarks) are produced, so anyone
with this repository can reproduce them.

## Corpora

| Corpus | Version | Languages | Where to get it |
|---|---|---|---|
| OWASP-style SAST Benchmark (0llino) | Go 0.5.1, PHP 0.3.2, Ruby 0.3.2, Rust 0.5.2 | Go, PHP, Ruby, Rust | https://github.com/0llino/sast-benchmark |
| OWASP Benchmark for Java | 1.2 | Java | https://github.com/OWASP-Benchmark/BenchmarkJava |
| OWASP Benchmark for Python | 0.1 | Python | https://github.com/OWASP-Benchmark/BenchmarkPython |
| NIST SARD Juliet Test Suite for C# | as distributed by SARD (the archive carries no version number) | C# | https://samate.nist.gov/SARD/test-suites |
| NIST SARD Juliet Test Suite for C/C++ | 1.3 | C, C++ | https://samate.nist.gov/SARD/test-suites |
| OWASP Juice Shop | 20.3.0 | TypeScript/JavaScript | https://github.com/juice-shop/juice-shop |
| Snyk VulnBench | 2.0.0 (corpus commit 385a375) | Go, JavaScript/TypeScript, Python, Java | https://github.com/snyk-labs/snyk-vulnbench |

Each corpus labels its test cases: a vulnerable case and a safe twin per vulnerability category (Juliet: a bad and
a good region in every case; Juice Shop: the `vuln-code-snippet vuln-line` markers in its own source).

## Running a corpus

The probes in `harness/` are Jest tests that call the production scanner (`runScan`) on a directory in batches, the
same way a pull request is scanned, and write every finding as a TSV row. They are stored as `.txt` so the normal
test run doesn't pick them up; copy one into `src/__tests__/` to use it:

```sh
cp benchmarks/harness/probe.test.ts.txt src/__tests__/zzProbe.test.ts        # directory probe (sast-benchmark, Juice Shop)
cp benchmarks/harness/juliet.test.ts.txt src/__tests__/zzJuliet.test.ts      # batched probe (Juliet C#, OWASP Benchmark)
cp benchmarks/harness/juliet-c.test.ts.txt src/__tests__/zzJulietC.test.ts   # Juliet C/C++

# e.g. sast-benchmark Go:
ROOT=/path/to/sast-benchmark/go EXT='\.go$' OUT=sb_go.tsv npx jest src/__tests__/zzProbe.test.ts

# e.g. OWASP Benchmark for Java, with its helper classes scanned alongside the test cases:
JROOT=/path/to/BenchmarkJava/src/main/java/org/owasp/benchmark CWES=testcode EXTRA=helpers \
  SRC='^BenchmarkTest' EXT='\.java$' OUT=benchjava.tsv npx jest src/__tests__/zzJuliet.test.ts
```

Delete the copied probes afterwards; they are not part of the test suite.

## Scoring

`scorers/` holds one script per corpus. Each reads the corpus's own labels and the probe TSV and prints a table of
true/false positives and negatives per category; with `JSON_OUT=<file>` it also writes those counts as JSON.

```sh
node benchmarks/scorers/score_sb.js /path/to/sast-benchmark/go/expectedresults-0.5.1.csv sb_go.tsv
node benchmarks/scorers/score_benchjava.js /path/to/BenchmarkJava/expectedresults-1.2.csv benchjava.tsv
node benchmarks/scorers/score_juliet.js /path/to/juliet-cs/src/testcases juliet_cs.tsv "CWE89_SQL_Injection/s01,..." '<file regex>' '\.cs$'
```

The score is TPR − FPR in percentage points (the OWASP Benchmark convention). The report also shows, from the same counts:

- **Recall (TPR)** = TP / (TP + FN): the share of labelled vulnerabilities found.
- **False-positive rate (FPR)** = FP / (FP + TN): the share of safe samples flagged.
- **Precision** = TP / (TP + FP): of everything flagged, the share that was a labelled vulnerability. Counts are pooled across
  categories before dividing, never an average of category ratios. It is 0 (not NaN) when nothing was flagged.
- **Throughput and peak memory**: the probe harness logs `files=N findings=M ms=T rssMb=R`; `rssMb` is the highest resident
  memory sampled after each batch of 300 files, so it is a high-water mark. The report shows the **highest** of any run (capacity
  is sized to the worst case) and says so when no run recorded it. Runs made before this was added have no figure; it is not estimated.

Benchmark figures come only from the labelled public corpora above. They are never mixed with what scans of customers' code
find: production scans have no ground truth, so no rate can be computed from them. The mapping from TrustLedger rule
ids to each corpus's categories is the `RULES` table at the top of each scorer. Mapping changes are listed here
because they move scores without any engine change:

- 2026-10-31: `codeinj` also counts `ssti`. Template injection is code injection (CWE-1336 is a child of CWE-94),
  and the sast-benchmark Go suite files its template-injection cases under `codeinj` (Go: +1 point).

## Building the report

`build-report.mjs <run.json>` runs every scorer with `JSON_OUT` and writes `src/data/benchmarks.json`. `run.json`
names the engine commit and, per corpus, the metadata, the TSV, the scorer arguments and the measured file count and
wall-clock time. Curated content — the false-positive and false-negative examples (each citing a corpus case id),
the known limitations, the comparison status and the history table — lives in `report-notes.json`.

## Refreshing only the sast-benchmark corpora

The other corpora need downloads (NIST SARD, OWASP, Snyk), so when only 0llino/sast-benchmark was re-run, patch just its four
corpora and leave everything else in `src/data/benchmarks.json` untouched. Run the directory probe once per language, keep each
probe's findings file and console log under `<dir>/<lang>.tsv` and `<dir>/<lang>.log`, then:

```sh
node benchmarks/refresh-sast-benchmark.mjs /path/to/sast-benchmark <dir> <engine commit>[+] [YYYY-MM-DD]
```

The counts come from `scorers/score_sb.js` (JSON_OUT), the same way `build-report.mjs` gets them. Add the matching history
points and any new false-positive / false-negative examples to `report-notes.json`, then run the tests (`publicEvidence`
checks the report's consistency).

Two kinds of "miss" in this suite are not engine gaps, and are explained in the report rather than tuned away: cases that call a
function defined in the same file which only imitates a library call (`simulated_reqwest_get`, `aes_ecb_encrypt`), and cases
where the corpus label disagrees with the library's real behaviour (Nokogiri's default parse, `yaml.Unmarshal` into `interface{}`).
Likewise a case the corpus calls safe but that keeps a bypassable guard (`start_with?("/")` on a redirect target, a literal JWT key
behind an algorithm check) is reported by the scanner and listed as a false positive.

## What is not measured yet

- **Trace accuracy**: no public corpus labels the expected source-to-sink path.
- **Other scanners**: CodeQL and Semgrep have not been run under identical conditions; no comparison is published
  until they have.
- **Kotlin / Android**: there is no public labelled corpus; the engine is tested against AndroGoat and Goatlin by
  hand and in unit tests, not scored.

## VulnBench 2.0

108 attacker-reachable vulnerabilities in the 20 `fixtures/app-project-*` applications. Unlike the corpora above it has no safe twins, so it
is reported separately (recall and a precision lower bound) and is not pooled into the TPR/FPR figures.

```sh
git clone https://github.com/snyk-labs/snyk-vulnbench
cp benchmarks/harness/vulnbench.test.ts.txt src/__tests__/zzVulnBench.test.ts
FIX=/path/to/snyk-vulnbench/fixtures OUT=/path/to/out npx jest src/__tests__/zzVulnBench.test.ts
python benchmarks/scorers/score_vulnbench.py /path/to/snyk-vulnbench/fixtures /path/to/out result.json
```

`score_vulnbench.py` implements the benchmark's published matching rule (type match plus the endpoint rule within 2 lines; see
`docs/benchmark.md` in the VulnBench repository) and also reports a looser variant (any labelled location within 2 lines) as a
sensitivity check. It is our implementation of that rule, not Snyk's harness. The per-vulnerability result is published at
`/benchmarks/vulnbench.json` (`src/data/vulnbench.json`). Delete the copied probe afterwards.
