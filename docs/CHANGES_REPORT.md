# Cipher Cracker Toolkit: change report

**Scope:** everything changed since commit `042a372` ("Update README.md"), the starting point of this work.
**Date:** 2026-11-23
**Measurement setup:** all figures were measured on the development machine (Windows 11, 20 logical CPUs, Python 3.15.2; the tests also pass on Python 3.14). Timings vary roughly 1.5–2× between runs on the same machine, so speed-ups are side-by-side comparisons of old and new code run under the same conditions.

The work happened in three stages:
1. A performance audit and bug fixes.
2. Annealing fixes and the new Two-Layer Solver.
3. TUI consistency and a launcher redesign.

---

## 1. Summary

| Area | Result |
|---|---|
| Speed | Core n-gram scoring 6.9× faster. Substitution, transposition and Vigenère annealing 5.6–7.4× faster with identical results. The default 5-gram model loads in ~0.03 s instead of 2.27 s. |
| Correctness | About 25 confirmed bugs fixed (section 4), including two tools that could not start on a machine without numpy and dictionary attacks that discarded the correct key. |
| Annealing | One shared engine and temperature schedule, validated by measured success rates. Five solvers that started at temperatures of 1,000–10,000 (mostly a random walk) were moved onto it. |
| New capability | Two-Layer Solver (menu 37): substitution, transposition and Vigenère-family layers in any two-layer combination, solved jointly. The session keeps the ciphertext so you can try other combinations. |
| TUI | One colour palette and banner style across all 33 tools. Redesigned launcher: two-column layout, a description of the highlighted tool, multi-digit hotkeys, Help and About pages, and errors that no longer close the app. |
| Quality | 20 unit tests (up from 5). Compiled bytecode removed from git, `.gitignore` added, no third-party dependencies. |

---

## 2. Performance

### 2.1 Scoring core (`scripts/ngram_scoring.py`)
- **Rolling n-gram index:** one multiply-add per letter instead of one per n-gram character.
- **Text to letter codes in C:** conversion uses `bytes.translate` instead of a Python character loop.
- **Model cache:** the parsed text-format model is cached as a binary table in `N-grams/.cache/`. The cache is rebuilt automatically if the source file changes, and the folder is git-ignored.
- **Word spacing (`add_spaces`):** now uses back-pointers instead of copying the output string at every step. The output is unchanged. (Since stage 9 it runs in C: section 13.3.)

### 2.2 Measured speed-ups (old vs new, same inputs)

| Operation | Before | After | Speed-up |
|---|---|---|---|
| `score_text`, 208 letters | 65 µs | 9 µs | 6.9× |
| Substitution annealing, per step | 94 µs | 13 µs | 7.4× |
| Transposition annealing, per step | 111 µs | 16 µs | 7.1× |
| Vigenère annealing, per step | 111 µs | 20 µs | 5.6× |
| One default annealing pass (1.06 M steps), substitution / transposition / Vigenère | 99 / 118 / 117 s | 13 / 17 / 21 s | — |
| Permutation solver | — | — | 4.4–7.2× (annealing), 6.4–9.9× (brute force) |
| Columnar dictionary batch (30,000 words) | 0.78 s | 0.22 s | 3.6× |
| Word spacing, 400 / 800 letters | 0.88 / 4.20 s | 0.32 / 2.43 s | 2.8× / 1.7× |
| Loading the default 5-gram model | 2.27 s | ~0.03 s (cached) | — |

### 2.3 How the speed-ups were achieved
- **Substitution and transposition annealing:**
  - **Constant terms computed once.** Letter IoC and entropy cannot change under a substitution key (a bijection) or a transposition (a reordering), so the solvers no longer recompute them on every step.
  - **Fast decryption.** Transposition decrypts with one C-level slice copy per column.
- **Vigenère annealing:** only the key column that changed is re-decrypted on each step.
- **Dictionary attacks:**
  - The word list is cached in memory.
  - Each distinct column order is evaluated only once (46% of dictionary words share an order with an earlier word).
  - Small runs execute in one process, which is faster than starting a process pool.
  - A full 435,723-word Vigenère run takes **8.5 s** on the parallel path and ranks the correct key first.

### 2.4 How equivalence was verified
For every rewritten solver, the original code (taken from git) and the new code were run with the same random seeds, and returned identical keys and scores. Scoring functions, the text-model parser and the transposition decryptors were compared on thousands of random inputs and produced byte-for-byte identical outputs.

---

## 3. Annealing settings and the Two-Layer Solver

### 3.1 What was measured
- **Score scale.** All annealing solvers score candidates with mean n-gram log score × entropy^0.5. Because it is a mean, its scale does not depend on text length.
  - One key change moves the score by a median of 0.5–2 points from a random key.
  - Next to the correct key, one change moves it by 25–40 points.
- **The 20 → 0.1 schedule works.** The existing schedule (geometric cooling from 20 to 0.1) solved every test case at its default 1.06 M steps:

  | Solver | Test cases | Solved |
  |---|---|---|
  | Substitution | 80, 120 and 200 letters | 8/8 each |
  | Transposition | widths 8, 12 and 16 | 8/8 each |
  | Vigenère | periods 7 and 15 | 6/6 each |

  Those three solvers keep their settings.
- **The high-temperature solvers were mostly random walks.** Beaufort, Porta, Gronsfeld, columnar transposition (single and double) and Gromark started at 1,000–10,000. With linear cooling from 1,000, the temperature only drops below ~20 in the last ~2% of the run.

### 3.2 What changed
- **`scripts/annealing.py` (new):** the shared engine. It cools geometrically from 20 to 0.1 over a fixed step budget, finishes with a hill-climbing polish, and Ctrl+C keeps the best result found so far.
- **`scripts/periodic_solver.py` (new):** one fast solver for Vigenère, Beaufort, Porta and Gronsfeld. The Beaufort, Porta and Gronsfeld tools now use it.
- **Columnar transposition and Gromark:** their annealing modes now use the shared engine.
- **Results, compared with the old versions** (the new versions run several independent searches by default):

  | Solver | Old | New |
  |---|---|---|
  | Beaufort | 5/6 | 6/6 |
  | Porta | 6/6 | 6/6 |
  | Gronsfeld | 6/6 | 6/6 |
  | Gromark | 0/8 | 1/8 |

  Gromark remains weak; see section 6.

### 3.3 Two-Layer Solver (menu 37, `scripts/two_layer.py`, `scripts/layered.py`)
- **How it works:**
  - Each layer has its own key: a substitution alphabet, a column order, or a periodic key.
  - One joint annealing search changes one layer's key per step and scores the fully decrypted text.
  - Independent runs execute in parallel across CPU cores, and the tool reports how many reached the same plaintext.
- **Combinations:**
  - Substitution + transposition: either order; they commute, so the order does not matter.
  - Transposition → Vigenère-family.
  - Vigenère-family → transposition.
  - Substitution → Vigenère-family.
  - Vigenère-family → substitution.
  - Double transposition.
  - Substitution + substitution: two simple substitutions compose into one, so this is solved as a single substitution.
- **Built-in test mode:** encrypts a sample text with random keys, so the solver can be checked on a known answer.
- **Session loop (stage 3):** after a search, the tool stays in the module with the ciphertext remembered. From there you can:
  - try another combination or settings;
  - repeat the last search, adding to the results;
  - review or save the results;
  - view the ciphertext statistics;
  - enter a new ciphertext, or make a test ciphertext and switch to it.
- **Measured success per independent run** ("solved" = at least 90% of letters correct; 5 trials per row, 4 for the Vigenère → substitution row):

| Combination | Letters | Steps per run | Solved per run |
|---|---|---|---|
| Substitution + Transposition, width 8 | 300 and 600 | 400,000 | 4/5 each |
| Substitution + Transposition, width 12 | 400 | 1,500,000 | 2/5 |
| Substitution + Transposition, width 16 | 600 | 1,500,000 | 1/5 |
| Transposition (w 8) → Vigenère (period 7) | 300 / 600 | 400,000 | 4/5 / 5/5 |
| Vigenère (period 7) → Transposition (w 8) | 400 | 1,500,000 | 3/5 |
| Substitution → Vigenère (period 5) | 300 and 600 | 400,000 | 5/5 each |
| Vigenère (period 5) → Substitution | 400 | 1,500,000 | 3/4 |
| Transposition (w 5) + Transposition (w 7) | 300 and 600 | 400,000 | 5/5 each |

- **Defaults:** the default budgets are at least the values shown, with 4 independent runs.
- **Rejected idea:** a "solve the transposition first" stage, using trigram coincidence (which substitution cannot change), was tested. It did not improve success, so it was not kept.

---

## 4. Bugs fixed

Each fix was reproduced before the change and re-tested after it.

**Tools that could not run, or returned no or wrong results**
- **Hill and Gromark** could not load on this machine because they need numpy, which is not installed. Both are now standard-library only:
  - Hill uses exact integer matrix arithmetic. Inverses were checked on 3,000 random matrices.
  - Hill's 2×2 brute force previously kept only IoC-window matches in enumeration order, and missed the true key in a test case. It now ranks all keys by n-gram score and puts the true key first.
- **Vigenère, Beaufort and Porta dictionary attacks** discarded candidates outside a narrow IoC window (0.065–0.070). The original returned no result at all for a test text whose plaintext IoC was just over 0.070. These attacks now also keep the best n-gram candidates, and the correct key ranks first. Phrases containing spaces now match.
- **Autoclave:**
  - Frequency mode always returned 0 results: a call passed the wrong number of arguments, and the error was silently ignored.
  - With no crib, every word counted as a match.
- **Gromark:**
  - Spaces shifted the running key.
  - Primers starting with 0 (10% of the space) were never searched.
  - Modes 3 and 4 could never produce a result, and queued about 40 million jobs. They now require a crib and show the search size before starting.
  - The genetic algorithm crashed with 1-letter keywords.
- **Playfair:** J in the key or ciphertext was dropped instead of becoming I. With no crib, every dictionary word was reported as a "phrase match".
- **Gronsfeld:** spaces shifted the key.
- **Scytale:** about half of the valid side counts were skipped.
- **Substitution annealing:**
  - "Pure IoC" mode gave every key the same score, so the search was random. It now switches to Combined mode with an explanation.
  - In Combined mode, an IoC far outside the target range could invert the search.

**Crashes and corrupted output**
- **Running key:** a key shorter than the text crashed; it now shows a clear message.
- **Vigenère auto-solver:** crashed with a division by zero on input with no letters.
- **Permutation solver:** accepted widths of 0 or less, which crashed or produced garbage.
- **Columnar transposition:** highlighting could insert colour codes inside other colour codes.

**Statistics and performance**
- **Kasiski:** used only the first 10 repeated sequences for its statistics. It now uses all of them, with no measured change in accuracy (25/35 top-1 and 35/35 top-3 before and after).
- **Columnar transposition:**
  - The IoC calculation was quadratic.
  - The double-transposition search repeated the inner decryption for every outer key.

---

## 5. TUI and launcher (stage 3)

- **One theme (`scripts/theme.py`).**
  - Every tool and the launcher import their colours from one place.
  - The previous dark grey (colour 238) and dark red (88) were nearly invisible on dark terminals; the new palette was chosen to be readable on both dark and light backgrounds.
  - `NO_COLOR` turns colours off.
  - All 33 tools use the same `banner()` title block and option style.
- **Launcher (`main.py`).**
  - **Layout:** two columns on wide terminals, so every tool fits on one screen; one scrolling column on narrow ones. Rendering was checked from 120×45 down to 50×16.
  - **Description line:** a one-line description of the highlighted tool appears under the menu.
  - **Multi-digit hotkeys:** typing `3` then `7` reaches tool 37. Previously only 0–9 worked.
  - **Help page:** controls, a suggested workflow for an unknown ciphertext, how scoring works, and a description of every tool. **About page:** version, licence and n-gram data source.
  - **Errors:** Ctrl+C inside a tool returns to the menu instead of quitting. A crash in a tool shows its traceback instead of a 2-second flash.
  - **Lazy loading:** tools are imported when opened, so start-up is faster, a broken tool cannot stop the menu from loading, and parallel worker processes are lighter.
  - **Plain-text fallback:** a plain-text menu is used when input is piped.
- **Typo fix:** "Simmulated Annealing" in the menu.

---

## 6. Known limitations and open items

- **Gromark annealing** solves only 1/8 test cases. A neighbouring primer produces an unrelated key, so the search has no gradient. It needs a different attack, for example primer search with a crib.
- **Hard two-layer cases:** wide transpositions (width ≥ 12) under substitution, and texts under about 200 letters, often need several independent runs, and may not be solvable at all.
- **Unguarded number prompts:** several tools still use bare `int(input())` prompts. Gromark, for example, raises an error on non-numeric input. The launcher now catches these, but the prompts themselves were not hardened.
- **Not changed:**
  - The XOR, modular and four-square solvers were not optimised.
  - Modular ADD-SUB's base-1 setting only affects the display.
  - Bifid has no period option.
  - Crib drag, keyword alphabet and Bifid mishandle non-ASCII letters.
  - Six copies of the IoC function remain.

---

## 7. Files

**New**
- `scripts/annealing.py`: the shared annealing engine.
- `scripts/periodic_solver.py`: the periodic-key solver (Vigenère, Beaufort, Porta, Gronsfeld).
- `scripts/layered.py`: the stacked-layer model used by the Two-Layer Solver.
- `scripts/two_layer.py`: the Two-Layer Solver tool.
- `scripts/attack_support.py`: shared dictionary-attack code.
- `scripts/transposition_core.py`: fast transposition decryptors.
- `scripts/theme.py`: the colour palette and banner helpers.
- `tests/test_core.py`, `tests/test_layered.py`, `tests/__init__.py`: tests.
- `.gitignore`, `docs/CHANGES_REPORT.md`.

**Removed from git:** 37 compiled `__pycache__/*.pyc` files. They are regenerated automatically and now ignored.

**Modified:** `main.py`, `README.md`, `utils/utils.py`, and 33 of the 34 existing Python files in `scripts/` (all except the empty `__init__.py`), covering the performance work, bug fixes, solver ports, and theme changes.

**Tests:** run `python -m unittest discover -s tests -t .` from the repository root (20 tests).

---

## 8. Stage 4 (2026-11-27): Unknown Cipher Analyzer and an audit of every tool

**Goal:** a user with an unknown ciphertext and no clues should be guided to the right attack, and each tool on that path should work.

### 8.1 New: Unknown Cipher Analyzer (menu 39)

`scripts/cipher_profile.py` (statistics and rules) and `scripts/cipher_analyzer.py` (screen). The method comes from the K4 workbench's screens: each statistic is compared with references of the same length, rather than with fixed thresholds. The references are 400 English passages, random letters, shuffled English and shuffled copies of the text.

- **Output:** ranked pathways, each with the tools to open, then instant attacks, then optional parallel hill-climbing.
- **Instant attacks:** affine/Caesar, routes, rail fence, every columnar order up to width 7, periodic keys by frequencies, autokey and Hill.
- **Accuracy:** README, "Unknown Cipher Analyzer", has the table.
- **Changes during development, each made after a measured failure:**
  - **Period test.** It is Bonferroni-corrected, because about 30 periods are tested at once. Running-key texts had been flagged as periodic.
  - **Choosing the key length.** A divisor or a multiple of the strongest period is chosen by a measured test. The tool had reported 3 for a period-6 key.
  - **"Letter counts kept" when the letters are English.** Chi-squared alone now puts a text in this branch. A rail fence of a passage with a low IoC had been routed to the polyalphabetic branch.
  - **Borderline IoC.** An IoC within 3 SD of the English mean keeps both branches open. Some Caesar texts had been misrouted.

### 8.2 New: session ciphertext (`scripts/session.py`)

- **Set once:** with `C` in the launcher, or automatically by tool 39.
- **Offered everywhere:** every ciphertext prompt accepts Enter to use it. The prompt matcher was checked against every `input()` prompt in the toolkit.
- **Multi-line paste:** a paste into a ciphertext prompt is collected whole instead of spilling into the next prompts.
  - **Untested:** this paste detection reads the console input buffer, so it cannot be tested with piped input. It was not tested in a real console.

### 8.3 Audit

Three independent read-only audits covered every module, and each reported finding came with a reproduction. Findings fixed (tests in `tests/test_audit_fixes.py`):

| Tool | Problem (reproduced) | Fix | Check after the fix |
|---|---|---|---|
| 22 Rail fence | Kept spaces, so grouped ciphertext decrypted wrongly. A `*` in the text corrupted the output. No ranking or offsets, and a 20-rail cap. | Rewritten. A permutation replaces the marker characters, and every rail count 2-40 × every offset × both directions is ranked by n-grams. | The audit's grouped example ranks first. Round trips pass with offsets and `*`. |
| 23 Matrix Permutation | Refused prime lengths. Mishandled non-A-Z letters. Layout numbers differed from 32/37. One prompt per width and no time estimate. | Any width allowed, letters A-Z only, layouts numbered as in 32/37. One brute-force limit, a time estimate before starting, keys also printed in tool-20 form. | A 397-letter (prime) columnar is solved. |
| 20 Columnar | Exhaustive search kept every result (368 MB at width 9). Keys from 23/32/37/38 could not be entered. Only one layout in direct decrypt. | Workers enumerate their own orders and keep the top 200. `transposition_core.parse_column_key` accepts keywords, digit keys and printed read orders. Direct decrypt offers all four layouts. | Width 9: 9.8 MB in the parent, 5.3 s (parallel), correct key. Every key form gives the same order. |
| 38 Known-plaintext columnar | The recovered key was never shown. A reversed range (`8-2`) crashed. Huge searches started without warning. | Key shown as letters (`?` = not fixed). Ranges accepted in either order. Confirmation above 50 million orders. | Planted key `KEY` is displayed. |
| 21 Scytale | The key was called "sides" but is the number of columns. | Labelled as columns, with the row count shown too. | — |
| Launcher | At 120×30 the menu fell back to one scrolling column: 20 entries visible, "↓ 27 more" (the audit's render). | System entries moved to hotkeys. Two columns from 88 columns wide, three from 132. | All tools visible at 100×30, 120×30 and 140×30 (rendered with a mocked terminal size). |
| 9 Playfair | Every plaintext printed 50 times. No working keyless attack: memetic 9-15% of letters correct. | Print fixed. New `playfair_anneal.py` (square annealing, parallel runs, agreement count) as mode `A`, and as a hill-climb in tool 39. | 304 letters, 1,000,000 steps per run: 2 of 8 runs found the key at start temperature 8, 1 of 8 at 20. Failed runs stall at about half the true key's fitness. 8 runs per setting is too few to rank the two settings. |
| 5 Hill | The known-plaintext attack crashed on a misaligned crib, or printed "Success!" with a wrong key. IoC prompts had no effect. No 3x3 attack without known plaintext. | New ciphertext-only row attack for 2x2 and 3x3 (each key row scored alone by letter frequencies). Known-plaintext attack for any crib, position known or unknown, cross-checked against every crib block. Unusable cribs explained. IoC prompts removed. Encrypt mode. | 3x3 solved from 150 and 300 letters (0.9 s and 1.8 s). Known-plaintext with unknown position finds the key, 7 of 7 blocks confirmed. |
| 4 Autoclave | Dictionary attack discarded the key when the plaintext IoC was outside 0.065-0.070. No direct decrypt. Vigenère plaintext autokey only. | Rewritten. Primer-free attack: ciphertext autokey decrypts directly past the primer, and plaintext autokey splits into chains with 26 choices each. Plaintext and ciphertext autokey, both tableaux, decrypt, encrypt, and an n-gram-ranked dictionary mode. Added to tool 39's instant attacks. | Plaintext autokey: 4 of 4 planted texts fully recovered, 0.8-1.6 s. Ciphertext autokey: right primer length, 92-98% of letters (the misses are primer letters). |
| 6 XOR, 7 Modular | IoC filter discarded the correct key, and results were ranked by IoC. Modular advanced the key on spaces and read a space in the key as a shift. | Keep the top 25 by n-gram cost outside the IoC window and rank by n-gram cost. Key advances on letters only, and non-letters are dropped from the key. | Key LANTERN ranked first in both. `HELLO WORLD` + `AB` = `HFLMO XOSLE`. |
| 3 Gronsfeld | Exhaustive search kept every key's result in memory. The audit measured 81 MB at length 5 and extrapolated about 8 GB at 7. | Workers generate their own key ranges and keep the best 50. | 100,000 keys: 50 kept, 23.8 MB, the planted key ranked first. |
| 30 Vigenère auto-solver | "CRACK SUCCESSFUL" on random text. Periods 1-20 only. | Key length from the corrected column-IoC test. Vigenère and Beaufort. Verdict against same-length English. Maximum period chosen by the user. | Key LIGHTHOUSE recovered. Random letters: "not solved". |
| 34 Crib drag | Vigenère only, and 400+ unranked rows. | Vigenère, Beaufort and Variant Beaufort. Ranked by how English the key fragment looks. Fragments that repeat with a period are listed. | Running key: true position 4th of 1,077. KRYPTOS key: true position first among repeating fragments, period 7. |
| 33 Word pattern | First 15 matches shown alphabetically. No cross-word consistency. | Joint beam search with one-to-one letters, plus 4 substitution-annealer runs, ranked by the share of dictionary words. | 3 of 4 test sentences solved (79/79, 79/81 with DOG/GOD ambiguous, 94/94). The 51-letter sentence failed. |
| 15 Four-square | J was dropped from the ciphertext, shifting every digraph after it. | J → I. | — |
| 36 Friedman, 40 IoC, 41 Frequency | Overconfident advice. Output printed before the empty-input check. | Estimates worded as rough, with measured errors quoted. Input checked first. | Friedman measured: 7-letter key estimated as 9.9 and 12.5, 10-letter key as 7.5 and 15.8. |
| 14 Porta, 13 Beaufort, 3 Gronsfeld, 2 Gromark | Porta asked for a temperature and cooling rate it ignored. A misleading "alphabet" error. Gromark silently accepted a primer that was not 5 digits. | Prompts removed, error message corrected, primer validated. | — |

### 8.4 Not done (open)

- **Four-square annealing speed:** about 3 minutes per run (audit measurement). Not changed.
- **Vigenère (tool 1) annealing:** not seeded with the frequency key. The default budget is about 165 s per key length (audit measurement). Tools 30 and 39 now give the frequency solution instantly.
- **Bifid:** no key search, and no period option.
- **Inputs:** Caesar and affine score texts under 5 letters as "inf". `float(input())` is unguarded in Vigenère and Beaufort mode 2.
- **Matrix Generator:** gives nothing useful on prime lengths.
- **Playfair annealer:** its success rate was measured on one 304-letter text only.

### 8.5 C-engine prompt and the KRYPTOS tableau

- **C-engine notice:** the launcher header says "C engines not built: 45" while they are missing.
- **Build offer:** tools 23, 32 and 38, which have C engines, say so before running in Python and offer to build them on the spot (`B`). The quoted speed-ups are the README's measured ones.
- **KRYPTOS tableau in tool 39:** the instant periodic attack also tries Vigenère and Beaufort on the KRYPTOS-keyed tableau (`cipher_profile.KEYED_ALPHABETS`). On Paradigm CTF PK1, which is Vigenère on the KRYPTOS alphabet, it recovers the key PROVENANCE and the plaintext instantly.

### 8.6 Speed (C) and new solvers

**Profile first.** In a substitution + transposition annealing run, `ngram_total` took 1.76 of 2.36 s (75%); decryption took 0.07 s. So instead of porting every module to C, the n-gram total was ported and is selected automatically by `ngram_scoring` when the library is built. Results are unchanged: a run with the same seed gives the same score with and without C.

| What | Before | After |
|---|---|---|
| `ngram_total`, 300 letters | 16.4 µs | 3.4 µs (about 1 µs of it is the ctypes call) |
| Annealing step, substitution + transposition | 40.1 µs | 10.8 µs |
| Annealing step, Vigenère | 50.4 µs | 17.1 µs |
| Four-square annealing step | 176 µs (audit measurement) | 22 µs |
| Quagmire I-III over 341,591 dictionary alphabets, period 6 | 56 s (first version, one process) | 8.8 s |

**New C kernels** (library version 3, `scripts/native/fast.py`):
- n-gram total;
- keyed-alphabet chi-squared fit;
- Gromark primer screen;
- Bifid/Trifid decryption;
- Four-square decryption.

Each has a Python reference, and `tests/test_new_solvers.py` requires identical results. A library missing a function now counts as "not built" instead of raising.

**New tools:**
- 17 Quagmire (keyword alphabets);
- 18 Bifid / Trifid solver;
- 19 Gromark solver;
- 24 Routes & Irregular, using transposition families ported from the K4 workbench (one change: `tuple(src)` instead of `bytes(src)` for texts over 255 letters).

**Tool 39 (analyzer):**
- With a key length found, its instant attacks now include the dictionary Quagmire search.
- With the C engines, the exhaustive columnar search goes to width 8.

**Measured on planted texts:**

| Solver | Text | Result |
|---|---|---|
| Quagmire | LIGHTHOUSE alphabet, Quagmire I, II and III | All three recovered. |
| Routes & Irregular | Width-12 spiral, TOMATO Myszkowski, BALLOONS AMSCO | All three found. |
| Gromark | 250 and 400 letters | 4 of 4 solved. |
| Gromark | 150 letters | 1 of 2. |
| Four-square | 300 letters, 8 runs of 1,000,000 steps | 2 of 8 runs solved, 48 s in all. |

The Gromark screen alone ranked the true primer only 129th-1,051st of 100,000. That is why the best 3,000 primers are refined: given the right primer, refining recovered 100% of the plaintext.

### 8.7 Tests

`python -m unittest discover -s tests -t .` runs 64 tests: 28 from earlier stages, 12 for the analyzer, 16 for the audit fixes and 8 for the new solvers and C kernels. With the C library built, all 64 run (about 100 s). Without it, the 10 native tests (6 earlier, 4 new) are skipped.

---

## 9. Stage 5 (2026-11-27): every engine in C, compute settings, menu v2.1

Menu numbers in this section are the current numbers; sections 1-8 use the numbers of their time.

### 9.1 C only, no Python fallback

Every annealing, dictionary and large brute-force search now runs in C. The Python search loops they replaced were deleted, not kept as fallbacks. Small keyspaces still loop in Python around C scoring (Caesar, Affine, crib-drag offsets, the Vigenère Auto-Solver's per-column shift fit). Dead Python code found by a scan for unreferenced functions was deleted too: a pure-Python Vigenère solver in tool 21, `caesar.save_caesar_results` and `transposition_families.segment_sources`. Without the library, the solvers raise `native.NativeUnavailable` with the build instructions; the launcher offers the build at start-up and dims the tools that need it. The library is one file built from every `.c` file in `scripts/native/` (14 engines sharing `cct_common.h`), with `-O3 -march=native -ffp-contract=off`: no fused multiply-add, so C fitness values equal the Python definitions bit for bit.

The port ran in five groups (periodic, layered, digraphic, keystream, screens). Each group's work was checked by an independent verifier and fixed until no serious issue was left. Measured before (the previous Python engine) and after (C), on a 20-thread machine with other jobs running, so the figures are rough:

| Search | Before | After |
|---|---|---|
| Two-Layer Solver (61), substitution + width-8 transposition, 300,000 steps | 2.59 s | 1.23 s |
| Substitution Solver (13), 1,058,000 steps | 5.82 s | 3.34 s |
| Keyed Columnar (45), double annealing [8, 10], 300,000 steps | 4.19 s | 1.58 s |
| Keyed Columnar (45), every order of width 10 | 16.1 s | 1.65 s |
| Keyed Columnar (45), dictionary (390,418 words) | 5.47 s | 2.49 s |
| Double columnar (45), 6x6 exhaustive | 10.1 s | 0.64 s |
| Playfair annealing (51), 100,000 steps | 8.59 s | 0.44 s |
| Playfair dictionary (51), 440,375 keywords | 19.0 s | 1.1-1.3 s |
| Four-Square annealing (52), 200,000 steps | 4.95 s | 0.76 s |
| Bifid period 7 (53), 200,000 steps | 6.50 s | 1.67 s |
| Hill 3x3 row attack (54) | 1.45 s | 0.14 s |
| Autokey (31) with a word list, 40 letters | 8.04 s | 0.11 s |
| Autokey (31) without a word list, 200 letters, primers up to 20 | 5.84 s | 0.15 s |
| Gromark Solver (34), 250 letters, full solve | 295 s | 16 s (10 workers) |
| Word Pattern Attack (14) beam search | 0.07-0.27 s | 0.01-0.07 s |

The periodic annealer (22-25) was already mostly C-scored and kept its speed (Vigenère, period 7, 2,000,000 steps: 1.6 s before and 1.7 s after); what changed is that it now also accepts any alphabet of 1-256 symbols (I/J-merged, with digits, keyed, Spanish) instead of refusing non-A-Z alphabets.

Success rates of the C engines, 16 runs each on one planted 300-letter text: Playfair 6/16 at 1,000,000 steps, Four-Square 11/16 at 1,000,000, Bifid period 7 16/16 at 400,000, **Trifid period 7 0/16** at 400,000 (the former Python Trifid: 0/8; C at 4,000,000 steps: 0/8). Trifid remains unsolved by this toolkit.

**Removed** (superseded, not ported):
- Playfair: the memetic attack (9-15% of letters, section 8.3) and the two duplicate dictionary modes, now one C keyword attack.
- Hill: the exhaustive 2x2 mode (the row attack returns the same keys).
- Gromark (known key) (71): the genetic, annealing, hill-climbing, dictionary and key-length search modes; ciphertext-only attacks are tool 34.
- Former tool 32 (Annealing: Transposition): merged into tool 44, Column-Order Solver, as "Moves: 2 = swap only"; the module `simulated_annealing_transposition.py` is deleted.
- `annealing.anneal` and `annealing.hill_climb`; `annealing.py` keeps the shared definitions (`Fitness`, `Schedule`, `letter_entropy`, defaults).

**Accepted design choices:** several searches run their C calls on threads (ctypes releases the GIL) instead of processes: the Gronsfeld exhaustive search, the shared dictionary attacks (`attack_support`), the Playfair dictionary attack, the Keyed Columnar exhaustive, dictionary and double searches, Autokey's word list, Quagmire and Routes & Irregular. Playfair annealing, Four-Square, Bifid / Trifid, the Two-Layer Solver, Gromark and the analyzer's hill-climb use processes; tool 45's annealing restarts run one after another. Measured on the full period-8 Gronsfeld search: 10 workers, threads 11.5 s and processes 10.9 s; period 7, threads 1.24 s and processes 2.80 s (process start-up dominates small searches).

### 9.2 Compute settings (92, key `P`)

On the first launch the toolkit shows the CPU, threads, free memory and GPUs and asks for a limit on worker processes; later launches show the saved limit in one line (Enter keeps it, `C` changes it and shows the hardware again). Presets: Light (a quarter of the threads), Balanced (half, the default), Heavy (all but two), or any number. Searches run at below-normal priority by default, inherited by worker processes. Every worker count in the toolkit goes through `compute.workers()`. Saved per machine in `cct_settings.json` (git-ignored).

### 9.3 Menu v2.1

Tools are grouped in attack order and numbered by tens (README, Features). After the analyzer runs, its recommended tools are marked with • and `N` steps through them; PgUp/PgDn jump between blocks. The analyzer's columnar hill-climb now starts at width 9, since widths 2-8 are searched exhaustively. The analyzer's pathways name tools by module, so the numbers they show always match the menu.

### 9.4 Fixes

- Menu 91 only said "run python -m pip install ziglang" when zig's compiler was missing from the Python running the toolkit (for example Python 3.14 when ziglang is installed in 3.15 only): it now names that Python and offers to install ziglang into it.
- Rebuilding while a toolkit had the library loaded failed on Windows: the build now waits as `cct_native.dll.new` and is installed at the next start.
- `SetPriorityClass` silently failed (64-bit process handle truncated by ctypes); fixed with explicit argument types and checked in worker processes.

### 9.5 Open

- Trifid: not solved (above).
- Gromark Solver: the alphabet climb stalls in some runs (5 of 7 exact in one review; 2 stopped at the complementary key, 88-93% of letters); short texts such as tool 71's 78-letter test case are not solved.

## 10. Stage 6 (2026-12-07): verification of the new solvers, Gromark restart stage

### 10.1 Method

The Bifid / Trifid (53), Four-Square (52) and Gromark (34) solvers were run through their own `solve()` functions on planted ciphertexts: four English texts (the test passage of `tests/test_cipher_profile.py` and three other passages), seeded random keys, 8 worker processes. A run counts as solved when its plaintext equals the planted one. The encryption conventions were first checked against published examples: Trifid against the Wikipedia example (key FELIX MARIE DELASTELLE, period 5, AIDETOILECIELTAIDERA → FMJFVOISSUFTFPUFEQQC), Gromark against the ACA example (keyword ENIGMA, primer 23452) and the Four-Square decryption against the Wikipedia example (EXAMPLE / KEYWORD); that example's squares omit Q, so it matches only with a Q-less alphabet, which the toolkit (J merged into I) does not offer.

### 10.2 Results

| Solver | Setting | Result |
|---|---|---|
| Bifid, period 7 | 300 letters, 400,000 steps, 16 runs per text | 12, 13, 10 and 16 of 16 (51/64); the best-scoring run was right on all 4 texts |
| Bifid, period unknown | menu default: periods 3-12 and 0, 4 runs each | right period and plaintext on top in 4 of 4 (periods 5, 7, 10, whole text); fitness of the best wrong period 80.3-85.9 against 216.5-234.9 for the right one |
| Trifid, period 7 | 300 letters, 400,000 steps, 12 keys x 8 runs | 12 of 96 runs; 6 of 12 keys solved at least once |
| Four-Square | 300 letters, 1,000,000 steps, 16 runs per text | 11, 13, 12 and 15 of 16 (51/64); best-scoring run right on all 4 texts |
| Gromark (before this stage's change) | 250 / 400 letters, 4 cases each | 8 of 8 exact |

The earlier figures (Bifid 16/16 and Trifid 0/16 on one text) were single cases: on the test passage with its first planted key this stage also measured Trifid 0 of 16, but other keys were solved.

**Trifid.** Failed runs end near-random (2-10 of 27 cells right after allowing for the 6 equivalent cubes; fitness 65-93 against about 227-235 for the true plaintext), so there is no near-miss to repair. N-gram size and start temperature did not clearly help: 3-grams 11 of 96, 4-grams 19 and 18 (at start temperatures 10 and 15.6; 12 against 19 is not a significant difference at this sample size), 5-grams at start temperatures 5, 10, 20 and 40: 11, 12, 3 and 12 of 96. Success per run grows with its length: 1.0% at 50,000 steps, 2.9% at 100,000, 12.5% at 400,000, 29% at 1,600,000, which is 2-3.3% per 100,000 steps at every length. **Change:** the menu's default for Trifid is now 16 runs per period (`TRIFID_RUNS`; Bifid stays at 4) and the menu says why.

**Gromark.** On the test passage (60 seeded alphabet/primer pairs per length), the climb from `initial_s` at the true primer stalled in 18 of 60 cases at 150 letters and 35 of 60 at 120 letters, which caps the solver whatever the screen does. Climbs from random alphabets at the true primer reach the key in 10-72% of tries (16 cases, 100-150 letters), and a stalled true primer still ranked 1st-216th of the 6,000 first climbs. **Change:** a restart stage in C (`cct_gromark_restarts`, `gromark_solver.restart_primers`): the best 300 first climbs are climbed again from 16 random alphabets each, then from the complementary key of the best (other direction, primer digits (base - d) mod base, alphabet shifted by sign x base; chain addition is linear, so this key misreads exactly the letters under keystream digit 0). It fixed 18 of 18 stalls at 150 letters and 33 of 35 at 120 letters; started from the complementary primer alone it fixed 18 of 18 and 30 of 35. `solve()` now returns the best 50 distinct plaintexts.

| Gromark, same 8 planted cases per length | Before | After |
|---|---|---|
| 100 letters | 2 of 8 exact | 3 of 8 |
| 120 letters | 4 of 8 | 8 of 8 |
| 150 letters | 7 of 8 | 8 of 8 |
| 250 letters (4 cases) | 4 of 4 | 4 of 4 |

A solve now takes roughly 1.3-2 times as long (150 letters: 5.7-8.5 s before, 12.9-17.5 s after; 250 letters: 7.0-15.5 s before, 11.3-22.4 s after; 8 workers).

### 10.3 Tests

Added to `tests/test_c_keystream.py`: the restart stage recovers a planted 150-letter case whose first climb stalls (25% of letters); the complementary key misreads exactly the letters under digit 0 and climbs back to the true key with no random starts; results do not depend on how candidates are batched; a full `solve()` recovers the stalled case and returns distinct plaintexts; `restart_primers` and `cct_gromark_restarts` refuse bad input.

### 10.4 Open

- Trifid: solvable but not reliably (above).
- Gromark: short texts. At 100 letters 3 of 8 cases were solved; in at least 2 of the 5 failures the true primer was outside the screen's 3,000 (ranked 5,176th and 12,549th; the others were not measured). Tool 71's 78-letter text is still not solved: the true key scores 226.6 against 167 for the best found, but its first climb ranks 2,301st of 6,000 and 1 in 200 random-start climbs reaches it, so it needs a different alphabet search (for example annealing), not more restarts.

## 11. Stage 7 (2026-12-07): ciphertexts written with symbols, the session language, clean-up

Motivation: ciphertexts written with digits, signs or numbers (for example the 1875-1900 personal ads of *Le Figaro*, about 900 of them, 80% mixing letters and digits) were silently reduced to their letters A-Z by every tool (`text_to_codes`). The change is general: it is meant for any unknown cipher in any language, not for one corpus.

### 11.1 Reading symbols (`scripts/symbols.py`)

`tokenize()` splits a text into cipher symbols: letters (case ignored and accents removed unless asked), digits and signs (Unicode symbol characters such as `+`); spaces and punctuation only separate symbols, and a gap is a word break. Digits are read one per character, as whole numbers, or in pairs; `auto` picks numbers when the numbers look like letter positions written apart (at least 90% of the 1-3 digit numbers are 30 or less and at most half of them touch a letter), one per character when digits touch letters (`175t6e`), pairs for one long even run, and code numbers otherwise. Checked on the 303 solved Le Figaro reports (ground truth from their key tables): 256 of the 257 ads of the digit-cipher families are read as their family's key requires; the one miss writes its numbers without separators (`24716727`), which no rule can split. Symbol codes follow a fixed order (letters A-Z, numbers by value, signs), so a letter text keeps the codes of `text_to_codes` and every fitness value is unchanged to the last bit. `tokenize_many()` gives several ciphertexts one alphabet.

### 11.2 Substitution engine (`scripts/native/substitution.c`) and tool 13

A new C annealer for simple (one-to-one, up to 26 symbols) and homophonic (any number of symbols up to 256, several per letter) substitution, with several ciphertexts sharing one key: n-grams are scored inside each ciphertext and never across a boundary. A move changes only the occurrences of one or two symbols, so only the windows over them are scored again. Its fitness equals `annealing.Fitness` exactly (tested with one and several segments, one-to-one and homophonic keys).

Tool 13 (Substitution Solver) uses it for every input: it shows how the text was read and lets you change it (digits one per character, as numbers or in pairs; case; accents kept or removed; characters that only separate symbols; or "letters A-Z only", exactly the previous reading; the same prompt, `symbols.choose_reading`, serves tool 14), solves a .txt file with one ciphertext per line jointly, runs its passes in parallel processes and reports how many agree, prints the key as plain letter to cipher symbols and the plaintext in the ciphertext's own layout, and offers every language model (11.4). The IoC-target metric prompts were removed: a substitution cannot change the IoC, so the term was a constant factor that never changed which key won (the previous code said so in its comments).

**Plain A-Z ciphers work as before.** Same planted keys and the same budget (1,058,000 steps per pass, the former default), 8 cases per row, old engine (layered) against the new one:

| Text | Letters | Old: exact (mean letters right) | New: exact (mean letters right) |
|---|---|---|---|
| English passage A | 80 / 120 / 200 / 300 | 0, 0, 8, 8 (96.2-100%) | 0, 0, 8, 8 (identical) |
| English passage B | 80 / 120 / 200 / 300 | 0, 8, 8, 8 (98.8-100%) | 0, 8, 8, 8 (identical) |
| French, German, Italian | 120 / 300 | 8, 8 each | 8, 8 each |
| Spanish | 120 / 300 | 4, 8 (99.6%, 100%) | 6, 8 (99.8%, 100%) |

Time per pass with the new engine ranged from 2.5% longer to 18% shorter over the 16 rows (most 6-9% shorter); both engines are bound by n-gram table look-ups. A homophonic planted text (40 symbols, 300 letters) reached 99% of letters in 4 of 4 runs of 2,000,000 steps.

**Entropy weight of homophonic keys.** A homophonic key can pile many symbols onto frequent letters; a stronger entropy term prevents it (simple keys cannot change the letter counts, so there the term is a constant and the weight stays 0.5). Measured at 1,000,000 steps: planted English, 60 symbols, 300 letters, 8 texts: 87.9% of letters right at weight 1.0, 98.9% at 1.5; at 2.0 one 40-symbol text failed completely; 20, 30 and 50 Le Figaro ads with one key (29-30 symbols): 84%, 91% and 84% at 1.0, 94%, 95% and 95% at 1.5 (at 0.5, 3 of 4 runs on the 30 ads collapsed to 31%). The default for homophonic keys is therefore 1.5.

**Le Figaro families** (solved jointly, one segment per ad, 4 runs of 1,000,000 steps per language, French and English models, the tool's default weights; accuracy = share of cipher characters whose symbol maps to the published key's letter, in the run with the best fitness): B. family and L. R. G. 100% (French), 47 / 2 F. 98.7% (French), One writer 96.8% (English) and 92.2% (French), Berthe 89%, CHERY 82%, Louis 70%, 222 67%, the other small families (55-201 symbols) 7-54%; VTA about 3% (its ads are mostly clear English around short cipher passages). With weight 0.5 for homophonic keys One writer reached 87% / 81% and 47 / 2 F. 85%. For One writer the published key still scores lower than the key found (French 541.5 against 550.9, English 619.3 against 627.8): the telegram-style abbreviations and the mix of French and English limit any n-gram model, so more search would not reach 100%.

### 11.3 Tools 2-5

Index of coincidence (2), Frequency Analysis (3), Kasiski (4) and Friedman (5) count symbols. Frequency analysis shows the deviation from English for a letter text and a rank comparison with English letters for other symbols; Kasiski counts every symbol when asked (tools 22-24 still call it on the letters only, as a periodic key skips other characters) and its scan now includes the last position (an off-by-one); Friedman's random coincidence is 1/26 for letters and 1/K above 26 symbols. Two output strings still named old menu numbers (39, 30); fixed.

### 11.4 The session language

`ngram_scoring` holds the session language (environment variable `CCT_LANGUAGE`, so worker processes inherit it): English or one of the 17 other languages with an A-Z 5-gram model in `N-grams/Languages`. `default_ngram_path()` is the model a tool uses when it does not ask (English: the previous defaults, unchanged), and `language_corpus_path()` gives the language's sample sentences (`N-grams/N-gram normalization`), used as same-length references. One shared model picker (sizes 2-6 keep their numbers, then every language and the other English models) replaces three identical copies in tools 13, 22 and 44, and one spacing-language picker replaces three copies.

### 11.5 Unused files removed

171 tracked files (about 121 MB) that no code reads and the loader could not use: `N-grams/Languages/Old/` (141 older AZdecrypt tables with a 28-symbol alphabet), the 19 `*_positions_*` files under `N-grams/Spaces/` (AZdecrypt word-position statistics), `N-grams/Biases/`, `N-grams/Neural demo/`, the two `.azd` lists, an uncompressed duplicate of the English 2-gram table, `scripts/data/english_bigrams.txt` (unused since the move to AZdecrypt models), the paper on the removed memetic Playfair attack and an empty `__init__.py` at the root. They remain in the git history.
### 11.6 Other tools

- **Unknown Cipher Analyzer (1):** a text written with up to 26 symbols (letters, digits, signs) is analysed with each symbol as a letter, with the mapping shown; IoC, adjacency and periodicity are valid for it, chi-squared and fitness are not measured. More than 26 symbols: IoC over the symbols against 1/K and a homophonic-or-code pathway (tool 13); no code of 26 or more reaches the C scoring. Numbers that look like alphabet positions get their own pathway (tools 11 and 13) and an instant attack. A letter text with a few clear digits (under 10% of the symbols, none touching a letter) is read as before. The references, the verdict ("reads as French", ...) and the word spacing follow the session language. Playfair, Bifid and Hill rules apply only to real letter texts. A side-by-side harness of the previous and new code on 22 A-Z ciphertexts gave identical results in 21 (the 22nd, an ADFGX text, changes as intended).
- **Caesar (11) and Affine (12):** a "numbers as letter positions" attack: every reading n -> (a x n + b) mod m over A-Z and the 25-letter alphabets without J, W or Q (Caesar: a = +1 or -1; Affine: every a coprime to m), scored with the session language, the plaintext shown in the text's own layout with clear words kept. The letter modes are unchanged (504 identity checks against the previous code).
- **Word Pattern Attack (14):** words written in any symbols (up to 26 distinct); the solution is shown as symbol -> letter. When every number stands alone, only wide gaps (' / ', two spaces, a line break) separate words; with none it refuses and points to tools 11 and 13, as the previous tool refused such texts. Its word list is English; in another session language it says so.
- **Rail Fence (41):** moves every non-space character (digits and signs included) and scores the letters.
- **Modular Add / Subtract (74) and XOR (75):** numbers may be separated by `.` `,` `;` `/` or dashes; their word-list attacks share one helper.
- **Text Formatter (81):** options 1-4 unchanged; new: keep letters and digits, fold accents, list the distinct symbols with counts, numbers to letters with an offset and back, and reverse each word (keeping an elided prefix such as `l'` in front).
- **Launcher:** key `L` chooses the session language, saved per machine with the compute settings and shown in the menu header; the session summary counts symbols for symbol texts; files are read as UTF-8 (with or without BOM) with a cp1252 fallback.
- **Crash fixes:** Bifid (72) on accented letters, Gromark (71) on non-letter keyword characters, the Column-Order Solver's (44) final summary for a best width of 37-64.
- **Session language in the solvers:** every tool that scored with the English default model now uses the session language's model (identical for English).

### 11.7 Duplicated and dead code removed

Fourteen copies of the text index of coincidence became one (`utils.calculate_ioc`); eight English letter tables became one (`ngram_scoring.ENGLISH_FREQUENCIES`); the `DummyUtils` classes that shadowed the `utils` package (Gronsfeld, porta, beaufort, vigenere, Scytale, columnar, affine); three `get_alphabet`, four `highlight_phrases`, three Kasiski import fallbacks, two `run_dictionary_attack` bodies, the model and spacing pickers (three copies each), one-line model-loading wrappers, the duplicated word-list attack of tools 74 and 75, three escape-code strip loops, unused functions in `utils` (four save helpers, `analyze_frequency_vg`), `fast.ngram_total` (a second binding of the C n-gram total), dead module variables and test-only aliases. Tests that only repeated a stronger test on the same inputs, or only checked that removed features stay absent, were removed (8). Measured by the agents' before/after harnesses: periodic tools 68 of 69 scenarios identical (the 69th is tool 25's model prompt, now the shared picker), transposition and polygraphic tools identical except one message, tools 74/75/81 identical on their previous inputs.

### 11.8 How this stage was checked

- **Plain A-Z behaviour:** the new substitution engine against the previous one on the same planted keys (11.2); for the other areas, the implementing agents ran the previous and the new code side by side on the same inputs (analyzer 21 of 22 cases identical, the 22nd an intended change; periodic tools 68 of 69, the 69th tool 25's new model prompt; transposition and polygraphic tools identical apart from one message; tools 74/75/81 identical; Caesar 504 identity checks).
- **Independent reviews:** read-only reviewers checked the launcher, the numbers mode of tools 11/12 and the Word Pattern Attack against the previous code; their findings were fixed and have tests: a start-up crash on a language `.ini` with non-ASCII bytes (now read as Latin-1), crashes on characters that pass `isdigit()` but are not decimal digits (`²`, `➀`; every digit test is now `isdecimal()`), zero-padded A=01 digit pairs written word by word (now read as pairs), Ctrl+C at the language prompt closing the toolkit, numbers written apart counted as one-symbol words in tool 14 (wide gaps now separate words; with none the tool refuses, as before), a reading option kept after it failed, and tools 13 and 14's duplicated reading prompts (now one, `symbols.choose_reading`, which also lets you mark separator characters and keep accents as symbols). The reviews of the analyzer, periodic, transposition and utils areas stopped at a usage limit before reporting; those areas were checked instead by a static pass over all 89 Python files (names referenced but defined nowhere, attributes read from project modules that do not exist; no real problem left), a smoke run of all 40 menu tools with three inputs each (no input, a letter ciphertext, a digits-and-letters ciphertext; no crash), and the full test suite.
- **Tests:** `python -m unittest discover -s tests -t .` runs 338 tests, all passing (199 s on the development machine), against 188 before this stage; 10 tests that only repeated a stronger test or checked that removed features stay absent were removed.

## 12. Stage 8 (2026-12-07): word lists in 17 more languages

The dictionary attacks and the Word Pattern Attack had only an English word list. `Dictionaries/` now holds one list per language: `english.txt` (the former `scripts/data/words_alpha.txt`, moved) and 17 lists built by `Dictionaries/build_word_lists.py` from one Leipzig Corpora Collection corpus of 1,000,000 sentences per language (news; Slovak: newscrawl 2016; 78,110-223,154 words each, lower case, accents folded to A-Z, words seen fewer than 3 times dropped, most frequent first; corpus names, licence CC BY and the citation in `Dictionaries/README.md`). `ngram_scoring.word_list_path()` gives every tool the session language's list (English for a language without one); each tool's former path constant is now `None` and still accepts a path of the user's own. The Word Pattern Attack keeps its English setup for English (3-gram word scores, its short-word list, A and I as the only one-letter words); for another language its one-letter and short common words are the most frequent ones of that language's list and words are scored on the language's 5-gram model.

Checked: a French text under the Vigenère key LANTERNE: tool 22's dictionary attack now ranks LANTERNE first in a French session (in an English session it ranks LANTERNS, the closest English word, first, as before).

The lists were first built from 100,000-sentence corpora (24,729-48,434 words each) and then from the 1,000,000-sentence versions of the same corpora (78,110-223,154 words; French 28,028 -> 90,731). All 18 lists take 28 MB as text (git stores them compressed, about half). Timing with the largest lists: tool 22's dictionary attack 1.2 s (French) and 3.2 s (Finnish, 223,154 words) against 4.2 s for English; tool 14's dictionary loads in under 0.3 s.

## 13. Stage 9 (2026-12-23): speed

Everything here gives the same results as before; only time and memory change. Figures: development machine (Intel i7-1280P, Windows 11, Python 3.15.3) while other jobs were running on it, so read the ratios rather than the seconds. After updating, build the C engines once more (menu 91): the library version is now 5, and the tools ask for the build until it is done.

### 13.1 C scoring

- **No division per letter.** The n-gram index of a text drops its oldest letter by subtraction instead of a 64-bit modulo (`cct_total`, the column-order, layered and square-key engines), and the entropy factor takes `p log2 p` from a table. The integers and the order of the floating-point operations are unchanged, so results are bit-identical.
- **Square-key ciphers (`digraphic.c`).** What does not depend on the key is tabulated once per run: which ciphertext coordinates each Bifid or Trifid letter comes from, and which plaintext cells each pair of ciphertext cells gives (Playfair, Four-Square). A trial key then costs only table look-ups, and only the n-grams over changed letters are scored again. The layered engine (tool 61) scores the same way.

| Engine | Speed-up | Engine | Speed-up |
|---|---|---|---|
| Playfair (51) | 2.59× | Column orders, every order (44) | 2.26× |
| Four-Square (52) | 1.96× | Column orders, best k | 2.20× |
| Bifid (53) | 2.35× | Two-Layer: substitution + transposition | 1.82× |
| Trifid (53) | 2.76× | Two-Layer: transposition + Vigenère | 1.70× |
| Hill, row combination (54) | 1.63× | N-gram total, one call | 1.86× |
| Periodic keys (22-25) | 1.04× (no real change) | Substitution (13) | 1.04× (no real change) |

CPU time, 300 letters, both libraries loaded in one process and called in turn for 12 rounds; median of the per-round ratios.

### 13.2 One n-gram table for all processes (`ngram_scoring.py`)

Every worker process used to hold its own copy of the table, and `.gz` models were unpacked again in each one. The 5- and 6-gram tables of the models in `N-grams/` are now kept unpacked in `N-grams/.cache/` and mapped read-only, so all processes use the same memory.

| Model | Load and read all of it: before | After | Private memory per process: before | After |
|---|---|---|---|---|
| 5-grams, default (text, cached) | 28 ms | 26 ms | 11.4 MB | 0.0 MB |
| 5-grams, `.gz` | 175 ms | 27 ms | 11.2 MB | 0.0 MB |
| 6-grams, `.gz` | 1,913 ms | 438 ms | 295 MB | 0.6 MB |

Medians of 5 fresh processes. Four processes annealing at once on 5-grams used 19% and 9% less CPU time (two runs of 30 paired rounds; less in 49 of the 60); two processes on 6-grams showed no measurable difference in speed.

- The first use of a model writes its table: 11.9 MB for 5-grams, 309 MB for 6-grams (that first 6-gram load is slower: 2.0 s against 1.1 s in one run). Tables of a changed model file and files left by a stopped process are removed at the next load.
- Several processes may create a table at once; when the folder cannot be used (read-only install, full disk) the table is loaded into the process's own memory as before.
- `NgramModel.scores` is a read-only `memoryview` for these models.

### 13.3 Word spacing in C (`scripts/native/spacing.c`)

`ngram_scoring.add_spaces`, which several solvers call on the results they show, now runs in C with the same method (section 2.1) and the same tie rules: about 125-260 times faster by CPU time.

| Letters | Before | After |
|---|---|---|
| 100 | 24 ms | 0.13 ms |
| 400 | 672 ms | 2.9 ms |
| 800 | 1,781 ms | 6.9 ms |
| 3,000 | not measured | 109 ms |

At 400 letters the Python version allocated 79.5 MB at its peak; the C version needs 0.4 MB for the way back.

### 13.4 Gromark and GPU tuning

- **Gromark (34):** the last annealing round held its 40 primers in one job, so it ran in a single process. Jobs now shrink as the rounds get longer: CryptoCrack's 78-letter example took 18.6 and 18.6 s instead of 22.3 and 26.2 s with 4 workers, with the same results.
- **GPU tuning (91):** the first tuning of a GPU no longer times the kernel build, does not repeat a run that takes over a second, and keeps an entry another process wrote meanwhile. The slowest kernel measured (known plaintext on an NVIDIA T550) went from 47.6 to 23.9 s, with the same size chosen.

### 13.5 Fixes

- Hill's known-plaintext attack, called with an alphabet of more than 26 symbols (only possible from Python code, not from the menu), scored codes beyond the n-gram table. It now scores the letters only, and `ngram_total` refuses codes above 25.
- `tests/test_ngram_scoring.py` failed when it was run alone (import path).

### 13.6 How this stage was checked

- **Old against new library, identical results:** 12 benchmark searches; 1,600 n-gram totals (sizes 2-6, 0-1,000 letters); 7,520 column-order totals over the four layouts; 384 square-key anneals; 8,640 Playfair keyword scores; 930 fractionation decrypts; 300 layered runs. A second, independent review repeated this with its own inputs (1,748 totals, 2,720 column-order searches, 2,832 square-key runs, 960 layered runs) and ran the engines with every buffer placed against protected memory: no access outside a buffer.
- **Word spacing:** the previous Python function and the C engine gave the same output on 70,140 and, in the review, 72,930 random texts, and on all 19 spacing models.
- **Tests:** 386 tests (349 before), all passing with none skipped. New: `tests/test_ngram_table_sharing.py`, `tests/test_c_spacing.py` (it keeps the Python version as the reference), a test of the GPU tuning, and the GPU searches at all four work-item sizes. The slow test-only known-plaintext reference is about 4 times faster and returns the same records.

### 13.7 Open

- The exhaustive column-order search still tries all orders; its limits (width 9 in tool 44, 8 in the analyzer) are unchanged.
- Ctrl+C during that exhaustive search takes effect only when the current width and layout are finished (measured: 0.9 s at width 10 with 100 letters; longer for longer texts), and the results of earlier widths are not shown.
- Two processes that use an NVIDIA T550 at once with 1 or 16 column orders per work-item stalled for 40 s and more. The searches use the tuned size (512 there), which did not; two sessions tuning the same GPU at the same time could be affected (not tested).
- Checked on Windows with Python 3.15.3 only.

## 14. Stage 10 (2026-12-23): four new tools

New: **Nihilist Substitution (27)**, **Two-Square (55)**, **Straddling Checkerboard / Monome-Dinome (56)** and **Morse Ciphers (57:** Morbit, Pollux, Fractionated Morse). Each solves without the key, decrypts with a known key and encrypts. Their conventions are those of published worked examples (ACA cipher sheets; Wikipedia for the vertical Two-Square, the straddling checkerboard and the three-digit Nihilist form), which are test vectors in both directions. The C engines must be built once more (library version 6).

All success rates are for planted English texts (sentences of `N-grams/N-gram normalization`), random keys and fixed seeds, on a machine with other jobs running; other languages were not measured.

### 14.1 Two-Square (`scripts/two_square.py`, a new kind in `scripts/native/digraphic.c`)

Horizontal and vertical squares, each with the two ciphertext letters in either order, J = I or an alphabet without Q. A horizontal cipher equals a vertical one with both squares turned on their diagonal and the letters in the other order (tested), so a search can separate two readings, not four. The attack anneals both squares (swap two cells of one square; cooling 3 to 0.1; by default 16 runs of 1,000,000 steps for each reading). Rows and columns are then reordered so that both squares end in as many letters in alphabetical order as possible: when the squares come from keywords this names the form and prints the keyword squares.

| Texts solved out of 8, random squares, reading given | 150 | 200 | 250 | 300 | 400 | 600 | 1,000 letters |
|---|---|---|---|---|---|---|---|
| 8 runs of 1,000,000 steps | 0 | 2 | 4 | 7 | 7 | 8 | 8 |
| 16 runs of 1,000,000 steps | - | 2 | 6 | - | - | - | - |
| 8 runs of 4,000,000 steps | 2 | 4 | - | - | - | - | - |

Solved = at least 90% of the letters right in the best-scoring run. End to end with the default settings, two separate samples together: 15 of 18 texts of 300 letters and 9 of 9 of 500 solved exactly (18-45 s each on 4 processes in the first sample). From 100 letters a failed search was judged partly English in every case measured (15 of 15); at 80 letters 2 of 8 failed searches and at 60 all 8 were judged to read as English, so the tool refuses texts under 100 letters. The four existing kinds of the engine give bit-identical results to the library before the edit, at 0.98-1.03 of its time.

### 14.2 Nihilist Substitution (`scripts/nihilist.py`)

Reads sums separated by anything or digits in a row, with 100-110 written 00-10 (ACA) or in three digits. Each sum splits into a row sum and a column sum, and the numbers of one key letter must fit in five rows and five columns: in 179 of 180 planted texts (60-300 letters, keys of 5, 8 and 12 letters) only the period and its multiples survived this test. The remaining key coordinates are chosen by the index of coincidence over the 25 cells, and the 25-cell substitution is solved by the engine of tool 13.

| Texts solved out of 8, by key length | 40 | 60 | 80 | 100 | 150 | 200 | 300 letters |
|---|---|---|---|---|---|---|---|
| 5 | 2 | 7 | 6 | 8 | 8 | 8 | 8 |
| 8 | 1 | 5 | 4 | 8 | 8 | 8 | 8 |
| 12 | 0 | 0 | 6 | 7 | 8 | 8 | 8 |
| 16 | 0 | 0 | 0 | 3 | 8 | 8 | 8 |
| 20 | - | - | - | 1 | 8 | 8 | 8 |

Solved as in 14.1, with the default settings (periods 1-20 tried). Every letter was right in 35 of 40 texts at 150 letters, 37 of 40 at 200 and 40 of 40 at 300. Time: 0.7-9.8 s per text in one process.

Eight texts per cell is a small sample, so the review repeated seven cells with 200 texts each (period given):

| Letters | Key length | Solved out of 200 |
|---|---|---|
| 60 | 5 | 152 |
| 80 | 12 | 93 |
| 100 | 8 | 184 |
| 100 | 12 | 163 |
| 150 | 8 | 200 |
| 150 | 16 | 194 |
| 150 | 20 | 190 |

Short texts can mislead: all 45 wrong solutions at 40 letters were judged to read as English. The tool warns under 100 numbers.

### 14.3 Straddling checkerboard and Monome-Dinome (`scripts/checkerboard.py`)

A digit string can be cut into symbols once the two row digits are known. The tool cuts it with each of the 45 pairs, drops impossible ones and ranks the rest by the share of two-digit symbols (the true pair was among the first 10 in 960 of 960 planted texts of 60-300 letters). The best 12 pairs are solved with the substitution engine of tool 13 and ranked by fitness.

| Letters | Straddling: right row digits / exact / at least 95% of letters | Monome-Dinome: the same |
|---|---|---|
| 30 | 10 / 2 / 2 | 16 / 2 / 4 |
| 40 | 16 / 6 / 7 | 16 / 2 / 6 |
| 60 | 20 / 11 / 17 | 19 / 7 / 16 |
| 80 | 20 / 17 / 19 | 20 / 14 / 20 |
| 120 | 20 / 15 / 20 | 20 / 17 / 20 |
| 200 | 20 / 19 / 20 | 20 / 20 / 20 |

Out of 20 texts each. The straddling boards had the letters ETAONRIS on top, the Monome-Dinome boards random letters; a second set of 240 texts with both kinds of board in both styles gave 16-17 of 20 at 60 letters, 19-20 at 80 and 20 at 120 (at least 95% right). Short texts can mislead: at 40 letters 20 of the 40 best results read as English with under 80% of the letters right, at 60 letters 2 of 40, from 80 letters none of 120. The tool warns under 80 letters. Any digit text gets "partly English" here (30 of 30 texts of other kinds), so only "reads as English" counts; the tool says so.

### 14.4 Morse ciphers (`scripts/morse_ciphers.py`, `scripts/native/morse.c`)

One table-driven decoder serves the three ciphers. The fitness is the solvers' own on the decoded letters, times (share of valid groups)^8, so a number in the plaintext or a copying error lowers the score without hiding the key. Morbit (9! = 362,880 keys) and Pollux (3^10 = 59,049) are searched completely; Fractionated Morse is annealed (16 runs of 1,000,000 steps, cooling 5 to 1).

| Letters | Morbit exact (time, all keys) | Pollux exact (time, all keys) | Fractionated Morse exact / at least 95% |
|---|---|---|---|
| 10 | 15 of 20 (0.08 s) | 13 of 20 (0.03 s) | not measured |
| 20 | 20 (0.04 s) | 20 (0.01 s) | not measured |
| 40 | 20 (0.09 s) | 19 (0.01 s) | not measured |
| 60 | 20 (0.12 s) | 20 (0.02 s) | 9 / 10 |
| 80 | not measured | not measured | 16 / 18 |
| 100 | 20 (0.16 s) | 20 (0.04 s) | 19 / 20 |
| 150 | not measured | not measured | 20 / 20 |
| 1,000 | 20 (1.24 s) | 20 (0.44 s) | not measured |

The 16 Fractionated Morse runs took 16-42 s per text in one process. The cipher is chosen from the symbols: letters are Fractionated Morse, a 0 means Pollux, and digits without a 0 are tried as both Morbit and Pollux.

### 14.5 Unknown Cipher Analyzer (1)

- **Digit texts** in a row or in equal groups used to be read only as two-digit or five-digit code numbers. They now also list the checkerboard and Morse tools, and every Morbit and Pollux key is tried at once (texts up to 3,000 digits).
- **Nihilist:** numbers that are all sums of two coordinates and allow one key coordinate per key place give a "strong" pathway with the key length. None of 200 random texts of such sums passed at any length from 30 to 200 numbers.
- **Two-Square and Four-Square** are listed when doubled pairs rule out Playfair and no period other than 2 and its multiples stands out: 29 of 60 planted Two-Square texts of 300 letters showed period 2 first and 27 showed none.
- **Fractionated Morse** is a "long shot" for texts with 24 or more different letters and an IoC of 0.040-0.058, the 2nd to 98th percentile of 300 planted texts at each of 100, 150, 200, 300 and 500 letters. Other ciphers fall in the same range.

### 14.6 How this stage was checked

- **Two independent reviews**, one for each pair of tools, with their own encoders: 7,500 random texts for tools 56 and 57 and 6,400 for tools 27 and 55 agreed with the toolkit in every case. They reported faults that are now fixed, each with a test where one was possible, among them: the letter J could appear in a Nihilist plaintext although the square has none; the Two-Square squares shown for a horizontal form chosen by the user did not decrypt the text; the Nihilist list of periods could leave out the best one; and Ctrl+C waited for searches that were already queued (16.7 and 17.6 s).
- **Ctrl+C:** the parallel tools 27 and 55-57 now share one runner, `compute.run_jobs`, which hands each worker one job at a time. A real Ctrl+C in a console returned the best result so far in under 0.1 s for tools 27 and 55 with 3 workers.
- **C engines:** decryption and fitness equal separate Python references; no access outside a buffer with the buffers placed against protected memory (6,000 random cases for `morse.c`, a smaller set with the ciphertext guarded for Two-Square). The older square-key engines give identical results.
- **Fault injection** in the Two-Square and Nihilist code: 6 of 10 deliberate faults were noticed by the tests. Tests were added, and those four are now noticed, as are six more made by undoing parts of the review's fixes one at a time.
- **Tests:** 460 tests (386 before), all passing with none skipped, on engines built with the toolkit's own build function. New: `tests/test_two_square.py`, `tests/test_nihilist.py`, `tests/test_checkerboard.py`, `tests/test_morse_ciphers.py`, `tests/test_analyzer_new_tools.py`, `tests/test_compute_jobs.py`.

### 14.7 Open

- **Not included:** ADFGX / ADFGVX, turning grilles and Enigma have no solver.
- Only English texts were measured. The success rates come from 8-40 texts per table cell unless a larger number is given, so they are rough.
- Fractionated Morse under 60 letters was not measured. The Two-Square rates rest on 8-18 texts per length.
- Checked on Windows with Python 3.15.3 only.
