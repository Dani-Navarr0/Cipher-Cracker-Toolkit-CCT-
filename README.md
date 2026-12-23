# Cipher Cracker Toolkit (CCT)

An open source, comprehensive, powerful command-line toolkit for classical cryptanalysis, cipher breaking, and automated brute-forcing. Designed for cryptography enthusiasts.

<img width="1282" height="722" alt="image" src="https://github.com/user-attachments/assets/207c2bb6-03bc-4bce-8d2e-dce1aee34251" />

## Features

Menu numbers are in parentheses.

### 1. Substitution ciphers
* **Caesar** (11) and **Affine** (12), also for numbers that stand for letters (A=1, shifted, backward; 26- or 25-letter alphabets).
* **Substitution Solver** (13): simple or homophonic keys on any symbols (letters, digits, signs such as `+`, or numbers), several ciphertexts with one key solved together (a .txt file with one per line), in any language with a model; simulated annealing in C, parallel passes that report how many agree.
* **Word Pattern Attack** (14): texts that keep their word breaks, written in letters or other symbols.
* **Vigenère Auto-Solver** (21: key length and key from letter frequencies, Vigenère and Beaufort).
* **Vigenère** (22), **Beaufort** (23), **Porta** (24): known key, dictionary attack or annealing. **Gronsfeld** (25): known key, exhaustive search (keys up to 8 digits) or annealing. 22, 23 and 25 take any alphabet of 1-256 symbols; Porta uses A-Z.
* **Quagmire I-III** (26): a periodic key on keyword-mixed alphabets, with every dictionary word of 3-14 letters (or your own keywords) tried as the alphabet keyword.
* **Nihilist Substitution** (27): finds the period, key and square from the sums alone, or uses a known key; numbers separated or in a row, 100-110 written as 00-10 or with three digits.
* **Autokey** (31: plaintext or ciphertext autokey, Vigenère or Beaufort tableau; recovers the primer with or without a word list), **Running Key** (32), **Crib Dragging** (33).
* **Gromark Solver** (34): ciphertext only; screens every primer, climbs the mixed cipher alphabet, and anneals it for short texts; with the primer known it searches only the alphabet. It names the keyword of an ACA keyword-columnar alphabet (GRONSFELD for CryptoCrack's 78-letter example, solved in about a minute, or seconds with the primer).
* **Playfair** (51: annealing or dictionary), **Four-Square** (52: annealing), **Bifid / Trifid Solver** (53: periods 3-12 and the whole text by default, or any range you enter).
* **Hill** (54): 2x2 and 3x3, ciphertext only, or with known plaintext at an unknown position.
* **Two-Square** (55): horizontal and vertical squares, the two ciphertext letters in either order, J = I or without Q; anneals both squares, and names the form and prints the keyword squares when they come from keywords.
* **Straddling Checkerboard** (56), also Monome-Dinome: digit texts in which a letter is one digit or two; ranks the pairs of row digits, solves the best ones and prints the board.
* **Morse Ciphers** (57): Morbit and Pollux (every key, under 0.2 s for 100 letters) and Fractionated Morse (annealing).
* **Known key:** Gromark (71, decrypt only), Bifid (72, whole text as one block), Polybius (73); **Modular Add / Subtract** (74) and **XOR** (75) also try every word of a word list as the key.

### 2. Transposition ciphers
* **Rail Fence** (41: ranks every rail count and offset, moving digits and signs too), **Scytale** (42).
* **Routes & Irregular** (43): grid routes and spirals, redefence, K3-style double rotation, Myszkowski and AMSCO.
* **Column-Order Solver** (44): every column order up to width 9 (optionally on a GPU from width 9), annealing above, in four layouts.
* **Keyed & Double Columnar** (45): keyword dictionary, double columnar, decrypt with a known key.

### 3. Analysis and combined attacks
* **Unknown Cipher Analyzer** (1): compares the ciphertext with texts of the session language and random texts of the same length (index of coincidence, letter frequencies, adjacent pairs, n-gram fitness, periodicity), ranks the likely cipher types with the tools and settings to try, runs the instant attacks, and can then hill-climb a pathway or make a blind test. Texts of 2-6 symbols (Polybius digits, A/B, ADFGX) are read in groups as letters first; texts written with up to 26 other symbols are analysed with each symbol as a letter, more than 26 point to a homophonic key, and numbers that look like alphabet positions get their own pathway. Digit texts are tested for Nihilist sums and with every Morbit and Pollux key.
* **Index of Coincidence** (2), **Frequency Analysis** (3), **Kasiski** (4), **Friedman** (5).
* **Two-Layer Solver** (61): substitution, columnar transposition and Vigenère-family layers stacked two at a time (7 combinations), solved by one joint annealing search that reports how many independent runs agree.
* **Crib Columnar Search** (62): plaintext letters known at known positions; tests every column order with a periodic key exhaustively (in C, or on a GPU from width 9) and lists the hypotheses on which enough known letters agree to rule out chance.
* **Utilities:** Text Formatter (81), Keyword Alphabet (82), Matrix Generator (83).

**Symbols, numbers and languages.** Tools 1-5 and 11-14 read ciphertexts written with digits, signs or numbers: digits that touch letters are read one per character, numbers written apart as one symbol each (the tool shows the reading and lets you change it). Rail Fence (41) moves every character, Modular Add / Subtract (74) and XOR (75) accept numbers separated by `.` `,` `;` `/` or dashes, and the Text Formatter (81) can keep letters and digits, fold accents, count the distinct symbols, turn numbers into letters with an offset and back, and reverse each word. Key `L` in the menu sets the session language (English and 17 others with 5-gram models); every tool's default model, word list (`Dictionaries/`, from the Leipzig Corpora Collection) and the analyzer's same-length references follow it.

Scoring uses the AZdecrypt n-gram models in `N-grams`: English 5-grams by default; tools 13, 22, 25 and 44 let you choose any model (English sizes 2-6 or another language), and Crib Dragging (33) and the Word Pattern Attack's word scores (14) use English 3-grams. By default the annealers maximise the mean n-gram log score × letter-entropy^0.5 (1.5 for homophonic keys). Measurements and design notes are in [docs/CHANGES_REPORT.md](docs/CHANGES_REPORT.md) (its sections 1-8 use the menu numbers of their time).

## Limitations

* **Symbols:** tools 1-5, 11-14, 41 and 74-75 read digits, signs and numbers, 27, 56 and 57 the digits of their ciphers; the other tools read the letters A-Z (22, 23 and 25 take any alphabet of 1-256 symbols, Playfair's dictionary and decrypt modes a 6x6 grid). Numbers written without separators (`24716727`) cannot be split automatically.
* **Languages:** only English has n-gram sizes 2-6; the other languages have 5-grams and a word list of the 78,000-223,000 commonest words of one Leipzig news corpus of a million sentences (`Dictionaries/`), so rare words and names can be missing from their dictionary attacks. Some first-guess statistics stay English (Hill's row stage, the Gromark primer screen, frequency seeding). Short texts in telegram style or mixing languages can score a wrong key above the right one.
* **Two-Layer Solver:** texts under about 200 letters and wide transpositions are much harder (planted 400-600-letter tests with the former Python engine, 1,500,000 steps per run: width 12 solved in 2 of 5 runs, width 16 in 1 of 5); it warns below 150 letters.
* **Trifid** is solvable but not reliably: 12 of 96 runs solved planted 300-letter texts (period 7), so the menu runs 16 per period by default. Its 27th symbol is `+`.
* **Gromark:** short texts depend on the primer screen: the annealing stage takes the best 4,000 primers per direction, which held the true primer in 29 of 40 planted 80-letter texts and 33 of 40 at 100 letters (5 of 6 planted 80-letter texts were solved, 11-62 s with 2 workers). Entering the primer avoids the screen.
* **Two-Square** needs about 300 letters: with the default settings 15 of 18 planted 300-letter texts and 9 of 9 with 500 letters were solved exactly. It refuses texts under 100 letters, where a wrong result can read as English. Horizontal and vertical forms can be told apart only when the squares come from keywords.
* **Nihilist Substitution** (rates with the period known) needs about 100 letters for keys of up to 8 letters (184 of 200 planted texts at least 90% right; 163 of 200 with 12-letter keys) and about 150 for keys of 16-20 letters (194 and 190 of 200). Below about 60 letters a wrong solution usually also reads as English to the program (45 of 45 wrong solutions at 40 letters); it warns below 100. Periods above 20 are tried only when you enter them.
* **Straddling Checkerboard:** short texts are unreliable (at least 95% right in 13 of 40 planted texts of 40 letters, 33 of 40 at 60, 39 of 40 at 80). "Partly English" says nothing here, any digit text gets it; only "reads as English" counts. The signs `.` and `/` are not told apart from rare letters, and figure shifts are not supported.
* **Fractionated Morse** needs about 80 letters: solved exactly in 9 of 20 planted texts of 60 letters, 16 of 20 at 80 and 19 of 20 at 100. Morse punctuation is not supported.
* **Not included:** ADFGX / ADFGVX, turning grilles and Enigma have no solver here.
* **Fixed 5x5 squares:** Four-Square, Bifid, Polybius, Nihilist and Playfair annealing merge J into I; squares that omit Q are supported only by Two-Square (Playfair's dictionary and decrypt modes take a custom 5x5 or 6x6 alphabet). Bifid (72) has no period.
* **Crib Columnar Search:** with the default ranges, a crib of 6 known letters or fewer cannot reach the agreement threshold.
* **The analyzer** ranks where to start; it does not prove a cipher type.
* **The C engines are required:** the solvers do not run without them.

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/Dani-Navarr0/Cipher-Cracker-Toolkit-CCT-.git
   ```
2. Install zig's C compiler (a pip package; no Visual Studio or gcc needed) and build the C engines, once per machine and again after an update changes `scripts/native/`:
   ```bash
   python -m pip install ziglang
   python scripts/native_tools.py build
   ```
   The launcher also offers to build them at start-up, and menu 91 builds them at any time. On Windows a library in use waits as `cct_native.dll.new` and is installed at the next start.
3. Run the launcher from the repository root (Python 3.10 or newer; standard library only apart from ziglang for the build):
   ```bash
   python main.py
   ```

## Usage

* **Menu:** arrow keys (or W/S) to move, Left/Right to switch column, PgUp/PgDn to jump between blocks, a tool's number to jump to it, Enter to open it. `C` sets the session ciphertext, `N` goes to the next tool the analyzer recommended, `L` sets the language, `P` opens the compute settings, `H` help, `A` about, `Q` quit. Ctrl+C inside a tool returns to the menu.
* **Session ciphertext:** set it once with `C` (paste several lines or give a `.txt` path); every tool's ciphertext prompt then accepts Enter for it. The analyzer sets it automatically.
* **Compute settings** (92, key `P`): the number of worker processes (Light, Balanced or Heavy preset, or any number) and their priority (below normal by default), saved per machine in `cct_settings.json` with the language. All workers share one n-gram table in memory (about 12 MB for 5-grams, 300 MB for 6-grams).
* **GPU (OpenCL, comes with the graphics driver; optional):** `python scripts/native_tools.py gpu` lists and tunes GPUs; enable one from menu 91 (for that session) or with `CCT_GPU=1` (`CCT_GPU_DEVICE=<text>` picks one by name). Results are identical to the CPU.
* Set `NO_COLOR` to turn colours off. 5- and 6-gram models are kept unpacked in `N-grams/.cache/` after their first use (12 MB and 309 MB each).

## Running the tests

```bash
python -m unittest discover -s tests -t .
```

Build the C engines first. The GPU tests are skipped when no OpenCL GPU is present.
