"""Statistics for an unknown ciphertext, and the attack pathways they point to.

Every test compares the ciphertext with reference samples of the SAME length:
passages of the session language (English unless another language is set
with ngram_scoring.set_language), uniformly random letters, and shuffled
copies of the ciphertext. A statistic is called "English-like" (or French-
like, ...) or "random-like" from where it falls in those samples
(percentiles), the way the K4 workbench screens its hypotheses, so the
thresholds adapt to the text length instead of being fixed numbers that only
hold for long texts.

The statistics and what each one separates:

* Index of coincidence (IoC). Substitution and transposition keep the
  plaintext's letter counts, so they keep English's IoC (~0.066); periodic,
  autokey and running keys flatten it towards random letters (~0.038).
* Chi-squared against the language's letter frequencies. Low only when the
  letters themselves are plaintext letters, i.e. transposition (or no cipher).
* Adjacent-letter structure: how often adjacent pairs repeat, divided by what
  independent letters with the same counts would give. Both are unchanged by a
  simple substitution, and a transposition destroys the adjacency, so this
  separates "substitution only" from "substitution and transposition".
* IoC of every L-th letter (period L). Under a periodic key of period L, each
  column is one simple substitution of the plaintext, so its IoC returns to the
  language's.
* N-gram fitness (the solvers' own score). Used to judge decryptions.

Ciphertexts with digits and signs. ``prepare`` reads a text in one of three
ways (Prepared.kind): its A-Z letters (the classical reading, unchanged); a
text of 2-6 symbols cut into fixed groups, each group relabelled as a letter
(fractionation); or every symbol (symbols.tokenize: letters, digits, signs or
whole numbers). With at most 26 distinct symbols, a symbol text is analysed as
relabelled letters: the IoC, the adjacent-pair structure and the periodicity
do not change under a substitution, so they hold for the symbols, while the
letter frequencies and the n-gram fitness need the real letters and are not
measured. With more than 26 distinct symbols the text is a homophonic
substitution or a code: only the IoC over the symbols is measured. A text of
digits is also tested for the ciphers that are written in digits
(``digit_text``, ``_digit_pathways``).
"""
import random
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache

import symbols as sy
from annealing import Fitness
from layered import ALPHABET, TRANSPOSITION_MODES, PeriodicLayer
from ngram_scoring import (
    ENGLISH_FREQUENCIES, codes_to_text, current_language, default_ngram_path, language_corpus_path,
    load_ngram_scores, text_to_codes,
)
from rail_fence import rail_order
from transposition_core import make_permuter

# Percentiles used for "inside the reference range": 2nd and 98th.
LOW_Q, HIGH_Q = 0.02, 0.98
REFERENCE_SAMPLES = 400
PERIOD_SAMPLES = 200
# Shortest text the analysis accepts, in symbols (letters, or every symbol of a symbol reading).
MIN_LETTERS = 20
# Longest digit text the instant attacks try every Morbit and Pollux key on.
MAX_MORSE_DIGITS = 3_000
# 2nd-98th percentile of planted Fractionated Morse texts (300 each of 100, 150, 200, 300 and 500 letters).
FRACTIONATED_MORSE_IOC = (0.040, 0.058)
# A text's digits and signs are taken for clear text (and left out) when they
# are under this share of its symbols and none is written against a letter.
CLEAR_TEXT_SHARE = 0.10


# ------------------------------------------------------------------ references

def language_name(language: str | None = None) -> str:
    """Display name of a language ('English', 'French'); default: the session language."""
    return (language or current_language()).capitalize()


@lru_cache(maxsize=1)
def english_corpus() -> bytes:
    """English prose from the Python documentation shipped with Python
    (the same source the Two-Layer Solver and the K4 workbench use)."""
    import pydoc_data.topics as topics
    lines = [line.strip() for text in topics.topics.values() for line in text.splitlines()]
    prose = " ".join(line for line in lines
                     if len(line) > 40 and not re.search(r"[=()\[\]{}:<>#_*`|\\/@$%^~]", line))
    return text_to_codes(prose)


@lru_cache(maxsize=None)
def _corpus(language: str) -> bytes:
    if language == "english":
        return english_corpus()
    path = language_corpus_path(language)
    if path is None:
        raise FileNotFoundError(f"No reference sentences for {language_name(language)}: expected "
                                f"'{language_name(language)} normalization.txt' in N-grams/N-gram normalization.")
    return text_to_codes(path.read_text(encoding="ascii", errors="ignore"))


def reference_corpus(language: str | None = None) -> bytes:
    """The plaintext every same-length reference passage is cut from, as 0-25
    codes. English: english_corpus (unchanged). Another language: its sample
    sentences from the AZdecrypt normalization files
    (ngram_scoring.language_corpus_path), joined. Default: the session language."""
    return _corpus(language or current_language())


def language_samples(length: int, count: int, seed: int, language: str | None = None) -> list:
    """``count`` passages of ``length`` letters from reference_corpus(language),
    at random offsets drawn with ``seed`` (deterministic)."""
    corpus = reference_corpus(language)
    rng = random.Random(seed)
    return [corpus[start:start + length]
            for start in (rng.randrange(0, len(corpus) - length) for _ in range(count))]


@lru_cache(maxsize=None)
def letter_frequencies(language: str = "english") -> tuple:
    """Letter frequencies (percent, A-Z order) for chi-squared. English: the
    toolkit's one English table (ngram_scoring.ENGLISH_FREQUENCIES). Another
    language: counted in its reference corpus, each count plus one so that no
    letter has frequency 0."""
    if language == "english":
        return ENGLISH_FREQUENCIES
    corpus = _corpus(language)
    counts = [corpus.count(code) + 1 for code in range(26)]
    total = sum(counts)
    return tuple(100 * count / total for count in counts)


@lru_cache(maxsize=None)
def language_ioc(language: str = "english") -> float:
    """The plaintext IoC in Friedman's formula: 0.0667 for English (the value
    the toolkit has always used), else the IoC of the language's reference corpus."""
    return 0.0667 if language == "english" else ioc(_corpus(language))


class Reference:
    """Sorted sample values of one statistic."""

    def __init__(self, values):
        self.values = sorted(values)

    def quantile(self, q: float) -> float:
        index = min(len(self.values) - 1, max(0, int(q * len(self.values))))
        return self.values[index]

    def fraction_below(self, value: float) -> float:
        """Share of samples at or below ``value``."""
        low, high = 0, len(self.values)
        while low < high:
            middle = (low + high) // 2
            if self.values[middle] <= value:
                low = middle + 1
            else:
                high = middle
        return low / len(self.values)

    @property
    def mean(self) -> float:
        return sum(self.values) / len(self.values)

    @property
    def sd(self) -> float:
        mean = self.mean
        return (sum((x - mean) ** 2 for x in self.values) / len(self.values)) ** 0.5 or 1e-9


# ------------------------------------------------------------------ statistics

def letter_counts(codes) -> list:
    return [codes.count(code) for code in range(26)]


def ioc(codes) -> float:
    """IoC of 0-25 codes (symbols.index_of_coincidence takes any alphabet)."""
    total = len(codes)
    if total < 2:
        return 0.0
    return sum(n * (n - 1) for n in letter_counts(codes)) / (total * (total - 1))


def chi_squared(codes, frequencies=ENGLISH_FREQUENCIES) -> float:
    """Chi-squared of the letter counts against ``frequencies`` (percent, A-Z)."""
    total = len(codes)
    if not total:
        return 0.0
    chi = 0.0
    for code, observed in enumerate(letter_counts(codes)):
        expected = frequencies[code] * total / 100
        chi += (observed - expected) ** 2 / expected
    return chi


def adjacency(codes) -> float:
    """Repeat rate of adjacent letter pairs divided by the rate expected for
    independent letters with the same counts (IoC squared). About 1 for
    shuffled letters, clearly above 1 for English in its own order.
    Unchanged by any simple substitution. Codes 0-25."""
    pairs = len(codes) - 1
    letters_ioc = ioc(codes)
    if pairs < 2 or letters_ioc <= 0:
        return 0.0
    counts = Counter(a * 26 + b for a, b in zip(codes, codes[1:]))
    pair_ioc = sum(n * (n - 1) for n in counts.values()) / (pairs * (pairs - 1))
    return pair_ioc / (letters_ioc * letters_ioc)


def column_ioc(codes, period: int) -> float:
    """IoC of every ``period``-th letter, pooled over the columns."""
    numerator = denominator = 0
    for column in range(period):
        letters = codes[column::period]
        n = len(letters)
        numerator += sum(c * (c - 1) for c in letter_counts(letters))
        denominator += n * (n - 1)
    return numerator / denominator if denominator else 0.0


def fitness_function(ngram_path=None) -> Fitness:
    """The solvers' fitness (mean n-gram score x entropy^0.5); higher = closer to
    the model's language. Default model: the session language's
    (ngram_scoring.default_ngram_path)."""
    return _fitness(str(ngram_path or default_ngram_path()))


@lru_cache(maxsize=8)
def _fitness(ngram_path: str) -> Fitness:
    return Fitness(load_ngram_scores(ngram_path), 0.5)


def references(length: int, ngram_path=None, samples: int = REFERENCE_SAMPLES, language: str | None = None) -> dict:
    """Reference distributions for texts of ``length`` letters (deterministic):
    passages of ``language`` (default: the session language), shuffled copies
    of them and uniformly random letters, scored with ``ngram_path`` (default:
    the session language's model). The keys named 'english_*' hold the
    language's passages (the names predate other languages); 'language' names
    it. The shuffles, random texts and every statistic are computed in C
    (native/screens_stats.c, the definitions of ioc, chi_squared, adjacency and
    the fitness above)."""
    return _references(length, str(ngram_path or default_ngram_path()), samples, language or current_language())


@lru_cache(maxsize=16)
def _references(length: int, ngram_path: str, samples: int, language: str) -> dict:
    from native import screens
    fitness = _fitness(ngram_path)
    frequencies = letter_frequencies(language)
    plain = language_samples(length, samples, seed=length, language=language)
    shuffled, uniform = screens.reference_samples(plain, length, seed=length + 1)
    plain_stats = screens.text_stats(plain, length, fitness, frequencies)
    shuffled_stats = screens.text_stats(shuffled, length, fitness, frequencies, ("adjacency", "fitness"))
    random_stats = screens.text_stats(uniform, length, fitness, frequencies, ("ioc",))
    return {
        'english_ioc': Reference(plain_stats['ioc']),
        'random_ioc': Reference(random_stats['ioc']),
        'english_chi': Reference(plain_stats['chi']),
        'english_adjacency': Reference(plain_stats['adjacency']),
        'shuffled_adjacency': Reference(shuffled_stats['adjacency']),
        'english_fitness': Reference(plain_stats['fitness']),
        'shuffled_fitness': Reference(shuffled_stats['fitness']),
        'english_distinct': Reference(len(set(text)) for text in plain),
        'language': language,
    }


# ------------------------------------------------------------------ input handling

READINGS = ("auto", "letters", "symbols")
_MOSTLY_DIGITS = "The text is mostly digits"     # the note a failed regrouping leaves


@dataclass
class Prepared:
    """The ciphertext as codes, plus what was noticed about the raw input.

    ``kind`` says what the codes are:
      "letters"   the A-Z letters as codes 0-25 (an accented letter counts as
                  its base letter); digits and signs, if any, are left out
                  (``ignored`` counts them);
      "regrouped" a text of 2-6 distinct symbols cut into groups of a fixed
                  size, each distinct group relabelled as a letter;
      "symbols"   every symbol (``tokens``, a symbols.Tokens): codes are the
                  symbol indices 0..K-1 of tokens.alphabet (letters A-Z first,
                  numbers by value, then signs). For K <= 26 they read as
                  relabelled letters; for K > 26 they are not letters and must
                  never reach the C scoring, which expects 0-25."""
    codes: bytes
    notes: list = field(default_factory=list)
    word_lengths: list = field(default_factory=list)
    regrouped: str = ""      # description when symbols were regrouped into letters
    kind: str = "letters"
    tokens: object = None
    mapping: str = ""        # description of a symbol reading (symbol -> letter)
    ignored: int = 0         # characters other than A-Z letters a "letters" reading left out
    letters: int = 0         # A-Z letters in the text

    @property
    def alphabet_size(self) -> int:
        """How many distinct codes the reading can hold: the symbol count for a
        symbol reading, else the 26 letters."""
        return self.tokens.size if self.kind == "symbols" else 26


def regroup_symbols(symbols: str):
    """Texts written with only a few symbols (digits 1-5, A/B, ADFGX...) are
    usually fractionated: groups of g symbols stand for one letter. Map each
    distinct group to a letter in order of first appearance. When nothing else
    was done (no transposition), the result is a simple substitution of the
    plaintext. Returns (letters, group size, symbol set) or None."""
    distinct = sorted(set(symbols))
    k = len(distinct)
    if k < 2 or k > 6:
        return None
    group = next(g for g in range(1, 6) if k ** g >= 25)
    if len(symbols) % group or len(symbols) // group < MIN_LETTERS:
        return None
    groups = [symbols[i:i + group] for i in range(0, len(symbols), group)]
    order = list(dict.fromkeys(groups))
    if len(order) > 26:
        return None
    letter_for = {g: ALPHABET[i] for i, g in enumerate(order)}
    return "".join(letter_for[g] for g in groups), group, "".join(distinct)


def _fold_accents(text: str) -> str:
    """Accented letters as their base letters (é -> e), as symbols.tokenize reads them."""
    if text.isascii():
        return text
    out = []
    for ch in text:
        if ch.isalpha() and not ch.isascii():
            ch = "".join(c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c)) or ch
        out.append(ch)
    return "".join(out)


def _group_notes(word_lengths: list, unit: str, boundaries: str):
    """Notes on the groups of a spaced text; the word lengths are kept only when
    the groups differ in length (equal groups are a transmission grouping)."""
    lengths = Counter(word_lengths)
    notes = [f"The text is split into {len(word_lengths)} groups; lengths: "
             + ", ".join(f"{n}x{length}" for length, n in sorted(lengths.items())[:12]) + "."]
    if len(lengths) == 1:
        notes.append(f"Every group has {word_lengths[0]} {unit}: that is a transmission grouping, not word boundaries.")
        return notes, []
    notes.append(boundaries)
    return notes, word_lengths


def _read_letters(text: str, digits_note: bool = True) -> Prepared:
    """The letter reading (the analyzer's only reading before symbols): the A-Z
    letters, or a text of 2-6 symbols regrouped. ``digits_note``: say how many
    digits were left out."""
    letters = re.sub(r"[^A-Za-z]", "", text).upper()
    digits = re.sub(r"[^0-9]", "", text)
    notes, word_lengths = [], []
    letter_count = len(letters)

    words = re.findall(r"[A-Za-z]+", text)
    if len(words) >= 4 and re.search(r"\s", text):
        notes, word_lengths = _group_notes(
            [len(w) for w in words], "letters",
            "Groups of different lengths may be real word boundaries: a simple substitution that "
            "kept them can be attacked by word patterns (tool 14).")

    # Mostly digits, or only a handful of distinct letters: fractionation.
    symbols = digits if len(digits) > len(letters) else letters
    regrouped = ""
    if len(set(symbols)) <= 6:
        converted = regroup_symbols(symbols)
        if converted:
            converted_letters, group, alphabet = converted
            regrouped = (f"The text uses only the symbols {alphabet}. Read in groups of {group}, it has "
                         f"{len(set(converted_letters))} distinct groups; each group was replaced by a letter "
                         f"(first group = A, next new group = B, ...) and the analysis below is of that text.")
            letters = converted_letters
        elif len(digits) > len(letters):
            notes.append(f"{_MOSTLY_DIGITS} ({len(digits)}), with {len(set(digits))} distinct digits; "
                         f"it could not be read as groups of a fixed size.")
    if digits_note and len(digits) and len(letters) and not regrouped and len(digits) <= len(letters):
        notes.append(f"{len(digits)} digit(s) in the text were ignored.")
    return Prepared(codes=text_to_codes(letters), notes=notes, word_lengths=word_lengths, regrouped=regrouped,
                    kind="regrouped" if regrouped else "letters", letters=letter_count)


def _other_symbols(tokens) -> tuple:
    """(characters, touching) for the symbols that are not single A-Z letters:
    how many characters of the text they take, and whether any of them is
    written against a letter (as in '175t6e')."""
    text, count, touching = tokens.raw, 0, False
    for symbol, (start, end) in zip(tokens.symbols, tokens.spans):
        if len(symbol) == 1 and "A" <= symbol <= "Z":
            continue
        count += end - start
        touching = touching or (start > 0 and text[start - 1].isalpha()) or (end < len(text) and text[end].isalpha())
    return count, touching


def _read_symbols(tokens, classic: Prepared) -> Prepared:
    """Every symbol of the text (see Prepared)."""
    k = tokens.size
    has_digits = any(s.isdecimal() for s in tokens.alphabet)
    how = f"Read as {tokens.describe()}" + (f"; {sy.DIGIT_READINGS[tokens.digit_mode]}" if has_digits else "")
    notes = [note for note in classic.notes if note.startswith(_MOSTLY_DIGITS)]
    word_lengths = []
    words = tokens.words()
    if not (has_digits and tokens.digit_mode == "numbers") and len(words) >= 4 and re.search(r"\s", tokens.raw):
        group_notes, word_lengths = _group_notes([len(w) for w in words], "symbols",
                                                 "Groups of different lengths may be real word boundaries "
                                                 "(a substitution keeps their lengths).")
        notes += group_notes
    if k <= 26:
        pairs = " ".join(f"{symbol if len(symbol) <= 10 else symbol[:8] + '...'}->{ALPHABET[code]}"
                         for code, symbol in enumerate(tokens.alphabet))
        mapping = (f"{how}: every symbol counts. Each distinct symbol was given a letter ({pairs}) and the "
                   f"analysis below is of that relabelled text. A substitution does not change the IoC, the "
                   f"adjacent-pair structure or the periodicity, so those results hold for the symbols; letter "
                   f"frequencies and n-gram fitness need the real letters and are not measured. Tool 13 "
                   f"(Substitution Solver) reads such texts directly.")
    else:
        mapping = (f"{how}: every symbol counts. {k} distinct symbols are more than the 26 letters, so they "
                   f"cannot be relabelled as letters: the letter statistics and the periodicity are not "
                   f"measured, and the IoC is taken over the symbols. Tool 13 (Substitution Solver) reads such "
                   f"texts directly, with a homophonic key.")
    return Prepared(codes=tokens.codes, notes=notes, word_lengths=word_lengths, kind="symbols", tokens=tokens,
                    mapping=mapping, letters=classic.letters)


def prepare(raw: str, reading: str = "auto") -> Prepared:
    """The ciphertext as codes (see Prepared for the kinds).

    ``reading``:
      "auto"     a text of A-Z letters only: the letters (exactly as before
                 symbols were supported). Otherwise the regrouped reading when
                 it applies (as before) and the symbols outside the regrouped
                 class are under CLEAR_TEXT_SHARE of the text; the letters
                 alone when the digits and signs look like clear text (under
                 CLEAR_TEXT_SHARE of the symbols, none written against a
                 letter, and at least MIN_LETTERS letters); else every symbol.
      "letters"  the reading before symbols were supported: letters only, or
                 regrouped.
      "symbols"  every symbol, unless the text has only A-Z letters."""
    if reading not in READINGS:
        raise ValueError(f"reading must be one of {', '.join(READINGS)}")
    text = raw.strip()
    try:
        tokens = sy.tokenize(text)
    except ValueError as error:     # more than 256 distinct symbols, or a digit symbols.py cannot order
        classic = _read_letters(_fold_accents(text))
        classic.notes.append(f"Only the letters are analysed: the other symbols could not be read ({error}).")
        return classic
    others, touching = _other_symbols(tokens)
    classic = _read_letters(_fold_accents(text), digits_note=reading == "letters")
    if classic.kind == "letters":
        classic.ignored = others
    if not others or reading == "letters":
        return classic
    if reading == "auto":
        total = classic.letters + others
        if classic.kind == "regrouped":
            # Regrouping reads one class (the digits, or else the letters); keep it
            # when the symbols outside that class are few, as for letters.
            digits = len(re.sub(r"[^0-9]", "", text))
            if total - (digits if digits > classic.letters else classic.letters) < CLEAR_TEXT_SHARE * total:
                return classic
        elif not touching and classic.letters >= MIN_LETTERS and others < CLEAR_TEXT_SHARE * total:
            classic.notes.append(
                f"{others} digit or sign character(s) were left out: they stand apart from the letters and make "
                f"up under {CLEAR_TEXT_SHARE:.0%} of the text, so they were taken for clear text (a number, a "
                f"date, a sign). They can be read as cipher symbols instead.")
            return classic
    return _read_symbols(tokens, classic)


def number_positions(tokens) -> list | None:
    """The numbers of a text read as numbers, when they look like alphabet
    positions: more than half of the symbols are numbers and at least 90% of
    those are 30 or less (A = 1 ... Z = 26, or A = 0, possibly shifted).
    None otherwise."""
    if tokens is None or tokens.digit_mode != "numbers":
        return None
    numbers = [int(s) for s in tokens.symbols if s.isdecimal()]
    if 2 * len(numbers) <= len(tokens) or sum(v <= 30 for v in numbers) < 0.9 * len(numbers):
        return None
    return numbers


def digit_text(prepared) -> str | None:
    """The digits of a text written in digits only, in a row or in equal groups
    of three or more: such groups are a transmission grouping, so the numbers
    they form mean nothing. None for any other text."""
    if prepared.kind != "symbols":
        return None
    groups = prepared.tokens.raw.split()
    if not groups or not all(group.isascii() and group.isdecimal() for group in groups):
        return None
    size = len(groups[0])
    if len(groups) > 1 and (size < 3 or any(len(g) != size for g in groups[:-1]) or len(groups[-1]) > size):
        return None
    return "".join(groups)


def nihilist_periods(raw: str) -> tuple:
    """(numbers, periods up to 20) of a text that can be a Nihilist
    substitution: every number is a sum of two coordinates of a 5x5 square, and
    for these periods one key coordinate fits every number of each key place (at
    least three numbers per place). None of 200 random texts of such sums passed at
    any length from 30 to 200 numbers."""
    import nihilist
    try:
        numbers = nihilist.read_numbers(raw)
    except ValueError:
        return [], []
    if len(numbers) < 30:                    # not measured on shorter texts
        return numbers, []
    return numbers, [p for p in range(1, min(nihilist.MAX_PERIOD, len(numbers) // 3) + 1)
                     if nihilist.key_choices(numbers, p)]


# ------------------------------------------------------------------ periodicity

def periodicity(codes, max_period: int, samples: int = PERIOD_SAMPLES, seed: int = 7,
                language: str | None = None) -> list:
    """Column IoC for periods 1..max_period with two references per period:
    shuffled copies of the ciphertext (no period: chance) and passages of the
    language (default: the session language) split the same way (what a
    periodic key of that period would leave).

    ``z`` is the distance from the chance mean in chance standard deviations.
    Many periods are tested at once, so a single period passing at the 2%
    level would happen by luck in about half of all aperiodic texts; the
    threshold is therefore Bonferroni-corrected (see ``z_threshold``).

    The shuffles and every column IoC are computed in C
    (native/screens_stats.c, which counts codes 0-25); ``seed`` seeds its
    random generator."""
    from native import screens
    plain = language_samples(len(codes), samples, seed=len(codes) + 2, language=language)
    values, columns = screens.periodicity(bytes(codes), max_period, plain, seed)
    threshold = z_threshold(max_period - 1)
    rows = []
    for period, value, (chance, plain_values) in zip(range(1, max_period + 1), values, columns):
        chance_mean = sum(chance) / len(chance)
        chance_sd = (sum((x - chance_mean) ** 2 for x in chance) / len(chance)) ** 0.5 or 1e-9
        chance = Reference(chance)
        hypothesis = Reference(plain_values)
        z = (value - chance_mean) / chance_sd
        rows.append({
            'period': period, 'ioc': value, 'z': z,
            'chance_high': chance.quantile(HIGH_Q),
            'english_low': hypothesis.quantile(LOW_Q),
            'signal': z >= threshold,
            'english_like': value >= hypothesis.quantile(LOW_Q),
            'english_values': plain_values,
        })
    return rows


def z_threshold(tests: int, family_error: float = 0.02) -> float:
    """One-sided normal threshold so that ``tests`` periods together pass by
    chance with probability about ``family_error``."""
    from statistics import NormalDist
    return NormalDist().inv_cdf(1 - family_error / max(1, tests))


def likely_periods(rows) -> list:
    """Periods whose columns are above chance AND plaintext-like, best first.

    A true period's multiples pass as well, and a divisor of the true period
    can pass partly (its columns mix a few alphabets). For the strongest
    period P, a passing divisor d is preferred only when IoC(P) - IoC(d) is no
    larger than the plaintext itself shows (98th percentile of the same
    difference over the reference passages): if d were the key length,
    splitting further into P columns would not raise the IoC."""
    passing = [row for row in rows if row['period'] > 1 and row['signal']]
    if not any(row['english_like'] for row in passing):
        return []
    # Ranked by signal strength. Not every passing period has to be plaintext-like
    # (a passage with a low IoC of its own falls just short at the true period).
    passing.sort(key=lambda row: -row['z'])
    by_period = {row['period']: row for row in rows}

    def key_length(row):
        for divisor in sorted(other['period'] for other in passing):
            if divisor >= row['period'] or row['period'] % divisor:
                continue
            small = by_period[divisor]
            gaps = Reference(a - b for a, b in zip(row['english_values'], small['english_values']))
            if row['ioc'] - small['ioc'] <= gaps.quantile(HIGH_Q):
                return divisor
        return row['period']

    ordered = [key_length(row) for row in passing]
    return list(dict.fromkeys(ordered + [row['period'] for row in passing]))


def ordinal(number: int) -> str:
    suffix = "th" if 10 <= number % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(number % 10, "th")
    return f"{number}{suffix}"


def friedman_estimate(value: float, plain_ioc: float = 0.0667, random_ioc: float = 0.0385) -> float | None:
    """Friedman's key-length estimate from an IoC; ``plain_ioc`` is the
    plaintext's (language_ioc), ``random_ioc`` uniformly random text's (1/26
    for letters, 1/K for K symbols). None when ``value`` is at or below random."""
    if value <= random_ioc:
        return None
    return (plain_ioc - random_ioc) / (value - random_ioc)


def kasiski(codes, min_length: int = 3, max_factor: int = 30) -> list:
    """(factor, count) for the distances between repeated trigrams or longer."""
    positions = {}
    for i in range(len(codes) - min_length + 1):
        positions.setdefault(codes[i:i + min_length], []).append(i)
    factors = Counter()
    for found in positions.values():
        for a, b in zip(found, found[1:]):
            distance = b - a
            for f in range(2, min(distance, max_factor) + 1):
                if distance % f == 0:
                    factors[f] += 1
    return factors.most_common(6)


# ------------------------------------------------------------------ instant attacks

@dataclass
class Candidate:
    method: str
    key: str
    plaintext: str
    fitness: float
    refs: dict | None = None     # references of the plaintext's own length, when it is not the ciphertext's


def _best(candidates, top=3):
    return sorted(candidates, key=lambda c: -c.fitness)[:top]


def attack_affine(codes, fitness) -> list:
    """Every affine key a*x + b (Caesar is a = 1, Atbash is a = 25, b = 25): 312 keys."""
    out = []
    for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
        inverse = pow(a, -1, 26)
        for b in range(26):
            table = bytes((inverse * (c - b)) % 26 for c in range(26)) + bytes(230)
            plain = codes.translate(table)
            name = "Caesar" if a == 1 else "Atbash" if (a, b) == (25, 25) else "Affine"
            key = f"shift {b} ({ALPHABET[b]})" if a == 1 else f"a={a}, b={b}"
            out.append(Candidate(name, key, codes_to_text(plain), fitness(plain)))
    return _best(out)


def attack_numbers(numbers, fitness) -> list:
    """Numbers as alphabet positions: for every offset a, number a is A,
    a + 1 is B, ... (mod 26), so A = 1 and every Caesar shift on top of it
    are among the 26 readings."""
    base = bytes(v % 26 for v in numbers)
    out = []
    for a in range(26):
        plain = base.translate(bytes((c - a) % 26 for c in range(26)) + bytes(230))
        out.append(Candidate("Numbers as letters", f"A = {a}, B = {a + 1}, ... (mod 26)",
                             codes_to_text(plain), fitness(plain)))
    return _best(out)


def attack_morse(digits, ngram_path) -> list:
    """Every Morbit and every Pollux key (native/morse.c; under 2 s for the
    longest text taken): the best reading of each cipher the digits can be."""
    import morse_ciphers as mc
    out = []
    if not mc.MIN_LETTERS <= len(digits) <= MAX_MORSE_DIGITS:
        return out
    for kind in mc.detect(digits):
        for fitness, key, plain in mc.solve(kind, digits)[:1]:
            letters = sum(ch in ALPHABET for ch in plain)
            if letters >= MIN_LETTERS:
                out.append(Candidate(mc.KINDS[kind].name, f"key {mc.key_text(kind, key, digits)}", plain, fitness,
                                     references(letters, ngram_path)))
    return out


rail_fence_order = rail_order  # plaintext position of each ciphertext position


def attack_routes(codes, fitness, max_rails: int = 30) -> list:
    """Reversal, rail fence (2..max_rails rails, every starting offset), and
    writing the text into a w-column grid read the other way (scytale-like
    routes, keyless columnar), each also on the reversed text. Every reading is
    generated and scored in C; ties keep the order: text forwards (rail fence,
    then grids), the reversed text itself, then the same on the reversed text."""
    from native.screens import BOTH, COLUMNAR, LAYOUTS, READ, ZIGZAG, Sources, record_of
    codes = bytes(codes)
    n = len(codes)
    sources = Sources(n)
    names = []
    for rails in range(2, min(max_rails, n - 1) + 1):
        for offset in range(2 * (rails - 1)):
            sources.add(ZIGZAG, (rails, offset), directions=READ, meta=("rail_fence", rails, offset))
            names.append(("Rail fence", f"{rails} rails" + (f", offset {offset}" if offset else "")))
    for width in range(2, n // 2 + 1):
        for mode in TRANSPOSITION_MODES:
            sources.add(COLUMNAR, (width, LAYOUTS[mode]), meta=("columnar", width, mode))
            names.append(("Route (keyless grid)", f"width {width}, {TRANSPOSITION_MODES[mode]}"))
    _, scored = sources.score(codes, fitness, text=BOTH)
    reversed_text = codes[::-1]
    count = len(names)
    # (score, position in the original candidate order, id; None = the reversed text itself)
    ranked = [(score, (ident & 1) * (count + 1) + record_of(ident), ident) for score, ident in scored]
    ranked.append((fitness(reversed_text), count, None))
    best = sorted(ranked, key=lambda entry: (-entry[0], entry[1]))[:3]
    plains = sources.plain(codes, [ident for _, _, ident in best if ident is not None])
    out = []
    for score, _, ident in best:
        if ident is None:
            out.append(Candidate("Reversed text", "-", codes_to_text(reversed_text), score))
            continue
        method, key = names[record_of(ident)]
        out.append(Candidate(method, key + (" (text reversed first)" if ident & 1 else ""),
                             codes_to_text(plains.pop(0)), score))
    return out


def attack_small_columnar(codes, fitness, max_width: int = 8, ngram_path=None) -> list:
    """Every column order of every width up to ``max_width`` (C brute force,
    the same first-best order as tool 44), four layouts. Orders are ranked with
    ``ngram_path``'s model (default: the session language's)."""
    import native
    from native import perm as native_perm
    native.require()
    n = len(codes)
    out = []
    model = load_ngram_scores(str(ngram_path or default_ngram_path()))
    for width in range(2, min(max_width, n - 1) + 1):
        for mode in TRANSPOSITION_MODES:
            order = native_perm.best_order(codes_to_text(codes), width, mode, model)
            if order is None:
                continue
            plain = make_permuter(n, width, mode)(codes, order)
            out.append(Candidate("Columnar (exhaustive)", f"width {width}, order {list(order)}, "
                                 f"{TRANSPOSITION_MODES[mode]}", codes_to_text(plain), fitness(plain)))
    return _best(out)


def attack_periodic(codes, fitness, periods) -> list:
    """Vigenere and Beaufort on the straight alphabet: each key letter chosen by
    letter frequencies alone (chi-squared per column). Exact enough for any
    period whose columns hold ~10+ letters; Variant Beaufort gives the same
    plaintext as Vigenere with the negated key."""
    out = []
    for period in periods:
        for variant in ("vigenere", "beaufort"):
            layer = PeriodicLayer(period, variant)
            layer.seed(codes)
            plain = layer.decrypt(codes)
            key = "".join(ALPHABET[k] for k in layer.key)
            name = "Vigenere" if variant == "vigenere" else "Beaufort"
            out.append(Candidate(name, f"period {period}, key {key}", codes_to_text(plain), fitness(plain)))
    return _best(out, top=4)


# Keyed alphabets tried by the periodic attack (Kryptos K1/K2 use this one on
# both the plaintext and the cipher side of the tableau).
KEYED_ALPHABETS = {"KRYPTOS": "KRYPTOSABCDEFGHIJLMNQUVWXZ"}


def attack_periodic_keyed(codes, fitness, periods, alphabets=None) -> list:
    """Vigenere and Beaufort on a keyed tableau (rows and columns in the keyed
    alphabet's order), each key letter chosen by letter frequencies:
    Vigenere  p = A[(A.index(c) - A.index(k)) mod 26]
    Beaufort  p = A[(A.index(k) - A.index(c)) mod 26]
    This is Quagmire III with that alphabet: keyword_periodic.solve_alphabet
    (shifts chosen in C) does the work."""
    import keyword_periodic as kp
    out = []
    for name, alphabet in (alphabets or KEYED_ALPHABETS).items():
        for variant in ("vigenere", "beaufort"):
            for period in periods:
                plain, key = kp.solve_alphabet(codes, period, alphabet, 3, 0 if variant == "vigenere" else 1)
                out.append(Candidate(f"{'Vigenere' if variant == 'vigenere' else 'Beaufort'} ({name} alphabet)",
                                     f"period {period}, key {key}", codes_to_text(plain), fitness(plain)))
    return _best(out, top=4)


def attack_quagmire(codes, fitness, period) -> list:
    """Quagmire I-III with every dictionary word as the alphabet keyword (C
    engine, keyword_periodic.search)."""
    import keyword_periodic as kp
    words = kp.load_words()
    out = []
    for score, word, mode, variant, key, plain in kp.search(codes, period, kp.distinct_alphabets(words), fitness=fitness)[:3]:
        out.append(Candidate(f"{kp.MODES[mode].split(' (')[0]} {'Vigenere' if variant == 0 else 'Beaufort'}",
                             f"alphabet keyword {word}, period {period}, key {key}", plain, score))
    return out


def attack_autokey(codes, fitness, max_length) -> list:
    """Plaintext and ciphertext autokey, Vigenere and Beaufort tableaux, every
    primer length up to ``max_length``, with no word list (see autoclave.py)."""
    import autoclave
    out = []
    for score, kind, variant, primer, plain in autoclave.attack(codes, max_length, fitness)[:3]:
        out.append(Candidate("Autokey", autoclave.describe(kind, variant, primer), codes_to_text(plain), score))
    return out


def attack_hill(codes, fitness) -> list:
    """2x2 and 3x3 Hill, ciphertext only (row-by-row attack, see hill.py),
    for lengths that are a multiple of the block size. hill.row_attack ranks
    with the English model; each result is scored again with ``fitness`` so it
    compares with the other candidates (with the English model the two are the
    same value: both are the toolkit's fitness, cct_fitness in C)."""
    import hill
    out = []
    for size in (2, 3):
        if len(codes) % size or len(codes) < 12 * size:
            continue
        for result in hill.row_attack(codes_to_text(codes), size, top=2):
            out.append(Candidate(f"Hill {size}x{size}", f"key {result['key_rep']} {result['key_matrix']}",
                                 result['plaintext'], fitness(text_to_codes(result['plaintext']))))
    return out


# ------------------------------------------------------------------ the profile

@dataclass
class AttackPlan:
    """An annealing search the analyzer can run with the Two-Layer engine.
    ``layers`` are in ENCRYPTION order: "sub", "trans" or "periodic"."""
    label: str
    layers: tuple
    steps: int
    runs: int
    widths: list = field(default_factory=list)
    modes: list = field(default_factory=lambda: ["write_rows_read_cols"])
    periods: list = field(default_factory=list)
    variant: str = "vigenere"

    def combos(self) -> list:
        """Every parameter combination, as the Two-Layer engine's 'encryption' lists."""
        options = []
        for kind in self.layers:
            if kind == "sub":
                options.append([("sub", None)])
            elif kind == "trans":
                options.append([("trans", (w, m)) for w in self.widths for m in self.modes])
            else:
                options.append([("periodic", (p, self.variant)) for p in self.periods])
        combos = [[]]
        for choices in options:
            combos = [existing + [entry] for existing in combos for entry in choices]
        return combos


@dataclass
class Pathway:
    title: str
    strength: str            # "solved", "strong", "possible" or "long shot"
    evidence: list
    tools: list              # (tool module name, what to do there); the launcher shows its menu number
    plan: list = field(default_factory=list)   # AttackPlan entries


@dataclass
class Profile:
    prepared: Prepared
    length: int
    stats: dict
    refs: dict
    periods: list
    period_candidates: list
    kasiski: list
    flags: dict
    pathways: list
    ruled_out: list
    instant: list = field(default_factory=list)
    ngram_path: str = ""          # the model the profile was scored with
    numbers: list | None = None   # number_positions of a symbol reading

    @property
    def language(self) -> str:
        return self.refs['language']


STRENGTH_ORDER = {"solved": 0, "strong": 1, "possible": 2, "long shot": 3}


def describe_position(value, reference: Reference) -> str:
    return f"{100 * reference.fraction_below(value):.0f}th percentile"


def profile(raw: str, ngram_path=None, max_period: int | None = None, reading: str = "auto") -> Profile | None:
    """Measure the ciphertext and derive ranked pathways. None if too short.
    ``ngram_path``: default the session language's model; ``reading``: see prepare."""
    return profile_prepared(prepare(raw, reading), ngram_path, max_period)


def profile_prepared(prepared: Prepared, ngram_path=None, max_period: int | None = None) -> Profile | None:
    """profile() of a text prepare() has read. None if shorter than MIN_LETTERS symbols."""
    codes = prepared.codes
    n = len(codes)
    if n < MIN_LETTERS:
        return None
    ngram_path = str(ngram_path or default_ngram_path())
    language = current_language()
    refs = references(n, ngram_path, language=language)
    numbers = number_positions(prepared.tokens) if prepared.kind == "symbols" else None
    if prepared.alphabet_size > 26:
        # Not letters: no statistic that counts 26 codes, and nothing for the C scoring.
        stats = {'ioc': sy.index_of_coincidence(codes), 'distinct': prepared.alphabet_size}
        result = Profile(prepared, n, stats, refs, [], [], [], {}, [], [], ngram_path=ngram_path, numbers=numbers)
        result.pathways, result.ruled_out = derive_pathways(result)
        return result

    symbols = prepared.kind == "symbols"
    stats = {'ioc': ioc(codes), 'adjacency': adjacency(codes), 'distinct': len(set(codes))}
    if symbols:
        # Relabelled symbols: letter frequencies and fitness would describe the relabelling.
        stats.update(chi=None, fitness=None, fitness_reversed=None, missing="", aligned_doubles=0)
    else:
        fitness = _fitness(ngram_path)
        stats.update(chi=chi_squared(codes, letter_frequencies(language)),
                     fitness=fitness(codes), fitness_reversed=fitness(codes[::-1]),
                     missing="".join(ALPHABET[c] for c in range(26) if c not in codes),
                     aligned_doubles=sum(1 for i in range(0, n - 1, 2) if codes[i] == codes[i + 1]))
    stats['friedman'] = friedman_estimate(stats['ioc'], language_ioc(language),
                                          max(0.0385, 1 / stats['distinct']) if symbols else 0.0385)
    max_period = max_period or max(2, min(30, n // 6))
    periods = periodicity(codes, max_period, language=language)
    candidates = likely_periods(periods)

    # The 'english' flags compare with the session language's references.
    random_high = refs['random_ioc'].quantile(HIGH_Q)
    if symbols:
        # Uniformly random symbols have an IoC of 1/K on average, above 1/26 for K < 26.
        random_high = max(random_high, 1 / max(1, stats['distinct']))
    flags = {
        'reads_english': not symbols and (max(stats['fitness'], stats['fitness_reversed'])
                                          >= refs['english_fitness'].quantile(LOW_Q)),
        'ioc_english': stats['ioc'] >= refs['english_ioc'].quantile(LOW_Q),
        'ioc_random': stats['ioc'] <= random_high,
        'letters_english': not symbols and stats['chi'] <= refs['english_chi'].quantile(HIGH_Q),
        'order_english': stats['adjacency'] >= refs['english_adjacency'].quantile(LOW_Q),
        'order_scrambled': stats['adjacency'] <= refs['shuffled_adjacency'].quantile(HIGH_Q),
        # Fewer distinct symbols than plaintext of this length uses: not one symbol per letter.
        'few_symbols': symbols and stats['distinct'] < refs['english_distinct'].quantile(LOW_Q),
    }
    # Letter counts kept (substitution and/or transposition): a plaintext-like
    # IoC, or letters that are plaintext letters outright (no polyalphabetic key
    # leaves the language's letter frequencies, even when the passage's own IoC
    # is low). A passage can have an IoC a little below the references (whose
    # 2nd percentile is the bar) and still be a substitution or transposition.
    # Borderline: within 3 SD of the plaintext mean, above random letters'
    # 98th percentile, and no period found. Then both branches are listed.
    english_ioc = refs['english_ioc']
    flags['ioc_borderline'] = (not flags['ioc_english'] and not flags['letters_english'] and not candidates
                               and stats['ioc'] >= english_ioc.mean - 3 * english_ioc.sd
                               and stats['ioc'] > random_high)
    flags['counts_kept'] = flags['ioc_english'] or flags['letters_english'] or flags['ioc_borderline']
    # Short texts: the two adjacency ranges overlap; longer texts: a value can
    # fall between them. Either way, lean towards the nearer reference
    # (distance in that reference's standard deviations).
    english_adj, shuffled_adj = refs['english_adjacency'], refs['shuffled_adjacency']
    flags['order_leans_english'] = (
        (english_adj.mean - stats['adjacency']) / english_adj.sd
        < (stats['adjacency'] - shuffled_adj.mean) / shuffled_adj.sd)
    result = Profile(prepared, n, stats, refs, periods, candidates, kasiski(codes), flags, [], [],
                     ngram_path=ngram_path, numbers=numbers)
    result.pathways, result.ruled_out = derive_pathways(result)
    return result


def run_instant_attacks(result: Profile, ngram_path=None) -> list:
    """Keyless and small-keyspace attacks that take seconds, chosen by the profile.
    ``ngram_path``: default the model the profile was scored with. A symbol
    reading gets only the numbers-as-letters attack (when its numbers look like
    alphabet positions) and, for a text of digits, every Morbit and Pollux key:
    the others need letters in their alphabet order."""
    ngram_path = str(ngram_path or result.ngram_path or default_ngram_path())
    fitness = _fitness(ngram_path)
    if result.prepared.kind == "symbols":
        result.instant = attack_numbers(result.numbers, fitness) if result.numbers else []
        digits = digit_text(result.prepared)
        if digits:
            result.instant += attack_morse(digits, ngram_path)
        result.instant.sort(key=lambda c: -c.fitness)
        return result.instant
    codes = result.prepared.codes
    candidates = attack_affine(codes, fitness)
    if result.flags['counts_kept']:
        candidates += attack_routes(codes, fitness)
        candidates += attack_small_columnar(codes, fitness, ngram_path=ngram_path)
    if not result.flags['counts_kept'] or result.flags['ioc_borderline']:
        periods = result.period_candidates[:3] or list(range(2, len(result.periods) + 1))
        candidates += attack_periodic(codes, fitness, periods)
        candidates += attack_periodic_keyed(codes, fitness, periods)
        if result.period_candidates:
            candidates += attack_quagmire(codes, fitness, result.period_candidates[0])
        if not result.period_candidates:
            candidates += attack_autokey(codes, fitness, max(1, min(12, len(codes) // 8)))
            candidates += attack_hill(codes, fitness)
    candidates.sort(key=lambda c: -c.fitness)
    result.instant = candidates
    return candidates


def judge(score: float, refs: dict) -> str:
    """Where a decryption's fitness falls against the references' language and
    shuffled text: 'reads as <Language>', 'partly <Language>' or 'not <Language>'
    (compare with str.startswith('reads' / 'partly' / 'not'))."""
    language = language_name(refs.get('language', 'english'))
    if score >= refs['english_fitness'].quantile(LOW_Q):
        return f"reads as {language}"
    if score > refs['shuffled_fitness'].quantile(HIGH_Q):
        return f"partly {language}"
    return f"not {language}"


# ------------------------------------------------------------------ rules

def divisors(n: int, low: int = 2, high: int = 30) -> list:
    return [d for d in range(low, min(high, n - 1) + 1) if n % d == 0]


def _ioc_line(p: Profile, lang: str) -> str:
    s, r, f, n = p.stats, p.refs, p.flags, p.length
    english_ioc = r['english_ioc']
    uniform = (f" uniformly random symbols give 1/{s['distinct']} = {1 / s['distinct']:.4f} on average;"
               if p.prepared.kind == "symbols" else "")
    return (f"IoC {s['ioc']:.4f}: {describe_position(s['ioc'], english_ioc)} of {n}-letter {lang} "
            f"(2nd-98th: {english_ioc.quantile(LOW_Q):.4f}-{english_ioc.quantile(HIGH_Q):.4f});{uniform} "
            f"random letters reach {r['random_ioc'].quantile(HIGH_Q):.4f} (98th)."
            + (f" Slightly below the {lang} range but within 3 SD of its mean, and no period was found, so "
               "both a substitution/transposition and a polyalphabetic key are kept open."
               if f['ioc_borderline'] else ""))


def _adjacency_line(p: Profile, lang: str) -> str:
    s, r = p.stats, p.refs
    return (f"Adjacent-pair structure {s['adjacency']:.2f}: {lang} in order 2nd percentile "
            f"{r['english_adjacency'].quantile(LOW_Q):.2f}, shuffled {lang} 98th "
            f"{r['shuffled_adjacency'].quantile(HIGH_Q):.2f}.")


def _period_evidence(p: Profile, period: int, lang: str) -> str:
    row, others = p.periods[period - 1], p.period_candidates[1:6]
    return (f"Every {ordinal(period)} letter has IoC {row['ioc']:.4f}: above chance (shuffled copies reach "
            f"{row['chance_high']:.4f}) and {lang}-like ({lang} split the same way: 2nd percentile "
            f"{row['english_low']:.4f}). Other periods passing: {', '.join(map(str, others)) or 'none'} "
            f"(multiples of the key length also pass).")


def derive_pathways(p: Profile):
    if p.prepared.kind == "symbols":
        return _symbol_pathways(p)
    s, r, f, n = p.stats, p.refs, p.flags, p.length
    lang = language_name(r['language'])
    pathways, ruled_out = [], []
    ioc_line = _ioc_line(p, lang)
    chi_line = (f"Chi-squared vs {lang} letters {s['chi']:.0f}: {lang} samples reach "
                f"{r['english_chi'].quantile(HIGH_Q):.0f} (98th percentile).")
    adjacency_line = _adjacency_line(p, lang)
    widths = divisors(n) or list(range(2, 13))
    width_hint = (f"widths that fill a complete rectangle ({', '.join(map(str, divisors(n)[:8]))}) first, then 2-20"
                  if divisors(n) else "widths 2-20 (the length is prime, so no width gives a full rectangle)")

    if f['reads_english']:
        which = "reversed" if s['fitness_reversed'] > s['fitness'] else "as written"
        pathways.append(Pathway(
            "Not enciphered (or only reversed)", "solved",
            [f"Read {which}, the text scores {max(s['fitness'], s['fitness_reversed']):.1f}; "
             f"{lang} samples of this length score at least {r['english_fitness'].quantile(LOW_Q):.1f} "
             f"(2nd percentile)."],
            [("text_formatter", "Text Formatter, to clean or reverse it")]))

    # ---------------- letter counts kept: substitution and/or transposition
    if f['counts_kept']:
        if f['letters_english']:
            strength = "possible" if f['order_english'] else "strong"
            evidence = [ioc_line, chi_line + f" The letters themselves are {lang}, only their order is changed.",
                        adjacency_line + (f" Adjacent pairs look like {lang}, so the order is only partly changed "
                                          "(rail fence, route, or short blocks)." if f['order_english'] else
                                          " Adjacent letters are as independent as shuffled text.")]
            pathways.append(Pathway(
                f"Transposition only (letters {lang}, order scrambled)", strength, evidence,
                [("rail_fence", "Rail Fence: every rail count"), ("Scytale", "Scytale: every grid width"),
                 ("permutation_solver", f"Column-Order Solver: brute force to width 9, annealing above; try {width_hint}"),
                 ("permutation_solver", "Column-Order Solver: annealing for wider keys"),
                 ("columnar_transposition", "Keyed & Double Columnar: keyword dictionary and double columnar")],
                [AttackPlan("Columnar transposition (widths 2-8 were tried exhaustively)", ("trans",), 500_000, 1,
                            widths=list(range(9, 16)), modes=list(TRANSPOSITION_MODES))]))
        else:
            # Adjacency decides between the two; when it is in neither range
            # alone, both are listed as "possible", the nearer one first.
            ordered_only = f['order_english'] and not f['order_scrambled']
            scrambled_only = f['order_scrambled'] and not f['order_english']
            unclear_note = (" The value is not clearly in one range (at this length the ranges overlap or leave a gap); "
                            f"it is nearer to {f'{lang} in order' if f['order_leans_english'] else f'shuffled {lang}'}.")
            substitution = Pathway(
                "Simple substitution (monoalphabetic)", "strong" if ordered_only else "possible",
                [ioc_line, chi_line + f" The letters are not {lang} letters, but their frequencies have "
                 f"{lang}'s shape.", adjacency_line + (f" Adjacent pairs still have {lang} structure, so "
                                                     "no transposition." if ordered_only else unclear_note)],
                [("caesar", "Caesar, every shift"), ("affine", "Affine, every key"),
                 ("simulated_annealing", "Substitution Solver (the general attack)")]
                + ([("pattern_isomorphism", "Word Pattern Attack: the word boundaries look preserved")] if p.prepared.word_lengths else []),
                [AttackPlan("Simple substitution", ("sub",), 600_000, 6)])
            combined = Pathway(
                "Substitution + transposition", "strong" if scrambled_only else "possible",
                [ioc_line, chi_line, adjacency_line + (" Adjacent letters are as independent as shuffled text: "
                                                       "a transposition is present." if scrambled_only else unclear_note)]
                + ([f"At {n} letters this is hard: the Two-Layer Solver was measured on 300-600 letters."] if n < 250 else []),
                [("two_layer", f"Two-Layer Solver, combination 1; try {width_hint}")],
                [AttackPlan("Substitution + transposition, joint annealing", ("sub", "trans"), 1_500_000, 2,
                            widths=widths[:6])])
            if ordered_only:
                pathways.append(substitution)
            elif scrambled_only:
                pathways.append(combined)
            else:
                pathways += [substitution, combined] if f['order_leans_english'] else [combined, substitution]
        if not f['ioc_borderline']:
            ruled_out.append(("Periodic, autokey and running-key ciphers",
                              f"they flatten letter frequencies, and the IoC is {lang}-like."))
    if not f['counts_kept'] or f['ioc_borderline']:
        # ---------------- flattened frequencies
        periods = p.period_candidates
        if periods:
            period = periods[0]
            pathways.append(Pathway(
                f"Periodic polyalphabetic, key length {period}", "strong",
                [ioc_line, _period_evidence(p, period, lang)]
                + ([f"Kasiski: distances between repeats share the factors "
                    f"{', '.join(f'{k} ({v}x)' for k, v in p.kasiski[:4])}."] if p.kasiski else []),
                [("vigenere_auto_solver", f"Vigenere Auto-Solver (key length {period})"),
                 ("vigenere", f"Vigenere Workbench: anneal key length {period}, or a keyed alphabet such as KRYPTOS"),
                 ("beaufort", "Beaufort"), ("porta", "Porta"), ("Gronsfeld", "Gronsfeld, if the key shifts are all 0-9"),
                 ("keyword_periodic", f"Quagmire I-III: every dictionary word as the alphabet keyword, period {period}"),
                 ("two_layer", f"Two-Layer Solver combination 4 or 5 if the alphabets are mixed (Quagmire), period {period}")],
                [AttackPlan("Vigenere key (straight alphabet), annealing", ("periodic",), 300_000, 2, periods=[period]),
                 AttackPlan("Beaufort key (straight alphabet), annealing", ("periodic",), 300_000, 2, periods=[period],
                            variant="beaufort"),
                 AttackPlan("Mixed alphabet + periodic key (Quagmire-like: substitution, then Vigenere)",
                            ("sub", "periodic"), 600_000, 4, periods=[period]),
                 AttackPlan("Transposition, then Vigenere", ("trans", "periodic"), 600_000, 2,
                            widths=widths[:6], periods=[period])]))
        else:
            ruled_out.append((f"Periodic key of length 2-{len(p.periods)} on its own",
                              f"no period gives columns that are both above chance and {lang}-like."))
        friedman = s['friedman']
        aperiodic = [ioc_line + " Letter frequencies are flattened, as by a polyalphabetic key.",
                     "Friedman estimate of the key length: "
                     + (f"{friedman:.1f}" if friedman else "unbounded (IoC at or below random)")
                     + " (a rough guide for short texts)."]
        pathways.append(Pathway(
            "Aperiodic or long key (autokey, running key, Gromark, long Vigenere)",
            "possible" if not periods and not f['ioc_borderline'] else "long shot", aperiodic,
            [("autoclave", "Autoclave: recover the primer of a plaintext or ciphertext autokey (no word list; tried above)"), ("running_key", "Running key: crib-drag a probable word"),
             ("gromark_solver", "Gromark Solver: every primer screened, then the mixed alphabet"), ("crib_drag", "Crib dragging, if you can guess a word"),
             ("vigenere", f"Vigenere with a key longer than {len(p.periods)} (annealing)")]))
        pathways.append(Pathway(
            "Periodic key combined with a transposition",
            "long shot" if periods or f['ioc_borderline'] else "possible",
            ["A transposition applied AFTER a periodic key moves letters out of their key columns, so no period "
             "shows, while the IoC stays low."],
            [("two_layer", "Two-Layer Solver, combination 3 (Vigenere-family, then transposition)")],
            [AttackPlan("Vigenere, then transposition, joint annealing", ("periodic", "trans"), 1_500_000, 2,
                        widths=widths[:3], periods=periods[:1] or [5, 7])]))

    # ---------------- structure: digraphic and fractionating ciphers (rules
    # about the letters themselves: only for the text's own letters, not for
    # regrouped symbols relabelled in order of appearance)
    if p.prepared.kind == "letters":
        even = n % 2 == 0
        if s['distinct'] <= 25 and even and s['aligned_doubles'] == 0:
            pathways.append(Pathway(
                "Digraphic 5x5 square (Playfair, Two-/Four-square)", "possible",
                [f"{s['distinct']} distinct letters (missing: {s['missing']}), even length, and no letter pair at "
                 f"positions 1-2, 3-4, ... is a doubled letter, which a Playfair never outputs."
                 + (" J missing is typical of a 5x5 square." if "J" in s['missing'] else "")],
                [("playfair", "Playfair: mode A anneals the square (no key needed)"), ("four_square", "Four-Square: annealing"),
                 ("two_square", "Two-Square: annealing, horizontal and vertical (about 300 letters or more)")],
                [AttackPlan("Playfair square, annealing (several runs in parallel)", ("playfair",), 1_000_000, 8)]))
        else:
            reasons = []
            if s['distinct'] > 25:
                reasons.append("all 26 letters occur (a 5x5 square has 25)")
            if not even:
                reasons.append(f"odd length {n} (digraphs need pairs)")
            if s['aligned_doubles']:
                reasons.append(f"{s['aligned_doubles']} doubled letter pair(s) at positions 1-2, 3-4, ... (Playfair never outputs one)")
            ruled_out.append(("Playfair applied directly", "; ".join(reasons) + "."))
            # The two letters of a pair come from different squares, which shows as period 2
            # (in 29 of 60 planted Two-Square texts of 300 letters; 27 showed no period).
            if (s['distinct'] <= 25 and even and (not f['counts_kept'] or f['ioc_borderline'])
                    and (not p.period_candidates or 2 in p.period_candidates)):
                pathways.append(Pathway(
                    "Digraphic with two squares (Four-Square, Two-Square)", "possible",
                    [f"{s['distinct']} distinct letters (missing: {s['missing']}) and even length. The "
                     f"{s['aligned_doubles']} doubled pair(s) at positions 1-2, 3-4, ... rule out Playfair but not "
                     f"these: about 3-4% of their pairs are doubled."],
                    [("four_square", "Four-Square: annealing"),
                     ("two_square", "Two-Square: annealing, horizontal and vertical (about 300 letters or more)")]))
        if s['distinct'] <= 25 and not f['counts_kept']:
            pathways.append(Pathway(
                "Bifid (Polybius fractionation)", "long shot",
                [f"{s['distinct']} distinct letters fit a 5x5 square, and fractionation flattens frequencies."],
                [("fractionation_solver", "Bifid / Trifid Solver: anneal the square for each period")]))
        low, high = FRACTIONATED_MORSE_IOC
        if (n >= 120 and s['distinct'] >= 24 and low <= s['ioc'] <= high and not f['letters_english']
                and not p.period_candidates):
            pathways.append(Pathway(
                "Fractionated Morse", "long shot",
                [f"{s['distinct']} distinct letters and an IoC of {s['ioc']:.4f}: planted Fractionated Morse texts of "
                 f"100-500 letters gave {low:.3f}-{high:.3f} (2nd-98th percentile), a range other ciphers share."],
                [("morse_ciphers", "Morse Ciphers: anneal the 26-letter key")]))
        hill_sizes = [m for m in (2, 3, 4) if n % m == 0]
        if hill_sizes and not f['counts_kept']:
            pathways.append(Pathway(
                "Hill cipher", "long shot",
                [f"The length {n} is a multiple of {', '.join(map(str, hill_sizes))}, the block sizes a Hill matrix of "
                 f"that size needs."],
                [("hill", "Hill: ciphertext-only 2x2/3x3 attack, or known plaintext")]))
        elif not hill_sizes:
            ruled_out.append(("Hill cipher with 2x2, 3x3 or 4x4 blocks", f"the length {n} is not a multiple of 2, 3 or 4."))

    pathways.sort(key=lambda pathway: STRENGTH_ORDER[pathway.strength])
    return pathways, ruled_out


def _digit_pathways(p: Profile) -> list:
    """The ciphers written in digits: Nihilist sums, checkerboards, Morbit, Pollux."""
    pathways = []
    numbers, periods = nihilist_periods(p.prepared.tokens.raw)
    if periods:
        pathways.append(Pathway(
            f"Nihilist substitution, key length {periods[0]}", "strong",
            [f"All {len(numbers)} numbers are sums of two coordinates of a 5x5 square (22-110, or 00-10 for "
             f"100-110), and with key length {periods[0]} one key coordinate fits every number of each key place"
             + (f" (also with {', '.join(map(str, periods[1:6]))})" if periods[1:] else "")
             + ". None of 200 random texts of such sums passed at any length from 30 to 200 numbers."],
            [("nihilist", "Nihilist Substitution: finds the key and the square")]))
    digits = digit_text(p.prepared)
    if digits and not periods:
        # An odd count, or groups of three or more, cannot be cut into two-digit numbers as written.
        strength = "strong" if len(digits) % 2 or re.search(r"\s", p.prepared.tokens.raw.strip()) else "possible"
        pathways.append(Pathway(
            "Letters as one digit or two (straddling checkerboard, Monome-Dinome)", strength,
            [f"{len(digits)} digits in a row or in equal groups. In these ciphers a letter takes one or two digits, "
             f"so the numbers the groups form mean nothing."],
            [("checkerboard", "Straddling Checkerboard: ranks the row digits, then solves the board")]))
        pathways.append(Pathway(
            "Morse code in digits (Morbit, Pollux)", "possible",
            ["There is no 0, as in Morbit (digits 1-9)." if "0" not in digits else
             "There is a 0, which Pollux uses and Morbit does not."]
            + ["Every key of both was tried in the instant attacks: from 20 plaintext letters on, 319 of 320 "
               "planted texts were solved that way."] * (len(digits) <= MAX_MORSE_DIGITS),
            [("morse_ciphers", "Morse Ciphers: every key of Morbit and Pollux")]))
    return pathways


def _symbol_pathways(p: Profile):
    """Pathways for a symbol reading: from the statistics a substitution does
    not change (IoC, adjacent pairs, periodicity) for at most 26 symbols, from
    the symbol count above that. Tools listed are ones that read symbols, or
    take the relabelled letters the analyzer shows."""
    s, r, f, n = p.stats, p.refs, p.flags, p.length
    lang = language_name(r['language'])
    k = p.prepared.alphabet_size
    pathways, ruled_out = _digit_pathways(p), []
    relabelled = "Two-Layer Solver, on the relabelled letters (the analyzer shows them when it opens a tool)"

    if k > 26:
        english_ioc = r['english_ioc']
        pathways.append(Pathway(
            "Homophonic substitution (several symbols per letter), or a code", "strong",
            [f"{k} distinct symbols, more than the 26 letters: a substitution of the letters must give some "
             f"letters several symbols (homophonic), or the symbols are code groups.",
             f"IoC over the symbols {s['ioc']:.4f}; uniformly random symbols give 1/{k} = {1 / k:.4f} on average, "
             f"{n}-letter {lang} {english_ioc.quantile(LOW_Q):.4f}-{english_ioc.quantile(HIGH_Q):.4f} (2nd-98th "
             f"percentile). A simple substitution keeps the plaintext's IoC; a homophonic key lowers it towards "
             f"1/K, the more so the more evenly the symbols of one letter are used."],
            [("simulated_annealing", "Substitution Solver: homophonic key (reads the symbols directly)")]))
        ruled_out.append(("Ciphers whose output is the 26 letters (simple substitution of the letters, "
                          "transposition, Vigenere family, Playfair, Hill)", f"the text has {k} distinct symbols."))
    elif f['few_symbols']:
        fewest = r['english_distinct'].quantile(LOW_Q)
        pathways.append(Pathway(
            "Groups of symbols stand for letters (fractionation), or a code", "strong",
            [f"{k} distinct symbols, while 98% of {n}-letter {lang} passages use {fewest:.0f} or more distinct "
             f"letters: one symbol per letter is unlikely to have written this text. Polybius-type ciphers "
             f"(Polybius square, ADFGX, Baconian) write each letter as a group of symbols."],
            [("polybius", "Polybius Square: coordinates back to letters")]))
        ruled_out.append(("Simple substitution with one symbol per letter",
                          f"{k} distinct symbols; 98% of {n}-letter {lang} passages use {fewest:.0f} or more "
                          f"distinct letters."))
    else:
        ioc_line = _ioc_line(p, lang)
        adjacency_line = _adjacency_line(p, lang)
        widths = divisors(n) or list(range(2, 13))
        if f['counts_kept']:
            ordered_only = f['order_english'] and not f['order_scrambled']
            scrambled_only = f['order_scrambled'] and not f['order_english']
            unclear_note = (" The value is not clearly in one range (at this length the ranges overlap or leave a gap); "
                            f"it is nearer to {f'{lang} in order' if f['order_leans_english'] else f'shuffled {lang}'}.")
            substitution = Pathway(
                "Simple substitution: each symbol stands for one letter", "strong" if ordered_only else "possible",
                [ioc_line, adjacency_line + (f" Adjacent pairs still have {lang} structure, so no transposition."
                                             if ordered_only else unclear_note)],
                [("simulated_annealing", "Substitution Solver: reads the symbols directly (simple key)")],
                [AttackPlan("Simple substitution", ("sub",), 600_000, 6)])
            combined = Pathway(
                "Substitution + transposition", "strong" if scrambled_only else "possible",
                [ioc_line, adjacency_line + (" Adjacent symbols are as independent as shuffled text: "
                                             "a transposition is present." if scrambled_only else unclear_note)]
                + ([f"At {n} symbols this is hard: the Two-Layer Solver was measured on 300-600 letters."]
                   if n < 250 else []),
                [("two_layer", f"{relabelled}, combination 1")],
                [AttackPlan("Substitution + transposition, joint annealing", ("sub", "trans"), 1_500_000, 2,
                            widths=widths[:6])])
            if ordered_only:
                pathways.append(substitution)
            elif scrambled_only:
                pathways.append(combined)
            else:
                pathways += [substitution, combined] if f['order_leans_english'] else [combined, substitution]
            if not f['ioc_borderline']:
                ruled_out.append(("Periodic, autokey and running-key ciphers",
                                  f"they flatten frequencies, and the IoC is {lang}-like."))
        if not f['counts_kept'] or f['ioc_borderline']:
            periods = p.period_candidates
            if periods:
                period = periods[0]
                pathways.append(Pathway(
                    f"Periodic key, then the symbols stand for letters (key length {period})", "strong",
                    [ioc_line, _period_evidence(p, period, lang)],
                    [("two_layer", f"{relabelled}, combination 5 (Vigenere-family, then substitution), "
                                   f"period {period}")],
                    [AttackPlan("Vigenere key, then the symbols as a substitution", ("periodic", "sub"),
                                1_500_000, 2, periods=[period]),
                     AttackPlan("Beaufort key, then the symbols as a substitution", ("periodic", "sub"),
                                1_500_000, 2, periods=[period], variant="beaufort")]))
            else:
                ruled_out.append((f"Periodic key of length 2-{len(p.periods)} on its own",
                                  f"no period gives columns that are both above chance and {lang}-like."))
            pathways.append(Pathway(
                "Homophonic substitution, or a polyalphabetic key on the symbols",
                "long shot" if periods else "possible",
                [ioc_line + " Symbol frequencies are flattened: a homophonic key (several symbols for a frequent "
                 "letter) or a polyalphabetic key does that."],
                [("simulated_annealing", "Substitution Solver: homophonic key")]))

    if p.numbers is not None:
        small = sum(1 for v in p.numbers if v <= 30)
        pathways.append(Pathway(
            "Numbers stand for letters (alphabet positions, possibly shifted)",
            "strong" if k <= 26 and f.get('counts_kept') and not f.get('few_symbols') else "possible",
            [f"The text reads as {len(p.numbers)} numbers, {100 * small / len(p.numbers):.0f}% of them 30 or less: "
             f"alphabet positions (A = 1 ... Z = 26, or A = 0) give such numbers, possibly shifted. Every offset "
             f"is tried in the instant attacks."],
            [("caesar", "Caesar: the numbers as alphabet positions, every shift"),
             ("simulated_annealing", "Substitution Solver: each number as one symbol, for numbers in any order")]))

    pathways.sort(key=lambda pathway: STRENGTH_ORDER[pathway.strength])
    return pathways, ruled_out
