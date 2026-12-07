"""Word pattern isomorphism: for a simple substitution that kept its word
boundaries, match each cipher word's letter pattern (ATTACK = 0-1-1-0-2-3)
against a dictionary, then search for ONE letter mapping that turns every word
into a dictionary word at the same time (beam search, most constrained words
first, one-to-one letters). Candidate words are ranked by how English they
look on 3-grams, since the word list has no frequencies and includes many rare
words. The pattern matching, the word scores and the beam search run in C
(native/screens_pattern.c); the annealer runs come from the C layered engine
(two_layer.solve_job).

The cipher symbols can be letters, digits, signs or whole numbers (read by
symbols.tokenize); whitespace separates the words. The C search and the
annealer work on 26 cipher letters, so a text of at most 26 distinct symbols
is given to them with the k-th symbol of its alphabet written as the k-th
letter A-Z (a text of plain letters keeps its own letters), and the solution
is shown per symbol. More than 26 symbols cannot be a one-to-one key: that is
a homophonic substitution (tool 13).

The word list is the session language's (Dictionaries/<language>.txt; English
when a language has none); see _load_dictionary for its short words and word
scores. The annealer runs and the n-gram ranking use the session language's model.
"""
import os
import re
from dataclasses import replace
from functools import lru_cache

import symbols as sy
from ngram_scoring import ENGLISH_WORDS, current_language, default_ngram_path, text_to_codes, word_list_path
from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner

dictionary_path = None  # None: the session language's list (ngram_scoring.word_list_path); a path overrides it
# Words shorter than 3 letters have no 3-gram score: these score 120, others 60.
SHORT_COMMON = ("A", "I", "AN", "AS", "AT", "BE", "BY", "DO", "GO", "HE", "IF", "IN", "IS", "IT",
                "ME", "MY", "NO", "OF", "ON", "OR", "SO", "TO", "UP", "US", "WE")
MAX_SYMBOLS = 26            # one-to-one key: at most one cipher symbol per letter
_SPACE = re.compile(r"\s")  # the characters str.split() splits on
_WIDE_GAP = re.compile(r"\s\s|[\n\r]|[^\s.,;:]")  # a word break between numbers written apart


def get_word_pattern(word):
    """Converts a word to a pattern string (e.g., 'ATTACK' -> '0-1-1-0-2-3')"""
    pattern, char_map, next_num = [], {}, 0
    for char in word:
        if char not in char_map:
            char_map[char] = str(next_num)
            next_num += 1
        pattern.append(char_map[char])
    return "-".join(pattern)


def has_word_list(language=None):
    """True when the language (default: the session's) has its own word list."""
    language = language or current_language()
    return language == "english" or word_list_path(None, language) != ENGLISH_WORDS


def load_dictionary(language=None):
    """The word list of the session language (or ``language``) as a
    native.screens.PatternDictionary (cached per language): see _load_dictionary."""
    return _load_dictionary(language or current_language(), str(word_list_path(dictionary_path, language)))


@lru_cache(maxsize=2)
def _load_dictionary(language, path):
    """A-Z words only (entries with other characters are left out), each word
    once. English list: 'A' and 'I' the only one-letter words, every word
    scored on English 3-grams with SHORT_COMMON (as before). Another
    language's list (Dictionaries/<language>.txt, most frequent words first):
    its one-letter words and common short words are the most frequent ones of
    the list, and words are scored on the language's 5-gram model."""
    import native
    from native.screens import PatternDictionary
    from ngram_scoring import available_language_models, load_ngram_scores, resolve_ngram_path
    native.require()
    try:
        with open(path, 'r', encoding='utf-8') as f:
            listed = [w for w in (line.strip().upper() for line in f) if w.isascii() and w.isalpha()]
    except FileNotFoundError:
        print(f"{RED}Dictionary not found at {path}{RESET}")
        listed = []
    model = available_language_models().get(language)
    if path == str(ENGLISH_WORDS) or model is None:
        singles, short, scores, size = ("A", "I"), SHORT_COMMON, load_ngram_scores(resolve_ngram_path(3)).scores, 3
    else:
        singles = tuple(w for w in listed[:300] if len(w) == 1)
        short = tuple(dict.fromkeys(w for w in listed[:2000] if len(w) <= 4))[:80]
        ngram = load_ngram_scores(model)
        scores, size = ngram.scores, ngram.size
    words = dict.fromkeys(w for w in listed if len(w) > 1 or w in singles)
    return PatternDictionary(list(words), scores, size, short)


def candidates_for(word, limit=400):
    """(number of dictionary words with the pattern of ``word``, the most
    English-looking ``limit`` of them, best first)."""
    return load_dictionary().matches(word, limit)


def solve(cipher_words, beam=300, per_word=400):
    """Best joint letter mappings, best first: list of (score, mapping dict).
    Cipher words are A-Z (case is ignored); the search runs in C."""
    words = [w.upper() for w in cipher_words if w]
    return load_dictionary().solve(list(dict.fromkeys(words)), beam, per_word)


def decode(text, mapping):
    return "".join(mapping.get(ch, "?") if "A" <= ch <= "Z" else ch for ch in text.upper())


def dictionary_words(language=None):
    """The words of the session language's (or ``language``'s) list, as a set."""
    return _dictionary_words(language or current_language())


@lru_cache(maxsize=2)
def _dictionary_words(language):
    return frozenset(load_dictionary(language).words)


def word_share(decoded_words):
    """Share of letters that sit in decoded words found in the dictionary."""
    words = dictionary_words()
    total = sum(len(w) for w in decoded_words) or 1
    return sum(len(w) for w in decoded_words if w in words) / total


def anneal_candidates(cipher_words, runs=4, steps=400_000):
    """Mappings from the substitution annealer (ignores word boundaries; robust
    on short texts) on the session language's n-gram model, run in parallel.
    Cipher words are A-Z. Returns a list of cipher->plain dicts."""
    import random
    from concurrent.futures import ProcessPoolExecutor

    import compute
    from two_layer import solve_job
    joined = "".join(cipher_words).upper()
    cipher, ngram_path = text_to_codes(joined), str(default_ngram_path())
    jobs = [{'cipher': cipher, 'encryption': [("sub", None)], 'iterations': steps, 'ngram_path': ngram_path,
             'entropy_weight': 0.5, 'seed': random.randrange(2 ** 32), 'label': 'substitution'} for _ in range(runs)]
    with ProcessPoolExecutor(max_workers=compute.workers(runs)) as pool:
        results = list(pool.map(solve_job, jobs))
    return [dict(zip(joined, result['plaintext'])) for result in results]


def best_solutions(cipher_words, use_annealing=True):
    """Joint word-pattern mappings plus annealer mappings, best first: list of
    (share, text, mapping), share = the share of letters in dictionary words.
    Session language English: ranked by that share, then by n-gram fitness.
    Another language: the word list is English, so the ranking is by the
    n-gram fitness of the session language's model alone."""
    import cipher_profile as cp
    mappings = [mapping for _, mapping in solve(cipher_words)[:20]]
    if use_annealing:
        mappings += anneal_candidates(cipher_words)
    fitness = cp.fitness_function(str(default_ngram_path()))
    ranked, seen = [], set()
    for mapping in mappings:
        decoded = [decode(w, mapping) for w in cipher_words]
        text = " ".join(decoded)
        if text in seen:
            continue
        seen.add(text)
        ranked.append((word_share(decoded), fitness(text_to_codes(text)), text, mapping))
    if has_word_list():
        ranked.sort(key=lambda entry: (-entry[0], -entry[1]))
    else:
        ranked.sort(key=lambda entry: -entry[1])
    return [(share, text, mapping) for share, _, text, mapping in ranked]


# ------------------------------------------------------------------ cipher symbols

def read_words(text, digits="auto", case_sensitive=False, letters_only=False, keep_accents=False, ignore=""):
    """The ciphertext as cipher symbols (symbols.tokenize, with the reading
    options of symbols.READING_DEFAULTS) with a word break wherever whitespace
    separates two symbols. As the tool always read words, other separators
    inside a word (an apostrophe, a hyphen, a period between numbers) are
    dropped without splitting it. When every symbol stands alone (numbers
    written apart), only wide gaps break words: two spaces, a line break, or a
    separator other than . , ; : (for example ' / '). Returns symbols.Tokens;
    ValueError for more than 256 distinct symbols."""
    tokens = sy.tokenize(text, digits=digits, case_sensitive=case_sensitive, keep_accents=keep_accents,
                         ignore=ignore, letters_only=letters_only)
    raw, spans = tokens.raw, tokens.spans
    starts = tuple(i for i in range(len(spans)) if i == 0 or _SPACE.search(raw, spans[i - 1][1], spans[i][0]))
    if not tokens.is_letters() and len(spans) > 2 and len(starts) == len(spans):
        wide = tuple(i for i in range(len(spans)) if i == 0 or _WIDE_GAP.search(raw, spans[i - 1][1], spans[i][0]))
        if 1 < len(wide) < len(spans):
            starts = wide
    return replace(tokens, word_starts=starts)


def cipher_words(tokens):
    """(words, symbol_of): the words of ``tokens`` written in A-Z for the C
    search and the annealer, and {letter: the cipher symbol it stands for}. A
    text of A-Z letters keeps its own letters; any other text of at most 26
    distinct symbols is written with the k-th symbol of tokens.alphabet as the
    k-th letter. ValueError for more than 26 symbols."""
    if tokens.is_letters():
        letters = "".join(tokens.alphabet)
    elif tokens.size <= MAX_SYMBOLS:
        letters = sy.ALPHABET[:tokens.size]
    else:
        raise ValueError(f"{tokens.size} distinct symbols: a one-to-one key has at most {MAX_SYMBOLS}")
    table = bytes.maketrans(bytes(range(tokens.size)), letters.encode("ascii"))
    return [word.translate(table).decode("ascii") for word in tokens.words()], dict(zip(letters, tokens.alphabet))


def symbol_key(mapping, symbol_of):
    """{cipher symbol: plaintext letter} of a mapping found on cipher_words()."""
    return {symbol_of[letter]: plain for letter, plain in mapping.items()}


def lay_over(tokens, key):
    """The plaintext in the ciphertext's own layout: every symbol replaced by
    its letter in ``key`` ('?' where nothing fixed it)."""
    return tokens.lay_over("".join(key.get(symbol, "?") for symbol in tokens.symbols))


def format_key(alphabet, key):
    """Every cipher symbol of ``alphabet`` above its plaintext letter in ``key``
    ('?' = nothing fixed it); symbols longer than one character are spaced."""
    width = max(map(len, alphabet), default=1)
    gap = "" if width == 1 else " "
    cipher = gap.join(symbol.rjust(width) for symbol in alphabet)
    plain = gap.join(key.get(symbol, "?").rjust(width) for symbol in alphabet)
    return f"  {GREY}Cipher {cipher}{RESET}\n  {GREY}Plain  {RESET}{YELLOW}{plain}{RESET}"


def choose_reading(text):
    """Tokens of the ciphertext (read_words): a text of plain letters is read
    as before, with no question; any other reading is shown and can be changed
    (symbols.choose_reading). Past 256 distinct symbols the first reading falls
    back to one symbol per digit, then to letters only."""
    return sy.choose_reading(lambda **options: read_words(text, **options),
                             fallbacks=({"digits": "chars"}, {"letters_only": True}))[1]


def run():
    banner("Word Pattern Isomorphism", "Substitution with word boundaries: match word shapes, then solve all words jointly")

    tokens = choose_reading(input(f"{GREY}Enter ciphertext (MUST contain spaces): {RESET}"))
    if len(tokens.words()) < 2:
        print(f"{RED}Need a ciphertext with word spaces (at least two words).{RESET}")
        return
    if not tokens.is_letters() and len(tokens.words()) == len(tokens):
        print(f"{RED}Every symbol stands alone (numbers written apart), so there are no word shapes to match. "
              f"Separate the words with ' / ', two spaces or line breaks, or use 11 Caesar (numbers mode) "
              f"or 13 Substitution Solver.{RESET}")
        return
    if tokens.size > MAX_SYMBOLS:
        print(f"{RED}{tokens.size} distinct symbols, more than the 26 letters: the key must be homophonic "
              f"(several symbols per letter), and word patterns need one symbol per letter. "
              f"Use 13 Substitution Solver (homophonic key).{RESET}")
        return
    words, symbol_of = cipher_words(tokens)
    letters = tokens.is_letters()
    language = current_language().capitalize()
    if not has_word_list():
        print(f"{YELLOW}Session language: {language}. It has no word list, so the pattern matches and the "
              f"dictionary-word share use the English list; the annealer runs and the ranking use the "
              f"{language} n-gram model.{RESET}")

    import native
    native.require()
    print(f"\n{YELLOW}Loading the dictionary...{RESET}")
    load_dictionary()

    joiner = "" if all(len(symbol) == 1 for symbol in tokens.alphabet) else "."
    print(f"\n{BOLD}Pattern matches, longest words first{RESET} {GREY}(most English-looking first){RESET}")
    for word in sorted(dict.fromkeys(words), key=len, reverse=True)[:6]:
        total, matches = candidates_for(word, 10)
        print(f"  {GREEN}{joiner.join(symbol_of[letter] for letter in word)}{RESET} ({get_word_pattern(word)}): "
              + (f"{YELLOW}{', '.join(matches)}{RESET}{GREY}{f' ... ({total} in all)' if total > 10 else ''}{RESET}"
                 if matches else f"{RED}no dictionary word has this pattern (a name?){RESET}"))

    print(f"\n{GREY}Solving: joint word-pattern search, plus 4 runs of the substitution annealer "
          f"(about 10-30 s)...{RESET}")
    solutions = best_solutions(words)
    if not solutions:
        print(f"{RED}No consistent mapping found.{RESET}")
        return
    ranking = ("ranked by the share of letters in dictionary words" if has_word_list() else
               f"ranked by {language} n-gram fitness; the share is of letters in English dictionary words")
    print(f"\n{BOLD}Best solutions{RESET} {GREY}({ranking}; "
          f"'?' = a {'letter' if letters else 'symbol'} nothing fixed){RESET}")
    for rank, (share, text, mapping) in enumerate(solutions[:3], start=1):
        shown = text if letters else lay_over(tokens, symbol_key(mapping, symbol_of))
        print(f"  {rank}. {share:4.0%} dictionary words  {CYAN}{shown}{RESET}")
    best = solutions[0][2]
    print("\n" + (format_key(sy.ALPHABET, best) if letters else
                  format_key(tokens.alphabet, symbol_key(best, symbol_of))))
    print(f"\n{GREY}Partial or odd words? Remove proper names from the text and run again, or try "
          f"13 Substitution Solver (it scores the text without the word breaks).{RESET}")


if __name__ == "__main__":
    run()
