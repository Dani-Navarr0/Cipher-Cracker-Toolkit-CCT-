"""Ciphertexts written with any symbols: letters, digits, signs such as '+',
or whole numbers.

``tokenize`` splits a text into cipher symbols and gives each distinct symbol
a code (in the fixed order below), so that the C engines can
work on texts such as ``N — 1rc 175t6e 4 p 87f5c`` (digits and letters in one
cipher alphabet) or ``4. 7. 24. 11.`` (numbers standing for letters).

What counts as a symbol: letters (case is ignored and accents are removed
unless asked otherwise), digits, and signs (Unicode symbol characters such
as + = < > ^ $). Spaces and punctuation (. , ; : ! ? ' " - — ( ) ...) only
separate symbols; a gap between two symbols is a word break.

How digits are read (``digits``):
  "chars"   every digit is one symbol (``175`` = 1, 7, 5);
  "numbers" a run of digits is one symbol (``175`` = 175);
  "pairs"   a run of digits is read in pairs (``0512`` = 05, 12);
  "auto"    numbers when the numbers look like letter positions written
            apart (at least 90% of the 1-3 digit numbers are 30 or less and
            at most half of all numbers touch a letter: ``16t6.4.16``,
            ``4. 7. 24. 11.``); otherwise chars when a digit touches a letter
            (``175t6e``), pairs for one long even run of digits, chars for
            long runs (6 digits or more) or when every number has the same
            length of 3 or more (transmission groups), and numbers otherwise
            (code numbers such as ``4513 38101``).
A text of plain A-Z letters gives the same symbols as before (one per letter).

Symbol codes follow one fixed order: letters A-Z (then other letters), then
numbers by value, then signs. For a letter text the codes therefore keep the
order of text_to_codes, so fitness values equal the A-Z tools' to the last bit.
"""
import re
import unicodedata
from dataclasses import dataclass, field

DIGIT_MODES = ("auto", "chars", "numbers", "pairs")
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DIGIT_RUN = re.compile(r"\d+")
_LETTER_TOUCHES_DIGIT = re.compile(r"[^\W\d_]\d|\d[^\W\d_]")
_ANY_LETTER = re.compile(r"[^\W\d_]")


def _is_symbol_char(ch: str) -> bool:
    """Letters, digits and signs are cipher symbols; punctuation, spaces and
    control characters only separate them."""
    category = unicodedata.category(ch)
    return category[0] in "LNS"


def _fold(ch: str, case_sensitive: bool, keep_accents: bool) -> str:
    if not keep_accents:
        base = unicodedata.normalize("NFKD", ch)
        stripped = "".join(c for c in base if not unicodedata.combining(c))
        ch = stripped or ch
    return ch if case_sensitive else ch.upper()


def symbol_order(symbol: str):
    """Sort key of the fixed symbol order: letters A-Z (then other letters),
    numbers by value, then signs."""
    if symbol.isdecimal():
        return (1, int(symbol), symbol)
    if symbol.isalpha():
        return (0, 0 if "A" <= symbol <= "Z" else 1, symbol)
    return (2, 0, symbol)


def detect_digit_mode(text: str) -> str:
    """How ``auto`` reads digits in ``text`` (see the module docstring)."""
    matches = list(_DIGIT_RUN.finditer(text))
    runs = [m.group() for m in matches]
    if not runs:
        return "chars"
    short = [run for run in runs if len(run) <= 3]
    touching = sum(1 for m in matches if (m.start() > 0 and text[m.start() - 1].isalpha())
                   or (m.end() < len(text) and text[m.end()].isalpha()))
    if (len(short) >= 3 and sum(int(run) <= 30 for run in short) >= 0.9 * len(short)
            and touching <= 0.5 * len(runs)):
        return "numbers"
    if _LETTER_TOUCHES_DIGIT.search(text):
        return "chars"
    # Zero-padded letter positions written together (A1Z26 as 01-26: '0805121215 2315181204'):
    # a letter-free text of even runs whose two-digit pairs are mostly 1-30.
    pairs = [run[i:i + 2] for run in runs for i in range(0, len(run), 2)]
    if (not _ANY_LETTER.search(text) and all(len(run) % 2 == 0 for run in runs) and len(pairs) >= 3
            and any(len(run) >= 4 for run in runs) and sum(1 <= int(p) <= 30 for p in pairs) >= 0.9 * len(pairs)):
        return "pairs"
    if len(runs) == 1:
        run = runs[0]
        if len(run) >= 4 and len(run) % 2 == 0:
            return "pairs"
        return "chars" if len(run) >= 6 else "numbers"
    lengths = sorted(len(run) for run in runs)
    if lengths[len(lengths) // 2] >= 6 or (len(set(lengths)) == 1 and lengths[0] >= 3 and len(runs) >= 3):
        return "chars"
    return "numbers"


@dataclass(frozen=True)
class Tokens:
    """A text split into cipher symbols."""
    raw: str
    symbols: tuple            # every symbol in reading order (strings)
    spans: tuple              # (start, end) of each symbol in ``raw``
    alphabet: tuple           # the distinct symbols, in symbol_order
    codes: bytes              # the alphabet index of each symbol
    digit_mode: str
    word_starts: tuple = field(default=())   # indices of the symbols that begin a word

    @property
    def size(self) -> int:
        return len(self.alphabet)

    def __len__(self) -> int:
        return len(self.symbols)

    def is_letters(self) -> bool:
        """True when every symbol is one A-Z letter (a classical letter ciphertext)."""
        return all(len(s) == 1 and "A" <= s <= "Z" for s in self.alphabet)

    def letter_codes(self) -> bytes:
        """The symbols as 0-25 codes in the order of their A-Z letters, for a
        letter ciphertext (is_letters); the identity a tool's A-Z code expects."""
        return bytes(ord(s) - 65 for s in self.symbols)

    def relabelled(self) -> str:
        """The text with every symbol replaced by a letter (the first symbol of
        the alphabet = A, the next = B, ...): only meaningful for at most 26
        symbols, and only for statistics that a substitution does not change."""
        if self.size > 26:
            raise ValueError(f"{self.size} symbols cannot be relabelled as 26 letters")
        return "".join(ALPHABET[c] for c in self.codes)

    def words(self) -> list:
        """The symbol codes split at the word breaks of the text."""
        bounds = list(self.word_starts) + [len(self.symbols)]
        return [self.codes[a:b] for a, b in zip(bounds, bounds[1:]) if b > a]

    def lay_over(self, letters: str) -> str:
        """The original text with every symbol replaced by the letter at its
        position in ``letters`` (one per symbol); everything else is kept."""
        if len(letters) != len(self.symbols):
            raise ValueError("need one letter per symbol")
        out, last = [], 0
        for (start, end), letter in zip(self.spans, letters):
            out.append(self.raw[last:start])
            out.append(letter)
            last = end
        out.append(self.raw[last:])
        return "".join(out)

    def describe(self) -> str:
        kinds = []
        if any(s.isalpha() for s in self.alphabet):
            kinds.append("letters")
        if any(s.isdecimal() for s in self.alphabet):
            kinds.append({"numbers": "numbers", "pairs": "digit pairs"}.get(self.digit_mode, "digits"))
        if any(not s.isalnum() for s in self.alphabet):
            kinds.append("signs")
        return f"{len(self.symbols)} symbols, {self.size} distinct ({', '.join(kinds) or 'none'})"


def tokenize(text: str, digits: str = "auto", case_sensitive: bool = False, keep_accents: bool = False,
             ignore: str = "", letters_only: bool = False) -> Tokens:
    """Split ``text`` into cipher symbols (see the module docstring).
    ``ignore``: extra characters to treat as separators (for example '+' when
    it is not part of the cipher). ``letters_only``: only the letters A-Z are
    symbols, after upper-casing the text (so the symbols are exactly the
    letters ngram_scoring.text_to_codes keeps); the layout is kept. Raises
    ValueError for more than 256 distinct symbols (the C engines' limit)."""
    if digits not in DIGIT_MODES:
        raise ValueError(f"digits must be one of {', '.join(DIGIT_MODES)}")
    if letters_only:
        text = text.upper()
        ignore = "".join(ch for ch in set(text) if not "A" <= ch <= "Z")
        digits, case_sensitive, keep_accents = "chars", True, True
    mode = detect_digit_mode(text) if digits == "auto" else digits
    symbols, spans, word_starts = [], [], []
    gap = True
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ignore or not _is_symbol_char(ch):
            gap = True
            i += 1
            continue
        if ch.isdecimal() and mode in ("numbers", "pairs"):
            j = i
            while j < n and text[j].isdecimal() and text[j] not in ignore:
                j += 1
            run = text[i:j]
            step = 2 if mode == "pairs" else len(run)
            for k in range(0, len(run), step):
                if gap:
                    word_starts.append(len(symbols))
                    gap = False
                symbols.append(run[k:k + step])
                spans.append((i + k, i + min(k + step, len(run))))
            if mode == "numbers":
                gap = True       # every number is its own word
            i = j
            continue
        if gap:
            word_starts.append(len(symbols))
            gap = False
        symbols.append(_fold(ch, case_sensitive, keep_accents))
        spans.append((i, i + 1))
        i += 1
    alphabet = sorted(set(symbols), key=symbol_order)
    if len(alphabet) > 256:
        raise ValueError(f"{len(alphabet)} distinct symbols: at most 256 are supported")
    index = {s: code for code, s in enumerate(alphabet)}
    return Tokens(raw=text, symbols=tuple(symbols), spans=tuple(spans), alphabet=tuple(alphabet),
                  codes=bytes(index[s] for s in symbols), digit_mode=mode, word_starts=tuple(word_starts))


def tokenize_many(texts, digits: str = "auto", case_sensitive: bool = False, keep_accents: bool = False,
                  ignore: str = "", letters_only: bool = False) -> list:
    """Tokenize several ciphertexts that share one key: one digit reading
    (detected on all of them together when ``auto``) and one alphabet, so a
    symbol has the same code in every text. Returns a list of Tokens."""
    texts = list(texts)
    mode = detect_digit_mode("\n".join(texts)) if digits == "auto" else digits
    parts = [tokenize(text, mode, case_sensitive, keep_accents, ignore, letters_only) for text in texts]
    alphabet = tuple(sorted({s for part in parts for s in part.alphabet}, key=symbol_order))
    if len(alphabet) > 256:
        raise ValueError(f"{len(alphabet)} distinct symbols: at most 256 are supported")
    index = {s: code for code, s in enumerate(alphabet)}
    return [Tokens(raw=p.raw, symbols=p.symbols, spans=p.spans, alphabet=alphabet,
                   codes=bytes(index[s] for s in p.symbols), digit_mode=mode, word_starts=p.word_starts)
            for p in parts]


def symbol_counts(tokens: Tokens) -> list:
    """(symbol, count) for every distinct symbol, most frequent first (ties in symbol order)."""
    counts = [0] * tokens.size
    for c in tokens.codes:
        counts[c] += 1
    order = sorted(range(tokens.size), key=lambda c: -counts[c])
    return [(tokens.alphabet[c], counts[c]) for c in order]


def index_of_coincidence(codes) -> float:
    """Index of coincidence of a sequence of symbol codes (any alphabet)."""
    n = len(codes)
    if n < 2:
        return 0.0
    counts = {}
    for c in codes:
        counts[c] = counts.get(c, 0) + 1
    return sum(k * (k - 1) for k in counts.values()) / (n * (n - 1))


# ------------------------------------------------------------------ the reading prompt (tools 13 and 14)

DIGIT_READINGS = {"chars": "one symbol per digit", "numbers": "each number is one symbol",
                  "pairs": "digits read in pairs"}
READING_DEFAULTS = {"digits": "auto", "case_sensitive": False, "keep_accents": False, "ignore": "",
                    "letters_only": False}


def choose_reading(read, fallbacks=()):
    """Show how a text was read and let the user change the reading.
    ``read(**options)`` returns Tokens (or a list of Tokens, one per text) for
    the options of READING_DEFAULTS. A plain A-Z text is returned at once,
    read as before, with nothing asked. ``fallbacks``: option changes tried in
    turn when a reading fails (more than 256 symbols). A changed option is kept
    only when the text can be read with it. Returns (options, tokens)."""
    from theme import GREY, RED, RESET, YELLOW
    options, tokens = None, None
    for change in ({},) + tuple(fallbacks):
        trial = {**READING_DEFAULTS, **change}
        try:
            options, tokens = trial, read(**trial)
            break
        except ValueError as error:
            print(f"{RED}{error}{RESET}")
    if tokens is None:
        raise ValueError("the text cannot be read as cipher symbols")
    parts = tokens if isinstance(tokens, list) else [tokens]
    accented = any(ch.isalpha() and not ch.isascii() for part in parts for ch in part.raw)
    if parts[0].is_letters() and not accented and not options["letters_only"]:
        return options, tokens
    keys = {"n": "numbers", "c": "chars", "p": "pairs"}
    while True:
        first = parts[0]
        print(f"\n{GREY}Read as {YELLOW}{sum(len(p) for p in parts)}{GREY} symbols in "
              f"{YELLOW}{sum(len(p.words()) for p in parts)}{GREY} words, {YELLOW}{first.size}{GREY} distinct: "
              f"{' '.join(first.alphabet[:40])}{' ...' if first.size > 40 else ''}{RESET}")
        if any(symbol.isdecimal() for symbol in first.alphabet):
            print(f"{GREY}Digits: {DIGIT_READINGS[first.digit_mode]}.{RESET}")
        if options["ignore"] and not options["letters_only"]:
            print(f"{GREY}Read as separators: {options['ignore']}{RESET}")
        choice = input(f"[Enter] keep  [N] numbers  [C] one per digit  [P] digit pairs  "
                       f"[K] case {'ignored' if options['case_sensitive'] else 'matters'}  "
                       f"[V] accents {'removed' if options['keep_accents'] else 'kept'}  [I] separators  "
                       f"[A] letters A-Z only (as before): ").strip().lower()
        if not choice:
            return options, tokens
        new = dict(options)
        if choice in keys:
            new.update(digits=keys[choice], letters_only=False)
        elif choice == "k":
            new["case_sensitive"] = not new["case_sensitive"]
        elif choice == "v":
            new["keep_accents"] = not new["keep_accents"]
        elif choice == "i":
            new.update(ignore=input("Characters that only separate symbols (for example +): "), letters_only=False)
        elif choice == "a":
            new.update(digits="auto", letters_only=True)
        else:
            continue
        try:
            tokens = read(**new)
        except ValueError as error:
            print(f"{RED}{error}{RESET}")
            continue
        options, parts = new, (tokens if isinstance(tokens, list) else [tokens])
