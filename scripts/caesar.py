"""Tool 11: Caesar cipher.

Letters (as before): decrypt with a known shift, or rank every shift of the
alphabet (A-Z or a custom one; characters outside it are kept) by n-gram score.

Numbers as letter positions (A=1 B=2 ... written ``4. 7. 24.``, ``4-7-24`` or
as digit pairs ``040724``): number n is read as the letter at index
(n + b) mod m (forward) or (b - n) mod m (backward) of an alphabet of m
letters: A-Z, or the 25-letter alphabets without J (I = J), W or Q. Every
offset b is ranked. Letters and signs among the numbers are clear text: they
are shown as written and not scored. ``rank_number_readings`` also serves
tool 12, which tries every a*n + b.

Scores use the session language's model (ngram_scoring.default_ngram_path:
English unless another language is set).
"""
import math
import os
import sys

import symbols as sy
from ngram_scoring import current_language, default_ngram_path, load_ngram_scores, score_text
from theme import RED, GREEN, YELLOW, BLUE, GREY, RESET, banner

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:       # run directly (python scripts/caesar.py or affine.py): utils/ is in the root
    sys.path.append(_ROOT)
from utils.utils import calculate_ioc, get_input_ciphertexts  # noqa: E402

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
# The alphabets a number can count through: 26 letters, and 25 without J (I = J), W or Q.
NUMBER_ALPHABETS = (
    ("A-Z", ALPHABET),
    ("A-Z without J", ALPHABET.replace("J", "")),
    ("A-Z without W", ALPHABET.replace("W", "")),
    ("A-Z without Q", ALPHABET.replace("Q", "")),
)

# --- CAESAR CIPHER FUNCTIONS (letters) ---

def _shift_tables(ciphertext, alphabet):
    """A function giving the str.translate table of each shift for ``ciphertext``:
    its distinct characters are looked up in ``alphabet`` once, not once per shift."""
    alphabet_length = len(alphabet)
    kept, positions = {}, []
    for char in set(ciphertext):
        if char in alphabet:
            positions.append((ord(char), alphabet.index(char)))
        else:
            kept[ord(char)] = char.lower()

    def table(shift):
        shifted = dict(kept)
        for code, index in positions:
            shifted[code] = alphabet[(index - shift + alphabet_length) % alphabet_length].lower()
        return shifted
    return table


def caesar_decipher(ciphertext, shift, alphabet):
    """
    Decrypts text using a Caesar cipher with a given shift value.
    Note: A positive shift here means shifting the letters to the left (decryption).
    Characters not in ``alphabet`` are kept; the result is in lower case.
    """
    return ciphertext.translate(_shift_tables(ciphertext, alphabet)(shift))


def brute_force_caesar(ciphertext, alphabet, ngram_model=None):
    """
    Tries all possible shifts, scores them, and returns a ranked list of results.
    ``ngram_model``: an ngram_scoring.NgramModel; by default the session language's model.
    """
    if ngram_model is None:
        language = current_language()
        note = "" if language == "english" else f" ({language.capitalize()})"
        print(f"\n{GREY}Loading 5-gram scoring data{note}...{RESET}")
        ngram_model = load_ngram_scores(default_ngram_path())

    results = []
    alphabet_length = len(alphabet)

    print(f"{GREY}Brute forcing {alphabet_length} possible shifts...{RESET}")

    table = _shift_tables(ciphertext, alphabet)
    for shift in range(alphabet_length):
        decrypted_text = ciphertext.translate(table(shift))
        results.append({
            'shift': shift,
            'text': decrypted_text,
            'ioc': calculate_ioc(decrypted_text),
            'bigram_score': score_text(decrypted_text, ngram_model),
        })

    # Sort results: primary key is n-gram score (lower is better), secondary key is IoC.
    results.sort(key=lambda x: (x['bigram_score'], -x['ioc']))

    return results

# --- NUMBERS AS LETTER POSITIONS (shared with tool 12) ---

def number_tokens(text):
    """``text`` split into symbols (symbols.tokenize) for the numbers attack:
    the digits as symbols.py reads them when that is whole numbers or digit
    pairs, otherwise every run of digits as one number."""
    mode = sy.detect_digit_mode(text)
    return sy.tokenize(text, digits=mode if mode in ("numbers", "pairs") else "numbers")


def reads_as_numbers(text):
    """True when symbols.py reads the digits of ``text`` as whole numbers and
    they are at least 3 and at least a third of its symbols. (symbols.py also
    reads a single number as 'numbers', e.g. a letter ciphertext with one
    clear number, which is not a numbers cipher.)"""
    try:
        tokens = sy.tokenize(text)
    except ValueError:
        return False
    count = sum(1 for symbol in tokens.symbols if symbol.isdecimal())
    return tokens.digit_mode in ("numbers", "pairs") and count >= 3 and 3 * count >= len(tokens)


def describe_reading(name, letters, a, b, low=1):
    """A reading in words, with the numbers of the alphabet's first three
    letters (taken from low to low + m - 1), e.g. 'A-Z, forward: A=1 B=2 C=3'."""
    m = len(letters)
    inverse = pow(a, -1, m)
    how = "forward" if a == 1 else "backward" if a == m - 1 else f"letter = ({a}n + {b}) mod {m}"
    numbers = " ".join(f"{letter}={low + (inverse * (index - b) - low) % m}"
                       for index, letter in enumerate(letters[:3]))
    return f"{name}, {how}: {numbers}"


def rank_number_readings(tokens, model, affine=False, alphabets=NUMBER_ALPHABETS):
    """Every reading of the numbers in ``tokens`` (symbols.Tokens) as letter
    positions, best first. A reading gives number n the letter at index
    (a*n + b) mod m of an alphabet of m letters, for every b in 0..m-1 and
    a = 1 (forward) and a = m - 1, i.e. -1 (backward); with ``affine``, every
    a coprime to m. ``alphabets``: (name, letters) pairs. Only the letters read
    from the numbers are scored, with ngram_scoring.score_text and ``model``
    (lower is better); letters and signs among the numbers are clear text.
    A reading that gives the same letters as an earlier one (in the order
    alphabets, a, b) is not listed again: its 'same' count goes up instead.
    Returns dicts: name, alphabet, a, b, m, key (the reading in words), score,
    letters (one per number, in order) and same."""
    number_codes = [code for code, symbol in enumerate(tokens.alphabet) if symbol.isdecimal()]
    if not number_codes:
        return []
    values = [int(tokens.alphabet[code]) for code in number_codes]
    wanted = set(number_codes)
    numbers = bytes(code for code in tokens.codes if code in wanted).decode("latin-1")   # one char per number
    low = 0 if 0 in values else 1
    readings, seen = [], {}
    for name, letters in alphabets:
        m = len(letters)
        if m < 2:
            continue
        multipliers = ([a for a in range(1, m) if math.gcd(a, m) == 1] if affine
                       else list(dict.fromkeys((1, m - 1))))
        for a in multipliers:
            base = [(a * value) % m for value in values]
            for b in range(m):
                plain = numbers.translate({code: letters[(x + b) % m] for code, x in zip(number_codes, base)})
                earlier = seen.get(plain)
                if earlier is not None:
                    earlier['same'] += 1
                    continue
                reading = {'name': name, 'alphabet': letters, 'a': a, 'b': b, 'm': m,
                           'key': describe_reading(name, letters, a, b, low),
                           'score': score_text(plain, model), 'letters': plain, 'same': 0}
                seen[plain] = reading
                readings.append(reading)
    readings.sort(key=lambda reading: reading['score'])
    return readings


def lay_over_numbers(tokens, letters):
    """The original text with every number replaced by its letter (``letters``:
    one per number, in order); letters and signs stay as written."""
    letter = iter(letters)
    return tokens.lay_over([next(letter) if symbol.isdecimal() else tokens.raw[start:end]
                            for symbol, (start, end) in zip(tokens.symbols, tokens.spans)])


def solve_numbers(text, affine=False, alphabet="", top=5, model=None):
    """Read the numbers of ``text`` as letter positions: rank every reading
    (rank_number_readings), print the ``top`` ones laid over the original text
    and return (tokens, readings). ``alphabet``: a custom alphabet to count
    through as well (ignored when empty or one of the four defaults)."""
    try:
        tokens = number_tokens(text)
    except ValueError as error:
        print(f"{RED}{error}{RESET}")
        return None, []
    values = sorted({int(symbol) for symbol in tokens.alphabet if symbol.isdecimal()})
    count = sum(1 for symbol in tokens.symbols if symbol.isdecimal())
    if not count:
        print(f"{RED}No numbers in this text.{RESET}")
        return tokens, []
    alphabets = list(NUMBER_ALPHABETS)
    custom = "".join(dict.fromkeys("".join(alphabet.upper().split())))
    if len(custom) >= 2 and all(custom != letters for _, letters in alphabets):
        alphabets.append((f"custom {custom}", custom))
    if model is None:
        model = load_ngram_scores(default_ngram_path())
    readings = rank_number_readings(tokens, model, affine, alphabets)
    total = sum(1 + reading['same'] for reading in readings)
    pairs = ", digits read in pairs" if tokens.digit_mode == "pairs" else ""
    print(f"{GREY}{count} numbers{pairs}: {len(values)} distinct, {values[0]} to {values[-1]}.{RESET}")
    if count < len(tokens):
        print(f"{GREY}Letters and signs among the numbers are clear text: shown as written, not scored.{RESET}")
    print(f"{GREY}{total} readings ranked: {', '.join(name for name, _ in alphabets)}.{RESET}")
    print(f"{GREY}Model: {model.path.name}{RESET}")
    if count < model.size:
        print(f"{YELLOW}Fewer than {model.size} numbers: the {model.size}-gram score needs {model.size} letters, "
              f"so the order below means nothing.{RESET}")
    print(f"{YELLOW}--- Top {min(top, len(readings))} readings ---{RESET}")
    for rank, reading in enumerate(readings[:top], start=1):
        same = reading['same']
        also = f" {GREY}(the same letters under {same} other key{'s' if same > 1 else ''}){RESET}" if same else ""
        print(f"#{rank} {YELLOW}{reading['key']}{RESET} | N-gram: {reading['score']:.2f}{also}")
        shown = lay_over_numbers(tokens, reading['letters'])
        print(f"   {shown if rank == 1 or len(shown) <= 100 else shown[:100] + '...'}")
    print(f"{GREY}None reads well? The numbers may stand for letters in a mixed order:{RESET}")
    print(f"{GREY}13 Substitution Solver takes numbers as cipher symbols.{RESET}")
    return tokens, readings

# --- MAIN APPLICATION ---

def run():
    """Main function to run the Caesar decipher CLI."""
    banner("Caesar Cipher", "Decrypt with a known shift or try all of them")

    # Get user inputs
    ciphertexts = get_input_ciphertexts(prompt="Enter the ciphertext")

    if not ciphertexts:
        print(f"{RED}No input provided. Returning to menu.{RESET}")
        return

    alphabet_input = input(f"{RESET}Enter custom alphabet (press Enter for default {YELLOW}A-Z{RESET}): {GREEN}").upper()
    alphabet = alphabet_input if alphabet_input else ALPHABET
    print(f"{RESET}Using alphabet: {YELLOW}{alphabet}{RESET}")

    # Display mode options (mode 3 only for texts with digits)
    with_numbers = any(char.isdecimal() for text in ciphertexts for char in text)
    print(f"\n{RESET}Choose a mode:")
    print(f"  ({YELLOW}1{RESET}) Decrypt with a specific shift value")
    print(f"  ({YELLOW}2{RESET}) Brute-force all possible shifts and rank results")
    if with_numbers:
        print(f"  ({YELLOW}3{RESET}) Numbers as letter positions (A=1 B=2 ..., any offset or direction)")
        numeric = sum(1 for text in ciphertexts if reads_as_numbers(text))
        if numeric:
            which = "The input reads" if len(ciphertexts) == 1 else f"{numeric} of the {len(ciphertexts)} inputs read"
            print(f"  {GREY}{which} as numbers: mode 3 suits {'it' if len(ciphertexts) == 1 else 'them'}.{RESET}")
    mode_choice = input(f"Enter your choice ({'1, 2 or 3' if with_numbers else '1 or 2'}): {GREEN}")
    print(f"{RESET}{GREY}-{RESET}" * 60)

# --- LOOP THROUGH EACH INPUT ---
    model = None
    for i, raw_text in enumerate(ciphertexts):
        current_text = raw_text.upper()
        display_sample = current_text[:40] + "..." if len(current_text) > 40 else current_text

        print(f"\n{BLUE}=== Processing Input #{i+1}: {display_sample} ==={RESET}")

        if mode_choice == '1':
            while True:
                try:
                    shift_input = input(f"{RESET}Enter shift (e.g. 3): {GREEN}")
                    shift = int(shift_input)
                    decrypted = caesar_decipher(current_text, shift, alphabet)
                    print(f"{YELLOW}Result:{RESET} {decrypted}")
                    break
                except ValueError:
                    print(f"{RED}Invalid integer.{RESET}")

        elif mode_choice == '2':
            results = brute_force_caesar(current_text, alphabet)
            print(f"{YELLOW}--- Top 3 Results ---{RESET}")
            for res in results[:3]:
                print(f"Shift {res['shift']:<2} | IoC: {res['ioc']:.4f} | N-gram: {res['bigram_score']:.2f} | {res['text'][:50]}...")

        elif mode_choice == '3' and with_numbers:
            if model is None:
                model = load_ngram_scores(default_ngram_path())
            solve_numbers(raw_text, alphabet=alphabet_input, top=5, model=model)   # the text as typed: clear text keeps its case

    print(f"\n{GREY}Batch processing complete.{RESET}")

if __name__ == "__main__":
    try:
        run()
    except (KeyboardInterrupt, EOFError):
        print(f"\n{GREY}Program exited.{RESET}")
