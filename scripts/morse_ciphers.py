"""Ciphers on Morse code: Morbit, Pollux and Fractionated Morse (the ACA forms).

The plaintext is written in Morse with x between letters and xx between words,
padded with x, and the stream of . - x is cut into units that the key
replaces:

* Morbit: pairs, each written as one digit 1-9;
* Pollux: single symbols, each written as any of the digits 0-9 that stand for it;
* Fractionated Morse: triples, each written as one letter (xxx never occurs, so
  26 letters are enough).

Without the key, Morbit (9! = 362,880 keys) and Pollux (3^10 = 59,049) are
searched exhaustively and Fractionated Morse is annealed, all in C
(native/morse.c). The fitness is the solvers' own, on the decoded letters; a
group of dots and dashes that is no letter lowers it.
"""
import random
from collections import namedtuple
from itertools import product

from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MORSE = dict(zip(ALPHABET + "0123456789", (
    ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
    "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.").split()))
LETTER_OF = {code: letter for letter, code in MORSE.items()}

# symbols: the cipher symbols, in the order of the key's entries; example: the key of the ACA's worked example
Kind = namedtuple("Kind", "name symbols unit key_prompt example")
KINDS = {
    "morbit": Kind("Morbit", "123456789", 2, "Key: a 9-letter word, or the digits of .. .- .x -. -- -x x. x- xx",
                   "WISECRACK"),
    "pollux": Kind("Pollux", "1234567890", 1, "Key: what the digits 1234567890 stand for, in . - x", "x-..x.--x."),
    "fractionated": Kind("Fractionated Morse", ALPHABET, 3, "Key: a keyword or the 26-letter alphabet", "ROUNDTABLE"),
}
UNITS = {size: ["".join(unit) for unit in product(".-x", repeat=size)] for size in (1, 2, 3)}

# Exponent of the share of good groups in the fitness (morse.c), and the
# annealing schedule. Measured on 12 planted Fractionated Morse texts of 100
# letters, 4 runs of 800,000 steps each: 23 of 48 runs exact with these
# values; 5 with exponent 3 and cooling 60 -> 0.1, none when it ends at 3 or 5.
PENALTY = 8.0
T_START, T_END = 5.0, 1.0
RUNS, STEPS = 16, 1_000_000
MIN_LETTERS = 20            # cipher symbols a search needs


# ---------------------------------------------------------------- Morse

def to_stream(plaintext):
    """The Morse stream of . - x. Punctuation is left out."""
    words = []
    for word in plaintext.upper().split():
        unknown = [ch for ch in word if ch.isalnum() and ch not in MORSE]
        if unknown:
            raise ValueError(f"there is no Morse code for {unknown[0]} here (letters A-Z and digits)")
        words.append("x".join(MORSE[ch] for ch in word if ch in MORSE))
    stream = "xx".join(word for word in words if word)
    if not stream:
        raise ValueError("the text has no letters")
    return stream


def from_stream(stream):
    """The text of a Morse stream; '?' for a group that is no letter or digit
    and for an x where none belongs."""
    text, after_break = "", True
    for group in stream.rstrip("x").split("x"):
        if group:
            text += LETTER_OF.get(group, "?")
        else:
            text += "?" if after_break else " "
        after_break = not group
    return text


# ---------------------------------------------------------------- the key

def read_key(kind, text):
    """The key as bytes: the unit number of every cipher symbol."""
    spec, text = KINDS[kind], "".join(text.upper().split())
    if kind == "pollux":
        signs = text.replace("X", "x")
        if len(signs) != 10 or set(signs) != set(".-x"):
            raise ValueError("a Pollux key is ten signs out of . - x, each used at least once")
        return bytes(".-x".index(sign) for sign in signs)
    if kind == "morbit":
        if len(text) != 9 or not (sorted(text) == list(spec.symbols) or all(ch in ALPHABET for ch in text)):
            raise ValueError("a Morbit key is a word of 9 letters or the digits 1-9, each once")
        order = sorted(range(9), key=lambda i: (text[i], i))          # equal letters rank from left to right
        return bytes(order)
    if not text or any(ch not in ALPHABET for ch in text):
        raise ValueError("a Fractionated Morse key has letters only")
    alphabet = "".join(dict.fromkeys(text + ALPHABET))
    return bytes(alphabet.index(letter) for letter in ALPHABET)


def key_text(kind, key, used=None):
    """The key in the form ``read_key`` accepts; '?' for the cipher symbols that
    are not in ``used`` (the text says nothing about them)."""
    symbols = KINDS[kind].symbols
    if kind == "pollux":
        return "".join(".-x"[unit] if used is None or symbol in used else "?" for symbol, unit in zip(symbols, key))
    by_unit = (symbols[key.index(unit)] for unit in range(len(symbols)))
    return "".join(symbol if used is None or symbol in used else "?" for symbol in by_unit)


# ---------------------------------------------------------------- encrypt, decrypt

def read_symbols(kind, ciphertext):
    """The cipher symbols of a text; ValueError when it has others."""
    spec = KINDS[kind]
    symbols = [ch for ch in ciphertext.upper() if ch.isalnum()]
    wrong = next((ch for ch in symbols if ch not in spec.symbols), None)
    if wrong:
        raise ValueError(f"{spec.name} is written in "
                         f"{'the letters A-Z' if kind == 'fractionated' else f'the digits {spec.symbols}'}, "
                         f"and the text has {wrong}")
    if not symbols:
        raise ValueError("the text is empty")
    return "".join(symbols)


def encrypt(kind, plaintext, key, rng=random):
    """The ciphertext. Pollux picks one of the digits of each sign with ``rng``."""
    spec = KINDS[kind]
    stream = to_stream(plaintext)
    stream += "x" * (-len(stream) % spec.unit)
    choices = {}
    for symbol, unit in zip(spec.symbols, key):
        choices.setdefault(UNITS[spec.unit][unit], []).append(symbol)
    return "".join(rng.choice(choices[stream[i:i + spec.unit]]) for i in range(0, len(stream), spec.unit))


def decrypt(kind, ciphertext, key):
    spec = KINDS[kind]
    unit_of = {symbol: UNITS[spec.unit][unit] for symbol, unit in zip(spec.symbols, key)}
    return from_stream("".join(unit_of[symbol] for symbol in read_symbols(kind, ciphertext)))


# ---------------------------------------------------------------- without the key

def detect(ciphertext):
    """The ciphers the text can be, by its symbols: letters are Fractionated
    Morse and a 0 is only in Pollux. Digits without a 0 are nearly always Morbit,
    but a short Pollux text may lack it, so both are tried."""
    letters = any(ch.isalpha() for ch in ciphertext)
    if letters and any(ch.isdecimal() for ch in ciphertext):
        raise ValueError("the text mixes letters and digits; these ciphers use one or the other")
    if letters:
        return ["fractionated"]
    return ["pollux"] if "0" in ciphertext else ["morbit", "pollux"]


def _cipher(kind, symbols):
    from native import morse
    from ngram_scoring import default_ngram_path, load_ngram_scores
    spec = KINDS[kind]
    # the session language's default model and the weight of cipher_profile.fitness_function();
    # worker processes inherit the session language (CCT_LANGUAGE)
    return morse.make_cipher(map(spec.symbols.index, symbols), len(spec.symbols),
                             load_ngram_scores(default_ngram_path()), PENALTY)


def solve_job(job):
    """One annealing run on Fractionated Morse: (fitness, key)."""
    from native import morse
    rng = random.Random(job["seed"])
    return morse.anneal(_cipher("fractionated", job["symbols"]), rng.sample(range(26), 26), job["steps"], T_START,
                        T_END, rng.getrandbits(64))


def solve(kind, ciphertext, runs=RUNS, steps=STEPS, seed=None, report=lambda done, total, fitness: None):
    """Ciphertext only. Morbit and Pollux: the 5 best of all keys; Fractionated
    Morse: ``runs`` annealing runs of ``steps`` moves. Returns [(fitness, key,
    plaintext)], best first."""
    symbols = read_symbols(kind, ciphertext)
    if kind == "fractionated":
        from compute import run_jobs
        rng = random.Random(seed)
        jobs = [{"symbols": symbols, "steps": steps, "seed": rng.getrandbits(64)} for _ in range(runs)]
        found = run_jobs(solve_job, jobs, lambda results: report(len(results), runs, max(results)[0]))
    else:
        from native import morse
        cipher = _cipher(kind, symbols)
        total = morse.KEYS[cipher.nsym]
        # a letter and its x take about 3.5 signs: skip keys with over about 9% bad groups
        max_bad = 1 + cipher.n * cipher.unit // 40
        found, _, _ = morse.search(cipher, max_bad, report=lambda done, best: report(done, total, best))
    return [(fitness, key, decrypt(kind, symbols, key)) for fitness, key in sorted(found, reverse=True)]


# ---------------------------------------------------------------- menu

_NUMBERS = dict(zip("123", KINDS))


def _choose_kind(default=None, note=""):
    names = "  ".join(f"({YELLOW}{number}{RESET}) {KINDS[kind].name}" for number, kind in _NUMBERS.items())
    return _NUMBERS.get(input(f"Cipher: {names}{note}: ").strip(), default)


def _number(prompt, default, most):
    answer = input(prompt).strip().replace(",", "")
    if not answer:
        return default
    if answer.isdecimal() and len(answer) <= len(str(most)) and 0 < int(answer) <= most:
        return int(answer)
    print(f"{YELLOW}Not a number from 1 to {most:,}; using {default:,}.{RESET}")
    return default


def _show(kind, symbols, results, done, total):
    import cipher_profile as cp
    fitness, key, plain = results[0]
    letters = sum(ch in ALPHABET for ch in plain)
    verdict = cp.judge(fitness, cp.references(letters)) if letters >= cp.MIN_LETTERS else "too short to judge"
    colour = GREEN if verdict.startswith("reads") else YELLOW if verdict.startswith("partly") else GREY
    support = (f"{sum(r[2] == plain for r in results)}/{len(results)} runs agree" if kind == "fractionated"
               else "best of every key" if done == total else f"best of the first {done:,} of {total:,} keys")
    print(f"\n{BOLD}{KINDS[kind].name}{RESET}: key {CYAN}{key_text(kind, key, symbols)}{RESET} fitness {fitness:.1f} "
          f"{colour}[{verdict}]{RESET} ({support})\n{plain}")
    other = next((r for r in results if r[2] != plain), None)
    if other:
        print(f"{GREY}next: fitness {other[0]:.1f}  {other[2][:90]}{RESET}")


def _run_solver():
    import time
    import native
    text = input(f"{GREY}Enter ciphertext: {RESET}")
    try:
        likely = detect(text)
        chosen = _choose_kind(note=f" (Enter = {' or '.join(KINDS[kind].name for kind in likely)}, from its symbols)")
        kinds = [chosen] if chosen else likely
        symbols = read_symbols(kinds[0], text)
    except ValueError as error:
        print(f"{RED}Cannot read the ciphertext: {error}.{RESET}")
        return
    if len(symbols) < MIN_LETTERS:
        print(f"{RED}Need at least {MIN_LETTERS} cipher symbols; the text has {len(symbols)}.{RESET}")
        return
    runs, steps = RUNS, STEPS
    if kinds == ["fractionated"]:
        steps = _number(f"Annealing steps per run (Enter = {STEPS:,}): ", STEPS, 10 ** 12)
        runs = _number(f"Runs (Enter = {RUNS}): ", RUNS, 10_000)
    native.require()
    started, found, tried = time.time(), [], {}
    for kind in kinds:
        unit = "runs" if kind == "fractionated" else "keys"

        def report(done, total, best):
            tried[kind] = done, total
            print(f"  {KINDS[kind].name}: {done:,}/{total:,} {unit} | best fitness {best:.1f}   ", end="\r")
        results = solve(kind, symbols, runs, steps, report=report)
        if results:
            found.append((kind, results))
        done, total = tried.get(kind, (0, 1))
        if done < total:
            break                                       # Ctrl+C: no search of the next cipher either
    print(f"\n{GREY}Done in {time.time() - started:.1f} s.{RESET}")
    if not found:
        print(f"{YELLOW}No key {'tried so far ' if done < total else ''}turns this text into Morse code.{RESET}")
    for kind, results in sorted(found, key=lambda row: -row[1][0][0]):
        _show(kind, symbols, results, *tried[kind])


def _run_known_key(encrypting):
    text = input(f"{GREY}Enter plaintext: {RESET}" if encrypting else f"{GREY}Enter ciphertext: {RESET}")
    try:
        likely = "morbit" if encrypting else detect(text)[0]
        kind = _choose_kind(likely, f" (Enter = {KINDS[likely].name})")
        spec = KINDS[kind]
        key = read_key(kind, input(f"{spec.key_prompt}\n(Enter = {spec.example}): ").strip() or spec.example)
        result = encrypt(kind, text, key) if encrypting else decrypt(kind, text, key)
    except ValueError as error:
        print(f"{RED}Cannot {'encrypt' if encrypting else 'decrypt'}: {error}.{RESET}")
        return
    if encrypting:
        result = " ".join(result[i:i + 5] for i in range(0, len(result), 5))
    print(f"\n{GREEN}{'Ciphertext' if encrypting else 'Plaintext'}{RESET} {GREY}(key {key_text(kind, key)}){RESET}\n"
          f"{result}")


def run():
    banner("Morse Ciphers", "Morbit, Pollux, Fractionated Morse: solve, decrypt, encrypt")
    mode = input(f"({YELLOW}1{RESET}) Solve without the key [default]  ({YELLOW}2{RESET}) Decrypt with a known key  "
                 f"({YELLOW}3{RESET}) Encrypt: ").strip()
    if mode in ("2", "3"):
        _run_known_key(mode == "3")
    else:
        _run_solver()


if __name__ == "__main__":
    run()
