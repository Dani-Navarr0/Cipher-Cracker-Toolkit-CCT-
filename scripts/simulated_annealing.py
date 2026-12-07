"""Tool 13: Substitution Solver.

Simple substitution (one cipher symbol per plaintext letter) or homophonic
substitution (several symbols may stand for one letter), solved by simulated
annealing on n-gram fitness in any language the N-grams folder has a model
for. The cipher symbols can be letters, digits, signs such as '+', or whole
numbers (symbols.py reads them); several ciphertexts that share one key can
be solved together. The search runs in C (native/substitution.c); the passes
run in parallel processes and the tool reports how many agree."""
import os
import random
import time

from ngram_scoring import (
    add_spaces,
    default_ngram_path,
    load_ngram_scores,
    load_spacing_model,
    select_ngram_path,
    select_spacing_model_path,
)
import symbols as sy
from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DEFAULT_STEPS = 1_058_000     # the former default schedule: 20 -> 0.1, x0.995 every 1,000 steps
DEFAULT_PASSES = 4
# Entropy weight (fitness = mean n-gram score x entropy^weight). A simple key
# cannot change the letter counts, so there the factor is a constant (0.5, as
# before). A homophonic key can pile many symbols onto frequent letters, which
# a stronger entropy term prevents. Measured (1,000,000 steps): planted English,
# 60 symbols, 300 letters, 8 texts: 87.9% of letters right at 1.0, 98.9% at 1.5;
# at 2.0 one 40-symbol text failed completely; 20-50 Le Figaro ads with one key
# (29-30 symbols): 84-91% at 1.0, 94-95% at 1.5.
SIMPLE_WEIGHT, HOMOPHONIC_WEIGHT = 0.5, 1.5


# ------------------------------------------------------------------ search

def prepare(texts, digits="auto", case_sensitive=False, letters_only=False, keep_accents=False, ignore=""):
    """Tokens for one or several ciphertexts with one key (one alphabet), with
    the reading options of symbols.READING_DEFAULTS. ``letters_only``: only the
    letters A-Z, as the tool read text before symbols were supported."""
    return sy.tokenize_many(texts, digits=digits, case_sensitive=case_sensitive, keep_accents=keep_accents,
                            ignore=ignore, letters_only=letters_only)


def solve(tokens, ngram_model, homophonic=False, steps=DEFAULT_STEPS, t_start=20.0, weight=None, seed=None,
          report=None):
    """One pass: annealing in C, then the hill-climb polish. ``tokens``: Tokens
    sharing one alphabet (one per ciphertext). Returns (fitness, key) where
    key[s] is the plaintext letter (0-25) of symbol s."""
    from native import substitution as sub
    codes = b"".join(t.codes for t in tokens)
    ends, total = [], 0
    for t in tokens:
        total += len(t)
        ends.append(total)
    nsym = tokens[0].size
    homophonic = homophonic or nsym > 26
    if weight is None:
        weight = HOMOPHONIC_WEIGHT if homophonic else SIMPLE_WEIGHT
    cipher = sub.make_cipher(codes, nsym, ends, ngram_model, weight=weight, homophonic=homophonic)
    rng = random.Random(seed)
    if homophonic:
        start = [rng.randrange(26) for _ in range(nsym)]
    else:
        start = rng.sample(range(26), 26)
    fitness, key = sub.anneal(cipher, start, steps, t_start, 0.1, rng.getrandbits(64), report=report)
    return fitness, key[:nsym]


def decrypt(tokens, key):
    """Plaintext letters of each ciphertext (one string per Tokens)."""
    return ["".join(ALPHABET[key[c]] for c in t.codes) for t in tokens]


def solve_job(job):
    """Process-pool worker: one pass (no progress output)."""
    tokens = prepare(job["texts"], **{key: job[key] for key in sy.READING_DEFAULTS})
    model = load_ngram_scores(job["ngram_path"])
    fitness, key = solve(tokens, model, job["homophonic"], job["steps"], job["t_start"], job["weight"], job["seed"])
    return fitness, key


def run_simulated_annealing(ciphertext, ngram_model, steps=DEFAULT_STEPS, weight=SIMPLE_WEIGHT, t_start=20.0,
                            seed=None):
    """One pass on one A-Z ciphertext (kept for scripts and tests): returns
    (key, fitness, plaintext) where key[p] is the cipher letter of plaintext
    letter p ('?' for letters no cipher letter maps to)."""
    tokens = prepare([ciphertext], letters_only=True)
    fitness, key = solve(tokens, ngram_model, False, steps, t_start, weight, seed)
    cipher_for = ["?"] * 26
    for symbol, letter in zip(tokens[0].alphabet, key):
        cipher_for[letter] = symbol
    return "".join(cipher_for), fitness, decrypt(tokens, key)[0]


# ------------------------------------------------------------------ output

def key_rows(alphabet, key):
    """(plaintext letter, its cipher symbols) for every letter that has one."""
    symbols_of = {}
    for symbol, letter in zip(alphabet, key):
        symbols_of.setdefault(letter, []).append(symbol)
    return [(ALPHABET[letter], symbols_of[letter]) for letter in sorted(symbols_of)]


def format_key(alphabet, key):
    rows = key_rows(alphabet, key)
    if all(len(symbols) == 1 for _, symbols in rows):
        width = max(len(symbols[0]) for _, symbols in rows)
        plain = " ".join(letter.rjust(width) for letter, _ in rows)
        cipher = " ".join(symbols[0].rjust(width) for _, symbols in rows)
        return f"Plain:  {plain}\nCipher: {cipher}"
    return "\n".join(f"{letter} = {' '.join(symbols)}" for letter, symbols in rows)


def save_results(results, tokens, filename):
    try:
        with open(filename, "w", encoding="utf-8") as handle:
            handle.write("Substitution Solver results\n===========================\n\n")
            for rank, (fitness, key) in enumerate(results, start=1):
                handle.write(f"Rank #{rank}  fitness {fitness:.2f}\n{format_key(tokens[0].alphabet, key)}\n")
                for t, letters in zip(tokens, decrypt(tokens, key)):
                    handle.write(f"{t.lay_over(letters)}\n")
                handle.write("-" * 40 + "\n\n")
        print(f"{GREEN}Results saved to {filename}{RESET}")
    except OSError as error:
        print(f"{RED}Could not save the file: {error}{RESET}")


# ------------------------------------------------------------------ menu

def read_ciphertexts():
    """One ciphertext typed or pasted, or the lines of a .txt file. Returns a list."""
    # (no "file" or "path" in the prompt: the session hook would not offer the session ciphertext)
    answer = input(f"{GREY}Enter substitution ciphertext (or a .txt with one per line): {RESET}").strip()
    path = answer.strip('"\'')
    if path.lower().endswith(".txt") and os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = [line.strip() for line in handle if line.strip()]
        if len(lines) > 1:
            together = input(f"{len(lines)} ciphertexts in the file. Solve them together with one key? "
                             f"([Y]/n): ").strip().lower() != "n"
            return lines if together else [" ".join(lines)]
        return lines
    return [answer] if answer else []


def choose_reading(texts):
    """Show how the text was read and let the user change it (symbols.choose_reading).
    Returns the prepare() options and the Tokens."""
    return sy.choose_reading(lambda **options: prepare(texts, **options))


def _number(prompt, default, kind=float):
    answer = input(prompt).strip().replace(",", "")
    try:
        return kind(answer) if answer else default
    except ValueError:
        print(f"{YELLOW}Not a number; using {default}.{RESET}")
        return default


def run():
    import native
    native.require()            # the search runs in C
    banner("Substitution Solver", "Simple or homophonic substitution on letters, digits, signs or numbers")
    texts = read_ciphertexts()
    if not texts:
        return
    options, tokens = choose_reading(texts)
    total = sum(len(t) for t in tokens)
    if total < 2 or tokens[0].size < 2:
        print(f"{RED}No ciphertext to solve.{RESET}")
        return
    if tokens[0].size > 26:
        print(f"{GREY}{tokens[0].size} symbols, more than 26 letters: the key is homophonic "
              f"(several symbols per letter).{RESET}")
        homophonic = True
    else:
        homophonic = input(f"Key: ({YELLOW}1{RESET}) simple, one symbol per letter [default]  "
                           f"({YELLOW}2{RESET}) homophonic, symbols may share a letter: ").strip() == "2"
    if total < 60:
        print(f"{YELLOW}Only {total} symbols: short texts often have several readings; "
              f"solving several ciphertexts with one key together helps.{RESET}")

    ngram_path = select_ngram_path()
    print(f"{GREY}Model: {YELLOW}{ngram_path.name}{RESET}")
    model = load_ngram_scores(ngram_path)
    _ = model.scores

    steps = _number(f"Steps per pass (default {YELLOW}{DEFAULT_STEPS:,}{RESET}): ", DEFAULT_STEPS, int)
    passes = max(1, _number(f"Independent passes (default {YELLOW}{DEFAULT_PASSES}{RESET}): ", DEFAULT_PASSES, int))
    t_start = _number(f"Starting temperature (default {YELLOW}20{RESET}): ", 20.0)
    default_weight = HOMOPHONIC_WEIGHT if homophonic else SIMPLE_WEIGHT
    weight = _number(f"Entropy weight (default {YELLOW}{default_weight}{RESET}): ", default_weight)

    # real word breaks: groups of different lengths (equal groups are a transmission grouping)
    word_breaks = tokens[0].digit_mode != "numbers" and len({len(w) for t in tokens for w in t.words()}) > 1
    spacing_model = None
    if not word_breaks and input("Insert word spaces into the plaintext? ([Y]/n): ").strip().lower() != "n":
        spacing_model = load_spacing_model(select_spacing_model_path(ngram_path))
        _ = spacing_model.scores

    import compute
    from concurrent.futures import ProcessPoolExecutor, as_completed
    jobs = [{"texts": texts, **options, "ngram_path": str(ngram_path), "homophonic": homophonic, "steps": steps,
             "t_start": t_start, "weight": weight, "seed": random.getrandbits(64)} for _ in range(passes)]
    workers = compute.workers(passes)
    print(f"\n{GREY}{passes} pass(es) of {steps:,} steps on {workers} process(es), "
          f"{'homophonic' if homophonic else 'simple'} key...{RESET}")
    started, results = time.time(), []
    try:
        if workers == 1:
            for done, job in enumerate(jobs, start=1):
                results.append(solve_job(job))
                print(f"  pass {done}/{passes} | best fitness {max(r[0] for r in results):.2f}", end="\r")
        else:
            with ProcessPoolExecutor(max_workers=workers) as pool:
                for done, future in enumerate(as_completed([pool.submit(solve_job, job) for job in jobs]), start=1):
                    results.append(future.result())
                    print(f"  pass {done}/{passes} | best fitness {max(r[0] for r in results):.2f}", end="\r")
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Interrupted; showing the finished passes.{RESET}")
    if not results:
        return
    results.sort(key=lambda r: -r[0])
    fitness, key = results[0]
    plains = decrypt(tokens, key)
    agreeing = sum(1 for _, other in results if decrypt(tokens, other) == plains)
    print(f"\n{GREEN}Done in {time.time() - started:.0f} s.{RESET} Best fitness {BOLD}{fitness:.2f}{RESET}, "
          f"{agreeing}/{len(results)} passes agree")
    if ngram_path == default_ngram_path() and total >= 60:
        # same-length references of the session language, scored with the same model
        import cipher_profile as cp
        print(f"{GREY}Verdict (same length): {cp.judge(fitness, cp.references(total))}{RESET}")
    print(f"\n{BOLD}Key{RESET}\n{CYAN}{format_key(tokens[0].alphabet, key)}{RESET}")
    print(f"\n{BOLD}Plaintext{RESET}")
    for t, letters in zip(tokens, plains):
        print(f"{GREEN}{t.lay_over(letters)}{RESET}")      # the plaintext in the ciphertext's own layout
        if spacing_model is not None:
            print(f"{CYAN}{add_spaces(letters, spacing_model)}{RESET}")
    if len(results) > 1:
        print(f"\n{GREY}Other passes:{RESET}")
        for other_fitness, other in results[1:5]:
            print(f"  {other_fitness:8.2f}  {''.join(decrypt(tokens, other))[:60]}")
    if input(f"\nSave the results to a .txt file? ({YELLOW}y/N{RESET}): ").strip().lower() == "y":
        name = input("File name (default substitution_results.txt): ").strip() or "substitution_results.txt"
        save_results(results, tokens, name if name.endswith(".txt") else name + ".txt")


if __name__ == "__main__":
    run()
