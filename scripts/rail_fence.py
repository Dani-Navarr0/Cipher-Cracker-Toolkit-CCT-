"""Rail fence (zig-zag) transposition: decrypt with a known key, or try every
rail count and starting offset (also on the reversed text) and rank the
readings by n-gram fitness.

The offset is where on the zig-zag the first letter sits (0 = top rail,
going down); some variants start part-way through a cycle.

A rail fence moves characters, not only letters: the menu transposes every
character except whitespace (digits, signs and punctuation move with the
letters and keep their place in each reading), and only the letters A-Z are
scored.
"""
from theme import BOLD, CYAN, GREEN, GREY, RED, RESET, YELLOW, banner, option


def rail_order(length, rails, offset=0):
    """Plaintext position of each ciphertext position (rails read top to bottom)."""
    if rails < 2:
        return list(range(length))
    cycle = 2 * (rails - 1)
    rows = []
    for position in range(length):
        phase = (position + offset) % cycle
        rows.append(phase if phase < rails else cycle - phase)
    return sorted(range(length), key=lambda position: (rows[position], position))


def decrypt_rail_fence(ciphertext, rails, offset=0):
    """Decrypt any sequence of characters (no marker characters are used, so
    every symbol, '*' included, survives)."""
    if rails <= 1:
        return ciphertext
    plain = [""] * len(ciphertext)
    for cipher_position, plain_position in enumerate(rail_order(len(ciphertext), rails, offset)):
        plain[plain_position] = ciphertext[cipher_position]
    return "".join(plain)


def encrypt_rail_fence(plaintext, rails, offset=0):
    if rails <= 1:
        return plaintext
    return "".join(plaintext[position] for position in rail_order(len(plaintext), rails, offset))


def rank_all(letters, max_rails, fitness):
    """Every rail count 2..max_rails and every offset, on the text and on its
    reverse, scored in C (``fitness``: an annealing.Fitness, normally
    cipher_profile.fitness_function()). The text may hold any characters:
    the letters A-Z/a-z are scored, every other character is moved but not
    scored. Returns every reading, best first:
    (fitness, rails, offset, text reversed, plaintext); ties keep the order
    text forwards then reversed, rails, offset."""
    from native.screens import FORWARD, READ, REVERSED, ZIGZAG, Sources, record_of, symbol_codes
    codes, shown, decode = symbol_codes(letters)
    n = len(codes)
    sources = Sources(n)
    keys = []
    for rails in range(2, max_rails + 1):
        for offset in range(2 * (rails - 1)):
            sources.add(ZIGZAG, (rails, offset), directions=READ, meta=("rail_fence", rails, offset))
            keys.append((rails, offset))
    results = []
    for reverse, text in ((False, FORWARD), (True, REVERSED)):
        _, scored = sources.score(codes, fitness, text=text)
        plains = sources.plain(shown, [ident for _, ident in scored])
        results += [(score, *keys[record_of(ident)], reverse, decode(plain))
                    for (score, ident), plain in zip(scored, plains)]
    results.sort(key=lambda result: -result[0])
    return results


def prepare(text):
    """The characters the rail fence moves: every character except whitespace,
    in upper case like the letters-only menu showed them (the case is kept when
    upper-casing would change the length, as 'ß' -> 'SS' does). Returns
    (text, number of letters A-Z)."""
    text = "".join(text.split())
    upper = text.upper()
    if len(upper) == len(text):
        text = upper
    return text, sum(1 for ch in text if "A" <= ch <= "Z" or "a" <= ch <= "z")


def run():
    banner("Rail Fence Cipher", "Zig-zag transposition: decrypt, or rank every rail count and offset")
    option(1, "Rank every rail count and offset", "(recommended for an unknown key)")
    option(2, "Decrypt with a known number of rails")
    option(3, "Encrypt")
    mode = input("Select (Enter = 1): ").strip() or "1"
    raw = input(f"{GREY}Enter ciphertext: {RESET}") if mode != "3" else input(f"{GREY}Enter plaintext: {RESET}")
    text, letters = prepare(raw)
    if mode in ("2", "3") and len(text) < 3:
        print(f"{RED}Need at least 3 characters (spaces do not count).{RESET}")
        return
    if mode not in ("2", "3") and letters < 3:
        print(f"{RED}Need at least 3 letters.{RESET}")
        return
    if letters != len(text):
        print(f"{GREY}{len(text) - letters} characters that are not letters A-Z (digits, signs, punctuation, "
              f"accented letters) are moved with the {letters} letters and keep their place; only the letters "
              f"A-Z are scored.{RESET}")

    if mode in ("2", "3"):
        try:
            rails = int(input("Number of rails: ").strip())
            offset = int(input("Starting offset (Enter = 0): ").strip() or 0)
        except ValueError:
            print(f"{RED}Not a number.{RESET}")
            return
        result = (encrypt_rail_fence if mode == "3" else decrypt_rail_fence)(text, rails, offset)
        print(f"\n{GREEN}{result}{RESET}")
        return

    import cipher_profile as cp
    from ngram_scoring import current_language
    default_max = min(40, len(text) - 1)
    answer = input(f"Most rails to try (Enter = {YELLOW}{default_max}{RESET}): ").strip()
    max_rails = min(int(answer), len(text) - 1) if answer.isdigit() and int(answer) >= 2 else default_max
    results = rank_all(text, max_rails, cp.fitness_function())
    refs = cp.references(letters) if letters >= cp.MIN_LETTERS else None
    print(f"\n{BOLD}Best readings of {len(results):,}{RESET} {GREY}(rails 2-{max_rails}, every offset, "
          f"text forwards and reversed; higher fitness = more {current_language().capitalize()}){RESET}")
    for rank, (score, rails, offset, reverse, plain) in enumerate(results[:10], start=1):
        verdict = cp.judge(score, refs) if refs else ""
        colour = GREEN if verdict.startswith("reads") else YELLOW if verdict.startswith("partly") else GREY
        detail = f"{rails} rails" + (f", offset {offset}" if offset else "") + (", text reversed" if reverse else "")
        print(f"{rank:>2}. {CYAN}{detail:<28}{RESET} fitness {score:6.1f}{colour}{f' [{verdict}]' if verdict else ''}"
              f"{RESET}")
        print(f"    {plain}")


if __name__ == "__main__":
    run()
