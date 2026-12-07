"""Tool 4: Kasiski examination: distances between repeated sequences of
symbols point to a periodic key length. Works on any symbols: letters,
digits, signs or whole numbers (symbols.py reads them)."""
import math
from collections import Counter

import symbols as sy
from theme import GREEN, GREY, RED, RESET, YELLOW, banner


def get_factors(n):
    """All factors of n except 1 (n itself included)."""
    factors = set()
    for i in range(2, int(math.sqrt(n)) + 1):
        if n % i == 0:
            factors.add(i)
            factors.add(n // i)
    if n > 1:
        factors.add(n)
    return sorted(factors)


def find_repeating_sequences(codes: bytes, min_length=3, max_length=6):
    """{sequence (bytes of symbol codes): positions} for every sequence of
    min_length..max_length symbols that occurs more than once, longest first,
    skipping a sequence that lies inside a longer repeated one."""
    sequences = {}
    for length in range(max_length, min_length - 1, -1):
        for i in range(len(codes) - length + 1):
            seq = codes[i:i + length]
            if seq in sequences or any(seq in longer for longer in sequences if len(longer) > length):
                continue
            positions, start = [], 0
            while (pos := codes.find(seq, start)) != -1:
                positions.append(pos)
                start = pos + 1
            if len(positions) > 1:
                sequences[seq] = positions
    return sequences


def analyze_kasiski(ciphertext: str, symbols: bool = False):
    """The full examination of ``ciphertext``; returns the likely key lengths.
    By default only the letters A-Z count (a periodic key skips other
    characters: tools 22-24 call this); ``symbols`` counts every symbol
    (letters, digits, signs or numbers), for ciphers written with them."""
    print(f"\n{YELLOW}--- Kasiski Examination ---{RESET}")
    if not symbols:
        ciphertext = "".join(ch for ch in ciphertext.upper() if "A" <= ch <= "Z")
    tokens = sy.tokenize(ciphertext)
    sequences = find_repeating_sequences(tokens.codes)
    if not sequences:
        print(f"{RED}No repeating sequences found. Kasiski method cannot be applied.{RESET}")
        return []
    joiner = "" if all(len(s) == 1 for s in tokens.alphabet) else "."
    distances = []
    print(f"{GREY}Found Repeating Sequences:{RESET}")
    print(f"{'Sequence':<10} | {'Count':<5} | {'Positions'}")
    print("-" * 50)
    # Every repeated sequence counts in the statistics; only the display is capped.
    for shown, (seq, positions) in enumerate(sequences.items()):
        if shown < 10:
            print(f"{GREEN}{joiner.join(tokens.alphabet[c] for c in seq):<10}{RESET} | {len(positions):<5} | {positions}")
        distances += [b - a for a, b in zip(positions, positions[1:])]
    factor_counts = Counter(f for distance in distances for f in get_factors(distance))
    print(f"\n{YELLOW}Likely Key Lengths (Based on factor frequency):{RESET}")
    print(f"{'Key Length':<12} | {'Occurrences (Factor Score)'}")
    print("-" * 50)
    # Lengths above 20 are rare for classical periodic ciphers.
    likely_lengths = []
    top_count = factor_counts.most_common(1)[0][1] if factor_counts else 0
    for factor, count in factor_counts.most_common():
        if 2 <= factor <= 20:
            color = GREEN if count > top_count * 0.7 else YELLOW
            print(f"{color}{factor:<12}{RESET} | {count}")
            likely_lengths.append(factor)
    return likely_lengths


def run():
    banner("Kasiski Examination", "Repeated sequences reveal the key length")
    ciphertext = input(f"{GREY}Enter ciphertext (e.g., from a Vigenère cipher): {RESET}")
    if not ciphertext:
        return
    symbols = False
    if not sy.tokenize(ciphertext).is_letters():
        symbols = input(f"The text has digits or signs. Count ({YELLOW}1{RESET}) every symbol [default] or "
                        f"({YELLOW}2{RESET}) only the letters A-Z (a periodic key that skips them): ").strip() != "2"
    analyze_kasiski(ciphertext, symbols)


if __name__ == "__main__":
    run()
