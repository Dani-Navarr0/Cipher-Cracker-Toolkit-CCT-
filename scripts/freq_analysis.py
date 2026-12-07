"""Tool 3: frequency analysis of a ciphertext's symbols (letters, digits,
signs or whole numbers, as symbols.py reads them): counts, the deviation from
English for a letter text or a rank comparison with English letters for other
symbols, and the commonest bigrams and trigrams inside words."""
from collections import Counter

import symbols as sy
from ngram_scoring import ENGLISH_FREQUENCIES
from theme import GREY, RED, RESET, YELLOW, banner

ENGLISH = dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ENGLISH_FREQUENCIES))


def ngram_counts(tokens: sy.Tokens, size: int) -> Counter:
    """Counts of the n-grams of symbols inside the words of the text."""
    counts = Counter()
    for word in tokens.words():
        for i in range(len(word) - size + 1):
            counts[word[i:i + size]] += 1
    return counts


def analyze_frequency(text):
    """(report, deviation): the report of ``text``'s symbols, and for a letter
    text the summed absolute deviation from English letter frequencies (lower
    is more English-like; infinity for other symbols or an empty text)."""
    tokens = sy.tokenize(text)
    if not len(tokens):
        return f"{RED}No symbols to analyze{RESET}", float('inf')
    total = len(tokens)
    joiner = "" if all(len(s) == 1 for s in tokens.alphabet) else "."
    report = [f"\n{YELLOW}Frequency Analysis{RESET}", f"{GREY}-{RESET}" * 50,
              f"{'Character':<10}{'Count':<10}{'Frequency %':<15}{'Bar Chart'}", f"{GREY}-{RESET}" * 50]
    counts = sy.symbol_counts(tokens)
    for symbol, count in counts:
        percentage = count / total * 100
        report.append(f"{symbol:<10}{count:<10}{percentage:.2f}%{'':<10}{RED}{'█' * (int(percentage) * 2)}{RESET}")
    report += [f"{GREY}-{RESET}" * 50,
               f"Total {'letters' if tokens.is_letters() else 'symbols'} analyzed: {YELLOW}{total}{RESET}"
               + ("" if tokens.is_letters() else f" ({tokens.describe()})")]
    deviation = float('inf')
    if tokens.is_letters():
        report += [f"\n{YELLOW}Deviation from Standard English{RESET}",
                   f"{'Character':<10}{'Text %':<15}{'English %':<15}{'Deviation'}", f"{GREY}-{RESET}" * 50]
        text_freq = {symbol: count / total * 100 for symbol, count in counts}
        deviation = 0.0
        for letter in sorted(ENGLISH):
            diff = text_freq.get(letter, 0) - ENGLISH[letter]
            deviation += abs(diff)
            color = RED if abs(diff) > 3 else YELLOW if abs(diff) > 1.5 else RESET
            report.append(f"{letter:<10}{text_freq.get(letter, 0):.2f}%{'':<10}{ENGLISH[letter]:.2f}%{'':<10}"
                          f"{color}{diff:+.2f}%{RESET}")
    else:
        english_order = sorted(ENGLISH, key=lambda letter: -ENGLISH[letter])
        pairs = [f"{symbol}={letter}" for (symbol, _), letter in zip(counts, english_order)]
        report += [f"\n{YELLOW}Rank comparison with English letters{RESET} "
                   f"{GREY}(a first guess for a substitution; other languages rank differently){RESET}",
                   "  " + "  ".join(pairs)]
    report.append(f"\n{YELLOW}Common Bigrams and Trigrams{RESET}")
    for size, name in ((2, "Bigrams"), (3, "Trigrams")):
        top = ngram_counts(tokens, size).most_common(8)
        report.append(f"Top {name}: " + ", ".join(f"{RED}{joiner.join(tokens.alphabet[c] for c in gram)}{RESET}({n})"
                                                  for gram, n in top))
    return "\n".join(report) + "\n", deviation


def run():
    banner("Frequency Analysis", "Symbol, bigram and trigram statistics vs English")
    input_string = input(f"{GREY}Enter ciphertext: {RESET}")
    if not len(sy.tokenize(input_string)):
        print(f"{RED}Error: no letters, digits or signs in the input.{RESET}")
        return
    analysis_text, total_deviation = analyze_frequency(input_string)
    print(analysis_text)
    if total_deviation != float('inf'):
        print(f"{GREY}Total Deviation Score:{RESET} {YELLOW}{total_deviation:.2f}{RESET}")


if __name__ == "__main__":
    run()
