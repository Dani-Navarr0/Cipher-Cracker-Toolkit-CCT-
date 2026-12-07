"""Tool 12: Affine cipher, E(x) = a*x + b mod m.

Letters (as before): every valid key (a coprime to m, every b) of the alphabet
(A-Z or a custom one) is tried and ranked by n-gram score; characters outside
the alphabet are kept.

Numbers as letter positions (A=1 B=2 ...): every reading a*n + b mod m on A-Z
and on 25 letters without J, W or Q, ranked by caesar.rank_number_readings.

Scores use the session language's model (ngram_scoring.default_ngram_path:
English unless another language is set).
"""
import math

from caesar import ALPHABET, lay_over_numbers, reads_as_numbers, solve_numbers
from ngram_scoring import default_ngram_path, load_ngram_scores, score_text
from theme import RED, GREEN, YELLOW, GREY, RESET, banner
from utils.utils import calculate_ioc


def save_results_to_file(results, filename):
    """Write the ranked results to a text file: letter keys, or number readings
    (which carry their 'key' in words and no IoC)."""
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("Affine Cipher Brute-Force Results\n")
            f.write("===================================\n\n")
            for result in results:
                if 'key' in result:
                    f.write(f"Reading: {result['key']}\n")
                else:
                    f.write(f"Key: A={result['a']}, B={result['b']}\n")
                f.write(f"Alphabet: {result['alphabet']}\n")
                if 'ioc' in result:
                    f.write(f"IoC Score: {result['ioc']:.4f}\n")
                f.write(f"N-gram Score: {result.get('score', 0):.2f}\n")
                f.write(f"Decrypted: {result['plaintext']}\n")
                f.write("-" * 20 + "\n")
        print(f"{GREEN}Results successfully saved to {filename}{RESET}")
    except IOError as e:
        print(f"{RED}Error saving file: {e}{RESET}")

# --- AFFINE CORE FUNCTIONS ---
def get_alphabet(alphabet_str: str):
    alphabet = ''.join(dict.fromkeys(alphabet_str.upper())) # Remove duplicates
    return alphabet, {char: i for i, char in enumerate(alphabet)}


def _positions(ciphertext: str, alphabet_dict: dict) -> dict:
    """{character: alphabet position} for every distinct character of the
    ciphertext whose upper case is in the alphabet (looked up once per text)."""
    return {char: alphabet_dict[char.upper()] for char in set(ciphertext) if char.upper() in alphabet_dict}


def _decrypt(ciphertext: str, positions: dict, alphabet: str, mod_inv: int, b: int) -> str:
    """x = a^-1 * (y - b) mod m for the characters in ``positions`` (lower case
    stays lower case); every other character is kept."""
    m = len(alphabet)
    table = {}
    for char, y in positions.items():
        decrypted_char = alphabet[(mod_inv * (y - b)) % m]
        table[ord(char)] = decrypted_char.lower() if char.islower() else decrypted_char
    return ciphertext.translate(table)


def brute_force_affine(ciphertext: str, alphabet_str: str, expected_freqs):
    """Every valid key, ranked by n-gram score (lowest is best).
    ``expected_freqs``: the ngram_scoring.NgramModel to score with."""
    alphabet, alphabet_dict = get_alphabet(alphabet_str)
    m = len(alphabet)

    # Calculate all valid 'a' values (must be coprime to m)
    valid_a = [a for a in range(1, m) if math.gcd(a, m) == 1]
    total_keys = len(valid_a) * m

    print(f"\n{YELLOW}Alphabet Length (m): {m}{RESET}")
    print(f"{YELLOW}Valid multipliers (a): {len(valid_a)} (Coprimes of {m}){RESET}")
    print(f"{YELLOW}Total Keyspace: {total_keys} combinations{RESET}")
    print(f"{GREY}Executing brute force...{RESET}")

    positions = _positions(ciphertext, alphabet_dict)   # once per brute force, not once per key
    results = []
    for a in valid_a:
        mod_inv = pow(a, -1, m)
        for b in range(m):
            pt = _decrypt(ciphertext, positions, alphabet, mod_inv, b)
            if not pt: continue

            results.append({
                'a': a, 'b': b, 'alphabet': alphabet_str,
                'plaintext': pt, 'ioc': calculate_ioc(pt), 'score': score_text(pt, expected_freqs)
            })

    # Rank by N-gram score (lowest is best)
    results.sort(key=lambda x: x['score'])
    return results


def ask_filename():
    """The save prompt: a file name, or None when the results are not to be saved."""
    save = input(f"\n{GREY}Save results to file? (Y/N): {RESET}").strip().upper()
    if save != 'Y':
        return None
    return input(f"{GREY}Enter filename (default: affine_results.txt): {RESET}").strip() or "affine_results.txt"


def wants_numbers(ciphertext: str) -> bool:
    """Ask whether to read the numbers of ``ciphertext`` as letter positions:
    yes by default when the text reads as numbers, no otherwise."""
    if reads_as_numbers(ciphertext):
        answer = input(f"The text reads as numbers. Rank them as letter positions (A=1 B=2 ...)? "
                       f"({YELLOW}[Y]/n{RESET}): ").strip().lower()
        return answer != "n"
    answer = input(f"Read its numbers as letter positions (A=1 B=2 ...) instead? ({YELLOW}y/[N]{RESET}): ")
    return answer.strip().lower() == "y"


def run():
    banner("Affine Cipher", "E(x) = a*x + b mod m: every valid key ranked by n-gram score")

    ciphertext = input(f"{GREY}Enter ciphertext: {RESET}")
    if not ciphertext: return

    alphabet_input = input(f"{GREY}Enter custom alphabet (default: A-Z): {RESET}").upper().strip()
    alphabet_str = alphabet_input if alphabet_input else ALPHABET

    if any(char.isdecimal() for char in ciphertext) and wants_numbers(ciphertext):
        tokens, results = solve_numbers(ciphertext, affine=True, alphabet=alphabet_input, top=10)
        if results:
            filename = ask_filename()
            if filename:
                for result in results:
                    result['plaintext'] = lay_over_numbers(tokens, result['letters'])
                save_results_to_file(results, filename)
        return

    expected_freqs = load_ngram_scores(default_ngram_path())
    results = brute_force_affine(ciphertext, alphabet_str, expected_freqs)

    if results:
        print(f"\n{YELLOW}--- TOP 10 MATCHES ---{RESET}")
        for i, res in enumerate(results[:10]):
            print(f"Rank #{i+1}: Key: {YELLOW}A={res['a']}, B={res['b']}{RESET}")
            print(f"Scores: N-gram: {YELLOW}{res['score']:.2f}{RESET} | IoC: {YELLOW}{res['ioc']:.4f}{RESET}")
            print(f"Text: {res['plaintext'][:80]}...\n{GREY}{'-'*40}{RESET}")

        filename = ask_filename()
        if filename:
            save_results_to_file(results, filename)
    else:
        print(f"{RED}No solutions found.{RESET}")

if __name__ == "__main__":
    run()
