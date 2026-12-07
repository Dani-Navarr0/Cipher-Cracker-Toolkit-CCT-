from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict
import compute
from annealing import Schedule
from attack_support import highlight_phrases
from periodic_solver import CANNOT_START, MAX_ALPHABET, solve_periodic
from native import periodic_engine
from ngram_scoring import DEFAULT_NGRAM_SIZE, default_ngram_path, load_ngram_scores, select_ngram_path
from theme import RED, GREEN, YELLOW, BLUE, GREY, RESET, banner
from utils import utils   # utils.calculate_ioc is the toolkit's text IoC



# --- GRONSFELD CORE FUNCTIONS ---
def gronsfeld_decrypt(ciphertext: str, key: str, alphabet: str) -> str:
    decrypted_text = []
    key_length = len(key)
    alphabet_length = len(alphabet)
    key_digits = [int(d) for d in key]

    key_position = 0  # Advances only on enciphered letters, not spaces/punctuation.
    for char in ciphertext:
        char_upper = char.upper()
        if char_upper in alphabet:
            char_index = alphabet.index(char_upper)
            shift = key_digits[key_position % key_length]
            key_position += 1
            decrypted_index = (char_index - shift + alphabet_length) % alphabet_length
            decrypted_char = alphabet[decrypted_index]
            decrypted_text.append(decrypted_char.lower())
        else:
            decrypted_text.append(char.lower())
    return ''.join(decrypted_text)

# --- EXHAUSTIVE ATTACK ---
KEEP_PER_BATCH = 50


def _exhaustive_context(ciphertext: str, alphabet: str, expected_freqs, known):
    """The ciphertext prepared for the C exhaustive search, mirroring
    gronsfeld_decrypt for any alphabet of 1-256 characters: a character whose
    upper case is found in the alphabet is decrypted (P = C - digit modulo the
    alphabet length; the key advances) and comes out as alphabet[p].lower();
    any other character passes through in lower case. Known words: any one of
    them (lower case) found in that text keeps the row."""
    m = len(alphabet)
    if not 1 <= m <= MAX_ALPHABET:
        raise ValueError(f"The exhaustive search needs an alphabet of 1 to {MAX_ALPHABET} characters.")
    pieces = []
    for char in ciphertext:
        char_upper = char.upper()
        pieces.append(alphabet.index(char_upper) if char_upper in alphabet else char.lower())
    table = bytes((c - digit) % m for digit in range(10) for c in range(m))
    return periodic_engine.TextContext(pieces, table, 10, [char.lower() for char in alphabet], expected_freqs,
                                       phrases=[word.lower() for word in known or ()], phrase_all=False)


def process_exhaustive_batch(args):
    """Keys start..end-1 (as zero-padded digits), searched in C
    (cct_periodic_exhaustive). Returns the rows matching a known word plus the
    best KEEP_PER_BATCH others by n-gram cost (lower is better), as dicts
    {key, decrypted, ioc, score}, so memory stays flat for any key length."""
    ciphertext, alphabet, start, end, key_length, expected_freqs, known = args
    context = _exhaustive_context(ciphertext, alphabet, expected_freqs, known)
    matched, kept = [], []
    # A number longer than key_length digits is its own (longer) key, as str(number).zfill(key_length).
    width = max(1, key_length)
    while start < end:
        stop = min(end, 10 ** width)
        if start < stop:
            found, best = periodic_engine.exhaustive(context, width, 10, start, stop - start, KEEP_PER_BATCH)
            matched += found
            kept += best
            start = stop
        width += 1
    kept = sorted(kept, key=lambda row: (row[1], row[0]))[:KEEP_PER_BATCH]
    rows = []
    for number, score, ioc in matched + kept:
        key = str(number).zfill(key_length)
        rows.append({'key': key, 'decrypted': gronsfeld_decrypt(ciphertext, key, alphabet), 'ioc': ioc,
                     'score': score})
    return rows

def run_exhaustive_attack(ciphertext: str, alphabet: str, expected_freqs: Dict):
    print(f"\n{BLUE}--- Exhaustive Brute-Force Attack ---{RESET}")
    try:
        key_length = int(input("Enter the exact key length to test (e.g., 5): "))
        if key_length <= 0 or key_length > 8:
            print(f"{RED}Key length must be between 1 and 8.{RESET}")
            return
    except ValueError:
        return

    known_text = input(f"Enter known plaintext words for sorting/highlighting (comma-separated): ").upper()
    known_plaintexts = [word.strip() for word in known_text.split(',')] if known_text.strip() else []

    if not 1 <= len(alphabet) <= MAX_ALPHABET:
        print(f"{RED}The exhaustive search needs an alphabet of 1 to {MAX_ALPHABET} characters.{RESET}")
        return

    total_combinations = 10 ** key_length
    batch_size = max(1000, total_combinations // 100)
    batches = [(start, min(start + batch_size, total_combinations))
               for start in range(0, total_combinations, batch_size)]
    workers = compute.workers(len(batches))
    print(f"\n{YELLOW}Trying all {total_combinations:,} possible {key_length}-digit keys "
          f"({workers} thread(s), C engine)...{RESET}")

    results = []
    executor = ThreadPoolExecutor(max_workers=workers)
    futures = [executor.submit(process_exhaustive_batch, (
        ciphertext, alphabet, start, end, key_length, expected_freqs, known_plaintexts)) for start, end in batches]
    try:
        for i, future in enumerate(as_completed(futures)):
            results.extend(future.result())
            print(f"Progress: {(i + 1) / len(futures):.1%}", end='\r')
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Interrupted; ranking the batches finished so far.{RESET}")
    finally:
        executor.shutdown(wait=True, cancel_futures=True)

    if results:
        for r in results: r['matched_phrases'] = [w for w in known_plaintexts if w.lower() in r['decrypted']]
        results.sort(key=lambda x: (-(len(x['matched_phrases'])), x['score'], -x['ioc']))
        
        print(f"\n{YELLOW}--- TOP 10 RANKED SOLUTIONS ---{RESET}")
        for i, result in enumerate(results[:10]):
            phrase_marker = f" {GREEN}({len(result['matched_phrases'])} words matched){RESET}" if result['matched_phrases'] else ""
            highlighted = highlight_phrases(result['decrypted'], result['matched_phrases'], ignore_spaces=False)
            print(f"{GREY}-{'':-^50}{RESET}")
            print(f"Rank #{i+1}: Key: {YELLOW}{result['key']}{RESET}{phrase_marker}")
            print(f"Scores: N-gram: {YELLOW}{result['score']:.2f}{RESET} | IoC: {YELLOW}{result['ioc']:.4f}{RESET}")
            print(f"Decrypted: {highlighted}")
    else:
        print(f"\n{RED}NO SOLUTIONS FOUND{RESET}")

# --- SIMULATED ANNEALING ATTACK ---
def run_simulated_annealing_attack(ciphertext: str, alphabet: str, config: Dict):
    """Anneal the numeric key with the shared engine (geometric 20 -> 0.1).
    The model is config['ngram_path'] if given, else the session language's
    default model of config['ngram_size'] n-grams (ngram_scoring.default_ngram_path).

    The previous loop started at temperature 1000 on a 0-255 cost scale, so
    most of its iterations were a random walk.
    """
    key_length = config.get('key_length', 5)
    iterations = config.get('iterations', 200000)
    restarts = config.get('restarts', 5)
    scoring_mode = config.get('scoring_mode', '3')
    ioc_range = (config.get('min_ioc', 0.060), config.get('max_ioc', 0.070))
    model = load_ngram_scores(config.get('ngram_path')
                              or default_ngram_path(config.get('ngram_size', DEFAULT_NGRAM_SIZE)))

    label = 'Combined' if scoring_mode == '3' else 'IoC' if scoring_mode == '2' else 'N-Gram'
    print(f"\n{BLUE}--- Simulated Annealing Engine ({label} Scoring, {restarts} restarts x {iterations:,} steps) ---{RESET}")
    if scoring_mode in ['2', '3']:
        print(f"{GREY}Target IoC Range: {ioc_range[0]:.4f} - {ioc_range[1]:.4f}{RESET}")

    results = solve_periodic(
        ciphertext, alphabet, "0123456789", key_length,
        lambda c, d, m: (c - d) % m,            # Gronsfeld: P = C - digit
        model, Schedule(iterations), restarts=restarts,
        ioc_range=ioc_range, scoring_mode=scoring_mode,
    )
    if results is None:
        print(f"{RED}{CANNOT_START}{RESET}")
        return

    print("\n" + "="*80)
    print(f"\n{YELLOW}--- TOP RANKED SOLUTIONS (one per restart) ---{RESET}")
    seen = set()
    for rank, (key, fitness, _) in enumerate(results, start=1):
        if key in seen:
            continue
        seen.add(key)
        text = gronsfeld_decrypt(ciphertext, key, alphabet)
        print(f"Rank #{rank}: Key: {YELLOW}{key}{RESET} | Fitness: {YELLOW}{fitness:.2f}{RESET} (higher is better) | IoC: {YELLOW}{utils.calculate_ioc(text):.4f}{RESET}")
        print(f"Text: {text.lower()}")
        print("-" * 60)

# --- MAIN APPLICATION ---
def run_direct_decrypt(ciphertext: str, alphabet: str):
    print(f"\n{BLUE}--- Direct Decryption ---{RESET}")
    key = input("Enter the numeric key: ")
    if not key.isdigit():
        print(f"{RED}Invalid key.{RESET}")
        return
    print(f"\nKey: {YELLOW}{key}{RESET}\nDecrypted: {gronsfeld_decrypt(ciphertext, key, alphabet)}")

def run():
    banner("Gronsfeld Cipher", "Vigenere variant with a numeric key")
    ciphertext = input("\nEnter the ciphertext: ").upper()
    alphabet = input(f"Enter custom alphabet (default: {RED}A-Z{RESET}): ").upper() or "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    
    expected_freqs = load_ngram_scores(default_ngram_path())   # the session language's default model

    while True:
        print(f"\n{GREY}{'-'*50}{RESET}")
        print("Select an attack mode:")
        print(f"  ({YELLOW}1{RESET}) Direct Decryption (Known Key)")
        print(f"  ({YELLOW}2{RESET}) Exhaustive Attack (Key Length <= 8)")
        print(f"  ({YELLOW}3{RESET}) Simulated Annealing (Unknown Key of any length)")
        print(f"  ({YELLOW}4{RESET}) Exit")
        choice = input(">> ")

        if choice == '1':
            run_direct_decrypt(ciphertext, alphabet)
        elif choice == '2':
            run_exhaustive_attack(ciphertext, alphabet, expected_freqs)
        elif choice == '3':
            config = {}
            config['key_length'] = int(input("Enter exact key length: "))
            
            print(f"\n{GREY}Select Ranking/Optimization Metric:{RESET}")
            print(f"  ({YELLOW}1{RESET}) Pure N-Grams")
            print(f"  ({YELLOW}2{RESET}) Pure English IoC Range (Best for Outer-Layer Double Ciphers)")
            print(f"  ({YELLOW}3{RESET}) Combined (N-Grams weighted by IoC Range) [Recommended]")
            config['scoring_mode'] = input(">> ").strip() or '3'
            
            if config['scoring_mode'] in ['1', '3']:
                # English sizes 2-6 keep their numbers; other languages and model files are numbered from 7.
                config['ngram_path'] = select_ngram_path(DEFAULT_NGRAM_SIZE)

            if config['scoring_mode'] in ['2', '3']:
                config['min_ioc'] = float(input(f"Enter target MIN IoC (default {YELLOW}0.060{RESET}): ") or 0.060)
                config['max_ioc'] = float(input(f"Enter target MAX IoC (default {YELLOW}0.070{RESET}): ") or 0.070)
                
            config['iterations'] = int(input(f"Enter iterations (default {YELLOW}200,000{RESET}): ") or 200000)
            run_simulated_annealing_attack(ciphertext, alphabet, config)
        elif choice == '4':
            break

if __name__ == "__main__":
    run()