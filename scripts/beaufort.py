from typing import Dict
import os
from utils.utils import calculate_ioc, get_input_ciphertexts
import attack_support
from annealing import Schedule
from periodic_solver import CANNOT_START, solve_periodic
from ngram_scoring import default_ngram_path, load_ngram_scores, score_text
from theme import RED, YELLOW, BLUE, CYAN, GREY, RESET, banner

from ngram_scoring import word_list_path  # noqa: E402
dictionary_path = None  # None: the session language's list (ngram_scoring.word_list_path); a path overrides it
RESULTS_TITLE = "Beaufort Cipher Brute-Force Results"


def decrypt_beaufort(ciphertext: str, key: str, alphabet_str: str) -> str:
    """
    Beaufort Decryption: P = (K - C) mod m, m = the alphabet length
    (Vigenere is P = (C - K) mod m).
    """
    alphabet, alphabet_dict = attack_support.get_alphabet(alphabet_str)
    alphabet_length = len(alphabet)
    key_shifts = [alphabet_dict.get(k, 0) for k in key.upper() if k in alphabet_dict]
    if not key_shifts: return ciphertext
    
    plaintext = []
    key_index = 0
    for char in ciphertext:
        char_upper = char.upper()
        if char_upper in alphabet_dict:
            char_index = alphabet_dict[char_upper]
            shift = key_shifts[key_index % len(key_shifts)]
            # THE CORE MATH DIFFERENCE FOR BEAUFORT:
            decrypted_char = alphabet[(shift - char_index + alphabet_length) % alphabet_length]
            plaintext.append(decrypted_char.lower())
            key_index += 1
        else:
            plaintext.append(char.lower())
    return ''.join(plaintext)


def beaufort_rule(c: int, k: int, m: int) -> int:
    """Beaufort decryption for alphabet indices (same maths as decrypt_beaufort): P = K - C."""
    return (k - c) % m


# The dictionary attack runs decrypt_beaufort's rule in C (attack_support).
attack_support.register_kernel(decrypt_beaufort, beaufort_rule)


def run_dictionary_attack(ciphertext: str, alphabet_str: str, expected_freqs, config: Dict):
    """Every word of the word list as the key (attack_support.dictionary_attack)."""
    return attack_support.dictionary_attack(decrypt_beaufort, word_list_path(dictionary_path), ciphertext, alphabet_str,
                                            expected_freqs, config)


def run_simulated_annealing_attack(ciphertext: str, alphabet_str: str, expected_freqs, config: Dict):
    """Anneal the key with the shared engine (geometric 20 -> 0.1 schedule).

    The previous loop started at temperature 1000 with linear cooling, which
    accepts nearly every move until the last ~2% of iterations.
    """
    key_length = config.get('key_length', 5)
    iterations = config.get('iterations', 200000)
    restarts = config.get('restarts', 3)

    print(f"\n{BLUE}--- Simulated Annealing (Key Len: {key_length}, {restarts} restarts x {iterations:,} steps) ---{RESET}")
    alphabet, _ = attack_support.get_alphabet(alphabet_str)
    results = solve_periodic(
        ciphertext, alphabet, alphabet, key_length,
        beaufort_rule, expected_freqs, Schedule(iterations), restarts=restarts,
    )
    if results is None:
        print(f"{RED}{CANNOT_START}{RESET}")
        return []

    best_key = results[0][0]
    best_plaintext = decrypt_beaufort(ciphertext, best_key, alphabet_str).upper()
    best_score = score_text(best_plaintext, expected_freqs)
    print("\n" + "="*60)
    print(f"Final Best Key: {YELLOW}{best_key}{RESET}")
    print(f"N-gram Score: {YELLOW}{best_score:.2f}{RESET} (lower is better)")
    print(f"IoC: {YELLOW}{calculate_ioc(best_plaintext):.4f}{RESET}")
    print(f"Text: {best_plaintext}")
    if len(results) > 1:
        print(f"{GREY}Restart keys: {', '.join(key for key, _, _ in results)}{RESET}")

    return [{'key': best_key, 'plaintext': best_plaintext, 'bigram_score': best_score}]

def run_direct_decrypt(ciphertext: str, alphabet_str: str, config: Dict):
    key = config.get('key', '')
    if not key:
        print(f"{RED}Key not provided.{RESET}")
        return []
    
    plaintext = decrypt_beaufort(ciphertext, key, alphabet_str)
    print(f"\nKey: {YELLOW}{key}{RESET}")
    print(f"Plaintext: {plaintext}")
    
    return [{'key': key, 'plaintext': plaintext}]

# --- MAIN APPLICATION ---
def run():
    banner("Beaufort Cipher", "P = K - C: dictionary, annealing and direct decryption")
    
    ciphertexts = get_input_ciphertexts(prompt="Enter ciphertext")
    if not ciphertexts:
        print(f"{RED}No input provided.{RESET}")
        return

    alphabet_input = input(f"Enter alphabet(s) separated by commas (default: {RED}A-Z{RESET}): ").upper()
    if alphabet_input:
        alphabet_strs = [a.strip() for a in alphabet_input.split(",") if a.strip()]
    else:
        alphabet_strs = ["ABCDEFGHIJKLMNOPQRSTUVWXYZ"]

    # Every attack scores with the session language's default model.
    expected_freqs = load_ngram_scores(default_ngram_path())

    while True:
        print(f"\n{GREY}Current Configuration:{RESET}")
        print(f"  Ciphertexts loaded: {YELLOW}{len(ciphertexts)}{RESET}")
        print(f"  Active Alphabet(s): {YELLOW}{', '.join(alphabet_strs)}{RESET}")
        
        print(f"\n{GREY}Select Action:{RESET}")
        print(f"  ({YELLOW}1{RESET}) Direct Decryption (Known Key)")
        print(f"  ({YELLOW}2{RESET}) Dictionary Attack (Key is an English word)")
        print(f"  ({YELLOW}3{RESET}) Simulated Annealing (Unknown Key of known length)")
        print(f"  ({YELLOW}C{RESET}) Change Ciphertext(s)")
        print(f"  ({YELLOW}A{RESET}) Change/Add Alphabet(s)")
        print(f"  ({YELLOW}Q{RESET}) Quit to Main Menu")
        mode = input(">> ").strip().upper()

        if mode == 'Q':
            print(f"{YELLOW}Returning to main menu...{RESET}")
            break
            
        elif mode == 'C':
            new_ciphers = get_input_ciphertexts(prompt="Enter new ciphertext")
            if new_ciphers:
                ciphertexts = new_ciphers
            continue
            
        elif mode == 'A':
            new_alphas = input(f"Enter alphabet(s) separated by commas: ").upper()
            if new_alphas:
                alphabet_strs = [a.strip() for a in new_alphas.split(",") if a.strip()]
            continue
            
        elif mode not in ['1', '2', '3']:
            print(f"{RED}Invalid selection.{RESET}")
            continue

        config = {}
        if mode == '1':
            config['key'] = input("Enter the decryption key: ").upper().strip()
            
        elif mode == '2':
            phrases_in = input("Enter required plaintext words/phrases (comma-separated, optional): ").upper()
            config['target_phrases'] = [p.strip() for p in phrases_in.split(",")] if phrases_in else []
            
            keys_in = input("Enter specific keys to prioritize (comma-separated, optional): ").upper()
            config['specific_keys'] = [k.strip() for k in keys_in.split(",")] if keys_in else []
            
            min_ioc = input(f"Enter min IoC (default: {YELLOW}0.065{RESET}): ")
            config['min_ioc'] = float(min_ioc) if min_ioc else 0.065
            
            max_ioc = input(f"Enter max IoC (default: {YELLOW}0.070{RESET}): ")
            config['max_ioc'] = float(max_ioc) if max_ioc else 0.070
            
            len_filter = input(f"Enter exact key lengths to test (comma-separated), '{YELLOW}K{RESET}' to auto-detect with Kasiski, or blank for all: ").strip().upper()
            if len_filter == 'K':
                config['use_kasiski'] = True
            elif len_filter:
                try:
                    config['allowed_lengths'] = [int(x.strip()) for x in len_filter.split(",")]
                except ValueError:
                    print(f"{RED}Invalid lengths. Will test all dictionary words.{RESET}")
            
        elif mode == '3':
            try:
                kl = input("Enter exact key length: ")
                config['key_length'] = int(kl)
                iters = input(f"Enter iterations (default: {YELLOW}200,000{RESET}): ")
                config['iterations'] = int(iters) if iters else 200000
            except ValueError:
                print(f"{RED}Invalid integer input.{RESET}")
                continue

        print(f"\n{BLUE}=== Starting Batch Processing ({len(ciphertexts)} item(s), {len(alphabet_strs)} alphabet(s)) ==={RESET}")
        
        for i, ciphertext in enumerate(ciphertexts):
            display_sample = ciphertext.replace("\n", "")[:40]
            print(f"\n{GREY}Input #{i+1}: {display_sample}...{RESET}")
            
            all_results_for_input = []
            
            for alphabet_str in alphabet_strs:
                if len(alphabet_strs) > 1:
                    print(f"\n{CYAN}>>> Testing Alphabet: {alphabet_str} <<<{RESET}")
                    
                results = None
                if mode == '1':
                    results = run_direct_decrypt(ciphertext, alphabet_str, config)
                elif mode == '2':
                    results = run_dictionary_attack(ciphertext, alphabet_str, expected_freqs, config)
                elif mode == '3':
                    results = run_simulated_annealing_attack(ciphertext, alphabet_str, expected_freqs, config)
                    
                if results:
                    for r in results:
                        r['alphabet_used'] = alphabet_str
                    all_results_for_input.extend(results)
                    
            if all_results_for_input:
                save = input(f"\nSave {len(all_results_for_input)} results for Input #{i+1} to a .txt file? ({YELLOW}Y/N{RESET}): ").strip().upper()
                if save == 'Y':
                    filename = input(f"Enter filename (default: beaufort_results_{i+1}.txt): ").strip()
                    if not filename:
                        filename = f"beaufort_results_{i+1}.txt"
                    if not filename.endswith('.txt'):
                        filename += '.txt'
                    attack_support.save_results(all_results_for_input, filename, RESULTS_TITLE, "N-gram Score")
                
        print(f"\n{GREY}Batch processing complete.{RESET}")

if __name__ == "__main__":
    run()