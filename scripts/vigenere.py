from typing import Dict, Tuple
import math
import os
import time
from pathlib import Path
from utils.utils import calculate_ioc, get_input_ciphertexts
import attack_support
from annealing import Schedule
from periodic_solver import CANNOT_START, solve_periodic
from ngram_scoring import (
    add_spaces,
    default_ngram_path,
    load_ngram_scores,
    load_spacing_model,
    select_ngram_path,
    select_spacing_model_path,
)
from theme import RED, GREEN, YELLOW, BLUE, CYAN, GREY, RESET, banner

from ngram_scoring import word_list_path  # noqa: E402
dictionary_path = None  # None: the session language's list (ngram_scoring.word_list_path); a path overrides it
RESULTS_TITLE = "Vigenere Cipher Brute-Force Results"


def parse_key_length_input(user_input: str, default: int = 5) -> Tuple[int, int]:
    """Parses single integer '5' or range '3-10'."""
    user_input = user_input.strip()
    if not user_input:
        return default, default
    if "-" in user_input:
        parts = user_input.split("-")
        try:
            k1, k2 = int(parts[0].strip()), int(parts[1].strip())
            return max(1, min(k1, k2)), max(1, max(k1, k2))
        except ValueError:
            pass
    elif user_input.isdigit():
        val = int(user_input)
        return max(1, val), max(1, val)
    return default, default

def decrypt_vigenere(ciphertext: str, key: str, alphabet_str: str) -> str:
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
            decrypted_char = alphabet[(char_index - shift + alphabet_length) % alphabet_length]
            plaintext.append(decrypted_char.lower())
            key_index += 1
        else:
            plaintext.append(char.lower())
    return ''.join(plaintext)


def vigenere_rule(c: int, k: int, m: int) -> int:
    """Vigenere decryption for alphabet indices (same maths as decrypt_vigenere)."""
    return (c - k) % m


# The dictionary attack runs decrypt_vigenere's rule in C (attack_support).
attack_support.register_kernel(decrypt_vigenere, vigenere_rule)


def run_dictionary_attack(ciphertext: str, alphabet_str: str, expected_freqs, config: Dict):
    """Every word of the word list as the key (attack_support.dictionary_attack)."""
    return attack_support.dictionary_attack(decrypt_vigenere, word_list_path(dictionary_path), ciphertext, alphabet_str,
                                            expected_freqs, config)


def schedule_from_levels(starting_temp: float, cooling_rate: float, steps_per_temp: int) -> Schedule:
    """The tool's (starting temperature, cooling rate, steps per temperature)
    as the shared geometric schedule: the same number of moves the old
    level-by-level loop made (steps_per_temp x the levels needed to cool from
    starting_temp to 0.1), cooling from starting_temp to 0.1 over them."""
    if not 0.0 < cooling_rate < 1.0:
        raise ValueError("the cooling rate must be between 0 and 1")
    if starting_temp <= 0.1:
        raise ValueError("the starting temperature must be above 0.1")
    if steps_per_temp < 1:
        raise ValueError("steps per temperature must be at least 1")
    levels = max(1, math.ceil(math.log(0.1 / starting_temp) / math.log(cooling_rate)))
    return Schedule(steps_per_temp * levels, starting_temp, 0.1)


def run_simulated_annealing_attack(ciphertext: str, alphabet_str: str, expected_freqs_default, config: Dict):
    """Anneal the key with the shared C engine (periodic_solver.solve_periodic),
    one pass per run and key length. config['ngram_path'] is a model path or a
    loaded model; without it the session language's default model is used
    (``expected_freqs_default`` is not used)."""
    min_kl = config.get('min_key_length', 5)
    max_kl = config.get('max_key_length', 5)
    starting_temp = config.get('starting_temp', 20.0)
    cooling_rate = config.get('cooling_rate', 0.995)
    steps_per_temp = config.get('steps_per_temp', 1000)
    runs = config.get('runs', 3)
    ent_weight = config.get('ent_weight', 0.5)
    selected_ngram_path = config.get('ngram_path') or default_ngram_path()
    enable_spacing = config.get('enable_spacing', False)
    spacing_model = config.get('spacing_model', None)

    if isinstance(selected_ngram_path, (str, Path)):
        print(f"\n{BLUE}--- Simulated Annealing Engine (Vigenère) ---{RESET}")
        print(f"{GREY}Loading N-gram model from: {YELLOW}{Path(selected_ngram_path).name}{RESET}")
        ngram_model = load_ngram_scores(selected_ngram_path)
    else:
        ngram_model = selected_ngram_path

    try:
        schedule = schedule_from_levels(starting_temp, cooling_rate, steps_per_temp)
    except ValueError as error:
        print(f"{RED}Invalid annealing settings: {error}.{RESET}")
        return []
    print(f"{GREY}Key Range: {min_kl}-{max_kl} | Starting Temp: {starting_temp} | Cooling Rate: {cooling_rate} | Steps/Temp: {steps_per_temp} | Passes/Len: {runs} | Ent Weight: {ent_weight}{RESET}")
    print(f"{GREY}= {schedule.iterations:,} moves per pass, cooling {starting_temp} -> 0.1 (C engine){RESET}\n")
    alphabet, _ = attack_support.get_alphabet(alphabet_str)

    def report(step, temperature, best, best_key):
        key = "".join(alphabet[k] for k in best_key)
        sample = decrypt_vigenere(ciphertext, key, alphabet_str).replace('\n', ' ')[:40]
        print(f"Temp: {temperature:>5.2f} | Best Score: {GREEN}{best:>8.2f}{RESET} | Text: {sample}...", end='\r')

    overall_best_key = ""
    overall_best_score = float('-inf')
    overall_best_text = ""
    overall_best_kl = min_kl
    all_pass_results = []

    for kl in range(min_kl, max_kl + 1):
        if min_kl != max_kl:
            print(f"\n{CYAN}================ KEY LENGTH {kl} (Range: {min_kl}-{max_kl}) ================{RESET}")

        for i in range(runs):
            print(f"\n{YELLOW}--- KEY LENGTH {kl} | PASS {i+1} OF {runs} ---{RESET}")
            start_time = time.time()
            results = solve_periodic(ciphertext, alphabet, alphabet, kl, vigenere_rule, ngram_model, schedule,
                                     entropy_weight=ent_weight, report=report)
            if results is None:
                print(f"{RED}{CANNOT_START}{RESET}")
                return []
            key, score, _ = results[0]
            text = decrypt_vigenere(ciphertext, key, alphabet_str)
            print(f"\n{GREEN}Pass Complete in {time.time() - start_time:.2f}s! Best Score: {score:.2f}{RESET}")

            all_pass_results.append({'key': key, 'score': score, 'text': text, 'key_length': kl})

            if score > overall_best_score:
                overall_best_score = score
                overall_best_key = key
                overall_best_text = text
                overall_best_kl = kl

    final_ioc = calculate_ioc(overall_best_text)

    print(f"\n{YELLOW}================ FINAL BEST RESULT ================{RESET}")
    print(f"Key:           {YELLOW}{overall_best_key}{RESET} (Length: {overall_best_kl})")
    print(f"Fitness Score: {GREEN}{overall_best_score:.2f}{RESET}")
    print(f"Final IoC:     {GREEN}{final_ioc:.4f}{RESET}")
    print(f"\nPlaintext (Raw):\n{GREEN}{overall_best_text}{RESET}")

    if enable_spacing and spacing_model:
        spaced_text = add_spaces(overall_best_text, spacing_model)
        print(f"\nPlaintext (Spaced):\n{CYAN}{spaced_text}{RESET}")

    all_pass_results.sort(key=lambda x: x['score'], reverse=True)

    return [
        {
            'key': res['key'],
            'key_length': res['key_length'],
            'plaintext': res['text'],
            'bigram_score': res['score'],
            'ioc': calculate_ioc(res['text']),
            'alphabet_used': alphabet_str
        }
        for res in all_pass_results
    ]


def run_direct_decrypt(ciphertext: str, alphabet_str: str, config: Dict):
    key = config.get('key', '')
    if not key:
        print(f"{RED}Key not provided.{RESET}")
        return []
    
    plaintext = decrypt_vigenere(ciphertext, key, alphabet_str)
    print(f"\nKey: {YELLOW}{key}{RESET}")
    print(f"Plaintext: {plaintext}")
    
    return [{'key': key, 'plaintext': plaintext}]

# --- MAIN APPLICATION ---

def run():
    banner("Vigenere Cipher", "Dictionary attack, annealing and direct decryption")
    
    # 1. Get Initial Inputs
    ciphertexts = get_input_ciphertexts(prompt="Enter ciphertext")
    if not ciphertexts:
        print(f"{RED}No input provided.{RESET}")
        return

    alphabet_input = input(f"Enter alphabet(s) separated by commas (default: {RED}A-Z{RESET}): ").upper()
    if alphabet_input:
        alphabet_strs = [a.strip() for a in alphabet_input.split(",") if a.strip()]
    else:
        alphabet_strs = ["ABCDEFGHIJKLMNOPQRSTUVWXYZ"]

    # The dictionary attack scores with the session language's default model.
    expected_freqs = load_ngram_scores(default_ngram_path())

    # 2. Main Persistent Loop
    while True:
        print(f"\n{GREY}Current Configuration:{RESET}")
        print(f"  Ciphertexts loaded: {YELLOW}{len(ciphertexts)}{RESET}")
        print(f"  Active Alphabet(s): {YELLOW}{', '.join(alphabet_strs)}{RESET}")
        
        print(f"\n{GREY}Select Action:{RESET}")
        print(f"  ({YELLOW}1{RESET}) Direct Decryption (Known Key)")
        print(f"  ({YELLOW}2{RESET}) Dictionary Attack (Key is an English word)")
        print(f"  ({YELLOW}3{RESET}) Simulated Annealing (Unknown Key of exact length or range)")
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

        # 3. Gather Configuration for specific attack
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
                kl_in = input(f"Enter exact key length (e.g. {YELLOW}5{RESET}) or range min-max (e.g. {YELLOW}3-10{RESET}) [default {YELLOW}5{RESET}]: ")
                min_kl, max_kl = parse_key_length_input(kl_in, default=5)
                config['min_key_length'] = min_kl
                config['max_key_length'] = max_kl

                selected_ngram_path = select_ngram_path()
                config['ngram_path'] = selected_ngram_path

                print(f"\n{GREY}Configure Simulated Annealing Parameters:{RESET}")
                
                t_in = input(f"Starting Temperature (default {YELLOW}20.0{RESET}): ")
                config['starting_temp'] = float(t_in) if t_in else 20.0
                
                c_in = input(f"Cooling Rate (default {YELLOW}0.995{RESET}): ")
                config['cooling_rate'] = float(c_in) if c_in else 0.995
                
                s_in = input(f"Steps per temperature (default {YELLOW}1000{RESET}): ")
                config['steps_per_temp'] = int(s_in) if s_in else 1000
                
                r_in = input(f"Number of passes per key length (default {YELLOW}3{RESET}): ")
                config['runs'] = int(r_in) if r_in else 3
                
                ew_in = input(f"Entropy Weight (AZDecrypt default ~{YELLOW}0.5{RESET}): ")
                config['ent_weight'] = float(ew_in) if ew_in else 0.5

                sp_in = input(f"Automatically insert spaces into output? ([Y]/n): ").strip().lower()
                config['enable_spacing'] = sp_in != 'n'
                if config['enable_spacing']:
                    spacing_path = select_spacing_model_path(selected_ngram_path)
                    print(f"{GREY}Loading spacing model from: {YELLOW}{spacing_path.name}{RESET}")
                    config['spacing_model'] = load_spacing_model(spacing_path)
                    _ = config['spacing_model'].scores
                else:
                    config['spacing_model'] = None

            except ValueError:
                print(f"{RED}Invalid numerical input.{RESET}")
                continue

        # 4. Execute Batch for every cipher across every alphabet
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
                    
            # 5. File Saving Logic
            if all_results_for_input:
                save = input(f"\nSave {len(all_results_for_input)} results for Input #{i+1} to a .txt file? ({YELLOW}Y/N{RESET}): ").strip().upper()
                if save == 'Y':
                    filename = input(f"Enter filename (default: vigenere_results_{i+1}.txt): ").strip()
                    if not filename:
                        filename = f"vigenere_results_{i+1}.txt"
                    if not filename.endswith('.txt'):
                        filename += '.txt'
                    attack_support.save_results(all_results_for_input, filename, RESULTS_TITLE, "Fitness Score")
                
        print(f"\n{GREY}Batch processing complete.{RESET}")

if __name__ == "__main__":
    run()