import os
from utils import utils
import attack_support
from ngram_scoring import current_language, default_ngram_path, load_ngram_scores
from native import periodic_engine

# ANSI color codes for terminal output
from theme import RED, GREEN, YELLOW, BLUE, GREY, RESET, banner

from ngram_scoring import word_list_path  # noqa: E402
WORDLIST_PATH = None  # None: the session language's list (ngram_scoring.word_list_path); a path overrides it

def parse_input(input_text, input_format='string'):
    """Parse input based on the specified format: string = the code point of
    every character; decimal and hex = utils.parse_numbers (decimal numbers
    may be separated by spaces or . , ; / - and dashes)."""
    if input_format == 'string':
        return [ord(c) for c in input_text]
    elif input_format == 'decimal':
        return utils.parse_numbers(input_text)
    elif input_format == 'hex':
        return utils.parse_numbers(input_text, 16)
    return []

def xor_values(message_values, key):
    """XOR each value in the message with the corresponding character of the key."""
    # Extend the key if necessary to match the message length
    if len(key) < len(message_values):
        key = key * (len(message_values) // len(key) + 1)
    key = key[:len(message_values)]
    
    # Perform XOR operation
    result = []
    for m_val, k_char in zip(message_values, key):
        # XOR the value with the ASCII of the key character
        xor_value = m_val ^ ord(k_char)
        result.append(xor_value)
    
    return result

def get_ascii_result(xor_result):
    """Convert XOR result to ASCII characters (Filters out non-printable control characters)."""
    return ''.join(chr(x) for x in xor_result if 32 <= x <= 126)

def print_colored_output(input_data, input_format, key, xor_result, ascii_result=None, ioc_ascii=None):
    """Print the results with color formatting."""
    print(f"\n{GREY}Input data ({input_format}):{RESET} {input_data}")
    print(f"{GREY}Key used:{RESET} {key}")
    
    # Display raw XOR result
    print(f"\n{RED}XOR Result (decimal):{RESET}")
    print(" ".join(f"{x:3d}" for x in xor_result))
    
    # Display hex representation
    print(f"\n{RED}XOR Result (hex):{RESET}")
    print(" ".join(f"{x:02X}" for x in xor_result))
    
    # Display printable character representation
    print(f"\n{YELLOW}XOR Result (Printable ASCII):{RESET}")
    print(ascii_result if ascii_result else "[No printable characters found]")
    if ioc_ascii is not None and ascii_result:
        print(f"{BLUE}ASCII IoC:{RESET} {ioc_ascii:.6f}")


def brute_force_with_ioc(ciphertext, min_ioc=0.065, max_ioc=0.07, perform_freq_analysis=False, freq_threshold=45.0):
    """Try each word in the wordlist as a key, filter by IoC for ASCII results.

    The XOR, the printable-ASCII filter, the IoC and the n-gram cost (the
    session language's model) of every word run in C (cct_xor_dict);
    utils.word_list_attack keeps the IoC-window hits and the
    utils.KEEP_OUTSIDE_WINDOW lowest-cost non-blank results outside it."""
    if not os.path.exists(word_list_path(WORDLIST_PATH)):
        print(f"{RED}Error: '{word_list_path(WORDLIST_PATH)}' not found in the current directory.{RESET}")
        return []
    try:
        words, keys = attack_support.read_ascii_keys(word_list_path(WORDLIST_PATH))
    except Exception as e:
        print(f"{RED}Error reading wordlist: {e}{RESET}")
        return []

    model = load_ngram_scores(default_ngram_path())
    # Values outside 0-127 can never XOR (with an ASCII key) to printable text.
    message = bytes(value if 0 <= value < 128 else 255 for value in ciphertext)

    print(f"\n{YELLOW}Starting brute force with {len(words)} words (C engine)...{RESET}")
    print(f"\n-{GREY}IoC filter range: {min_ioc} to {max_ioc} (plus the {utils.KEEP_OUTSIDE_WINDOW} most "
          f"{current_language().capitalize()}-like results outside it; ranked by n-gram cost){RESET}")
    if perform_freq_analysis:
        print(f"-{GREY}Frequency analysis will be performed (threshold: {freq_threshold}){RESET}")
    print(f"{YELLOW}Testing uppercase versions of each word...{RESET}")

    return utils.word_list_attack(
        words, lambda first, count: periodic_engine.xor_dict(message, keys, first, count, model, min_ioc, max_ioc,
                                                             utils.KEEP_OUTSIDE_WINDOW),
        lambda word: get_ascii_result(xor_values(ciphertext, word)), "ASCII", perform_freq_analysis, freq_threshold)

def run():
    banner("XOR Cipher", "String XOR decryption with IoC brute force")
    
    mode = input(f"\n{GREY}Choose mode ({RESET}{YELLOW}1 = Encrypt/Decrypt{RESET}{GREY},{RESET} {YELLOW}2 = IoC Brute Force{RESET}{GREY}): {RESET}")
    
    if mode == '1':
        # Encryption/Decryption mode
        input_format = input(f"\n{GREY}Input format ({RESET}{YELLOW}1 = string{RESET}{GREY},{RESET} {YELLOW}2 = decimal{RESET}{GREY},{RESET} {YELLOW}3 = hex{RESET}{GREY}): {RESET}")
        
        if input_format == '1':
            input_format = 'string'
            input_data = input(f"{GREY}Enter the text: {RESET}")
        elif input_format == '2':
            input_format = 'decimal'
            input_data = input(f"{GREY}Enter the decimal values (separated by spaces or . , ; / -): {RESET}")
        elif input_format == '3':
            input_format = 'hex'
            input_data = input(f"{GREY}Enter the hex values (space-separated): {RESET}")
        else:
            print(f"{RED}Invalid format, defaulting to string.{RESET}")
            input_format = 'string'
            input_data = input(f"{GREY}Enter the text: {RESET}")
        
        key = input(f"{GREY}Enter the key (must be an ASCII text string): {RESET}")
        
        try:
            input_values = parse_input(input_data, input_format)
            
            if not input_values:
                print(f"{RED}Error: No valid input data found.{RESET}")
                return
                
            # Perform XOR operation
            xor_result = xor_values(input_values, key)
            
            # Extract printable ASCII
            ascii_result = get_ascii_result(xor_result)
            ioc_ascii = utils.calculate_ioc(ascii_result) if ascii_result else 0.0
            
            print_colored_output(input_data, input_format, key, xor_result, ascii_result, ioc_ascii)
                
            # Option to perform frequency analysis on ASCII
            if ascii_result:
                freq_option = input(f"\n{GREY}Perform frequency analysis on readable result? (y/n): {RESET}").lower()
                if freq_option == 'y':
                    analysis, _ = utils.analyze_frequency(ascii_result)
                    print(analysis)
                    
            # Ask if user wants to save XOR result for later use (for decrypt)
            save_option = input(f"\n{GREY}Save XOR result for later decryption? (y/n): {RESET}").lower()
            if save_option == 'y':
                save_format = input(f"{GREY}Save as ({RESET}{YELLOW}1 = decimal{RESET}{GREY},{RESET} {YELLOW}2 = hex{RESET}{GREY}): {RESET}")
                
                if save_format == '1':
                    result_str = " ".join(str(x) for x in xor_result)
                else:
                    result_str = " ".join(f"{x:02X}" for x in xor_result)
                    
                filename = input(f"{GREY}Enter filename: {RESET}")
                if not filename:
                    filename = "xor_result.txt"
                    
                try:
                    with open(filename, 'w') as f:
                        f.write(result_str)
                    print(f"{GREEN}Result saved to '{filename}'.{RESET}")
                except Exception as e:
                    print(f"{RED}Error saving file: {e}{RESET}")
                    
            # Ask if user wants to immediately decrypt with same key to verify
            verify_option = input(f"\n{GREY}Verify XOR reversibility with same key? (y/n): {RESET}").lower()
            if verify_option == 'y':
                verify_result = xor_values(xor_result, key)
                verify_ascii = get_ascii_result(verify_result)
                
                print(f"\n{YELLOW}Verification Result:{RESET}")
                print(f"{GREY}Original Input:{RESET} {input_data}")
                print(f"{GREY}After Double XOR:{RESET} {verify_ascii}")
                
                if input_format == 'string':
                    if verify_ascii == input_data:
                        print(f"{GREEN}VERIFIED: Double XOR produced original text.{RESET}")
                    else:
                        print(f"{RED}WARNING: Double XOR did not reproduce original text.{RESET}")
                else:
                    print(f"{YELLOW}NOTE: For non-string inputs, manual verification is needed.{RESET}")
                
        except Exception as e:
            print(f"{RED}Error during XOR operation: {e}{RESET}")
    
    elif mode == '2':
        # Brute force mode
        input_format = input(f"\n{GREY}Input format ({RESET}{YELLOW}1 = string{RESET}{GREY},{RESET} {YELLOW}2 = decimal{RESET}{GREY},{RESET} {YELLOW}3 = hex{RESET}{GREY}): {RESET}")
        
        if input_format == '1':
            input_format = 'string'
            ciphertext_input = input(f"{GREY}Enter the ciphertext to crack: {RESET}")
        elif input_format == '2':
            input_format = 'decimal'
            ciphertext_input = input(f"{GREY}Enter the decimal values (separated by spaces or . , ; / -): {RESET}")
        elif input_format == '3':
            input_format = 'hex'
            ciphertext_input = input(f"{GREY}Enter the hex values (space-separated): {RESET}")
        else:
            print(f"{RED}Invalid format, defaulting to string.{RESET}")
            input_format = 'string'
            ciphertext_input = input(f"{GREY}Enter the ciphertext to crack: {RESET}")
        
        try:
            ciphertext = parse_input(ciphertext_input, input_format)
            
            if not ciphertext:
                print(f"{RED}Error: No valid input data found.{RESET}")
                return
            
            min_ioc = 0.065
            max_ioc = 0.07
            
            custom_ioc = input(f"{GREY}Use default IoC range (0.065-0.07)? (y/n): {RESET}").lower()
            if custom_ioc == 'n':
                try:
                    min_ioc = float(input(f"{GREY}Enter minimum IoC value: {RESET}"))
                    max_ioc = float(input(f"{GREY}Enter maximum IoC value: {RESET}"))
                except ValueError:
                    print(f"{RED}Invalid IoC values, using defaults.{RESET}")
            
            perform_freq = input(f"{GREY}Perform frequency analysis to find English-like text? (y/n): {RESET}").lower()
            perform_freq_analysis = perform_freq == 'y'
            
            freq_threshold = 45.0
            if perform_freq_analysis:
                try:
                    custom_threshold = input(f"{GREY}Use default frequency deviation threshold (45.0)? (y/n): {RESET}").lower()
                    if custom_threshold == 'n':
                        freq_threshold = float(input(f"{GREY}Enter frequency deviation threshold (lower values = more English-like): {RESET}"))
                except ValueError:
                    print(f"{RED}Invalid threshold, using default.{RESET}")
            
            results = brute_force_with_ioc(ciphertext, min_ioc, max_ioc, perform_freq_analysis, freq_threshold)
            
            if results:
                print(f"\n{GREEN}Found {len(results)} potential matches:{RESET}")
                
                display_count = min(10, len(results))
                for i, (key, result_type, result_text, ioc, freq_analysis, likeness_score) in enumerate(results[:display_count]):
                    print(f"\n{YELLOW}Match #{i+1}:{RESET}")
                    print(f"{GREY}Key:{RESET} {key}")
                    print(f"{GREY}Decrypted text:{RESET} {result_text}")
                    print(f"{GREY}IoC:{RESET} {ioc:.6f}")
                    if perform_freq_analysis:
                        print(f"{GREY}English Likeness Score:{RESET} {likeness_score:.2f} (lower is better)")
                    
                print(f"\n{GREEN}Total matches found: {len(results)}{RESET}")
                
                if perform_freq_analysis and len(results) > 0:
                    see_details = input(f"\n{GREY}View frequency analysis for a specific match? (Enter match # or 'n'): {RESET}")
                    if see_details.isdigit() and 1 <= int(see_details) <= len(results):
                        match_idx = int(see_details) - 1
                        print(results[match_idx][4]) 
                
                save_option = input(f"\n{GREY}Save results to a file? (y/n): {RESET}").lower()
                if save_option == 'y':
                    filename = input(f"{GREY}Enter filename (default: xor_results.txt): {RESET}")
                    if not filename.strip():
                        filename = "xor_results.txt"
                    utils.save_to_file(results, filename, "XOR Decryption Results")
            else:
                print(f"\n{RED}No matches found within the specified criteria.{RESET}")
        except Exception as e:
            print(f"{RED}Error during brute force: {e}{RESET}")
    
    else:
        print(f"{RED}Invalid mode selected.{RESET}")
    
    print(f"\n{RED}======================================{RESET}")

if __name__ == "__main__":
    run()
