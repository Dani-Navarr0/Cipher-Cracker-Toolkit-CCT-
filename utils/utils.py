"""Helpers shared by several tools: the text index of coincidence, the
English letter-frequency report, number input, the word-list attack and
results file of tools 74 (modular) and 75 (XOR), and the ciphertext input of
the batch tools."""
from collections import Counter
import datetime
import os
import re
import sys as _sys

_SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
if _SCRIPTS not in _sys.path:
    _sys.path.append(_SCRIPTS)
from ngram_scoring import ENGLISH_FREQUENCIES  # noqa: E402
from theme import RED, GREEN, YELLOW, GREY, RESET, strip_ansi  # noqa: E402

_ENGLISH = tuple(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ENGLISH_FREQUENCIES))   # (letter, %) in A-Z order
# The word-list attack of tools 74 and 75 (word_list_attack).
KEEP_OUTSIDE_WINDOW = 25    # rows kept outside the IoC window: the lowest n-gram costs
CHUNK_WORDS = 20_000        # words per C call (one thread each)
# Decimal input: numbers are separated by white space or . , ; / en dash, em dash or '-';
# a '-' directly before a digit, at the start or after a separator, is a minus sign.
_SEPARATORS = r"\s.,;/\u2013\u2014-"
_DECIMAL_NUMBER = re.compile(rf"(?:(?<![^{_SEPARATORS}])-(?=\d))?[^{_SEPARATORS}]+")
_NOT_HEX = re.compile(r"[^0-9A-Fa-f]")


def calculate_ioc(text: str) -> float:
    """
    Calculate Index of Coincidence for the given text.
    The IoC measures the probability that any two randomly selected letters in the text are the same.
    English text typically has an IoC around 0.067.
    """
    # Filter only alphabet characters
    text = ''.join(c for c in text.upper() if c.isalpha())
    
    if len(text) <= 1:
        return 0.0
    
    # Count occurrences of each letter
    letter_counts = Counter(text)
    
    # Calculate IoC: sum(ni * (ni-1)) / (N * (N-1))
    # where ni is the count of each letter and N is the total length
    n = len(text)
    numerator = sum(count * (count - 1) for count in letter_counts.values())
    denominator = n * (n - 1)
    
    return numerator / denominator if denominator > 0 else 0.0


def save_to_file(results, filename, title):
    """Write word_list_attack rows (key, result type, text, IoC, frequency
    report, likeness score) to ``filename`` under the heading ``title`` (with
    the date and time), colour codes removed from the reports. Returns True
    when the file was written."""
    try:
        with open(filename, 'w', encoding='utf-8') as file:
            file.write(f"{title} - {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            file.write("=" * 80 + "\n\n")
            for i, (key, result_type, result_text, ioc, frequency_analysis, likeness_score) in enumerate(results):
                file.write(f"Match #{i+1}\n")
                file.write(f"Key: {key}\n")
                file.write(f"Result Type: {result_type}\n")
                file.write(f"Decrypted Text: {result_text}\n")
                file.write(f"IoC: {ioc:.6f}\n")
                file.write(f"English Likeness Score: {likeness_score:.2f} (lower is better)\n\n")
                file.write(strip_ansi(frequency_analysis) + "\n")
                file.write(f"{'=' * 80}\n\n")
            file.write(f"Total matches found: {len(results)}\n")
        print(f"\n{GREEN}Results saved to '{filename}'.{RESET}")
        return True
    except Exception as e:
        print(f"{RED}Error saving results: {e}{RESET}")
        return False


def _letter_counts(upper_text):
    """{letter: count} of the str.isalpha characters of an upper-cased text,
    in order of first occurrence, and their total."""
    counts = {char: count for char, count in Counter(upper_text).items() if char.isalpha()}
    return counts, sum(counts.values())


def _english_deviation(letter_count, total_letters):
    """Sum over A-Z of |letter % - English %|, added one by one in A-Z order
    as before (built-in sum() rounds floats differently since Python 3.12)."""
    total_deviation = 0
    for char, eng_percentage in _ENGLISH:
        total_deviation += abs(letter_count.get(char, 0) / total_letters * 100 - eng_percentage)
    return total_deviation


def english_likeness(text):
    """The English likeness score of ``text`` that analyze_frequency returns,
    without building the report: the summed absolute deviation of the A-Z
    letter percentages from English (percentages of every str.isalpha
    character after upper-casing). Lower is more English-like; infinity when
    there are no letters."""
    letter_count, total_letters = _letter_counts(text.upper())
    if total_letters == 0:
        return float('inf')
    return _english_deviation(letter_count, total_letters)


def analyze_frequency(text):
    """
    Analyze character frequency in the plaintext and calculate a likeness score to English.
    Letters are the str.isalpha characters after upper-casing; the score is english_likeness.
    
    Args:
        text (str): The plaintext to analyze
        
    Returns:
        tuple: (analysis_text, likeness_score) where analysis_text is a string 
               and likeness_score is a float (lower is more likely to be English)
    """
    analysis_text = f"\n{YELLOW}Frequency Analysis{RESET}\n"
    analysis_text += f"{GREY}-{RESET}" * 50 + "\n"
    
    # Ensure text is uppercase for consistency
    text = text.upper()
    letter_count, total_letters = _letter_counts(text)
    
    # If there's no text to analyze, return early
    if total_letters == 0:
        return f"{RED}No letters to analyze{RESET}", float('inf')
    
    # Calculate frequencies and sort by frequency (descending; ties in order of first occurrence)
    frequencies = [(char, count, count/total_letters*100) for char, count in letter_count.items()]
    frequencies.sort(key=lambda x: x[1], reverse=True)
    
    # Build analysis text
    analysis_text += f"{'Character':<10}{'Count':<10}{'Frequency %':<15}{'Bar Chart'}\n"
    analysis_text += f"{GREY}-{RESET}" * 50 + "\n"
    
    for char, count, percentage in frequencies:
        bar_length = int(percentage) * 2  # Scale for better visualization
        bar = "█" * bar_length
        analysis_text += f"{char:<10}{count:<10}{percentage:.2f}%{'':<10}{RED}{bar}{RESET}\n"
    
    # Add some statistical analysis
    analysis_text += f"{GREY}-{RESET}" * 50 + "\n"
    analysis_text += f"Total letters analyzed: {YELLOW}{total_letters}{RESET}\n"
    
    # Deviation from the English letter frequencies (ngram_scoring.ENGLISH_FREQUENCIES)
    analysis_text += f"\n{YELLOW}Deviation from Standard English{RESET}\n"
    analysis_text += f"{'Character':<10}{'Text %':<15}{'English %':<15}{'Deviation'}\n"
    analysis_text += f"{GREY}-{RESET}" * 50 + "\n"
    
    # Convert frequencies to a dict for easier lookup
    text_freq = {char: percentage for char, _, percentage in frequencies}
    
    for char, eng_percentage in _ENGLISH:
        text_percentage = text_freq.get(char, 0)
        deviation = text_percentage - eng_percentage
        
        # Highlight significant deviations with original colors
        if abs(deviation) > 3:
            color = RED
        elif abs(deviation) > 1.5:
            color = YELLOW
        else:
            color = RESET
            
        analysis_text += f"{char:<10}{text_percentage:.2f}%{'':<10}{eng_percentage:.2f}%{'':<10}{color}{deviation:+.2f}%{RESET}\n"
    
    # Look for recurring patterns (potential key length indicators)
    analysis_text += f"\n{YELLOW}Common Bigrams and Trigrams{RESET}\n"
    
    # Analyze bigrams
    bigrams = {}
    for i in range(len(text) - 1):
        if text[i].isalpha() and text[i+1].isalpha():
            bigram = text[i:i+2]
            bigrams[bigram] = bigrams.get(bigram, 0) + 1
    
    # Analyze trigrams
    trigrams = {}
    for i in range(len(text) - 2):
        if text[i].isalpha() and text[i+1].isalpha() and text[i+2].isalpha():
            trigram = text[i:i+3]
            trigrams[trigram] = trigrams.get(trigram, 0) + 1
    
    # Show top bigrams
    top_bigrams = sorted(bigrams.items(), key=lambda x: x[1], reverse=True)[:8]
    analysis_text += f"Top Bigrams: "
    analysis_text += ", ".join([f"{RED}{b}{RESET}({c})" for b, c in top_bigrams]) + "\n"
    
    # Show top trigrams
    top_trigrams = sorted(trigrams.items(), key=lambda x: x[1], reverse=True)[:8]
    analysis_text += f"Top Trigrams: "
    analysis_text += ", ".join([f"{RED}{t}{RESET}({c})" for t, c in top_trigrams]) + "\n"
    
    # Add Index of Coincidence calculation
    ioc = calculate_ioc(text)
    analysis_text += f"\n{YELLOW}Index of Coincidence: {RED}{ioc:.6f}{RESET}\n"
    analysis_text += f"Typical English text IoC: {YELLOW}0.0667{RESET}\n"
    
    analysis_text += f"\n{GREY}Analysis complete.{RESET}"
    
    # Return the analysis text and total deviation score
    return analysis_text, _english_deviation(letter_count, total_letters)


def parse_numbers(text, base=10):
    """The numbers written in ``text`` (the decimal and hex inputs of tools 74
    and 75).

    base 10: numbers are separated by white space or any of . , ; / – — and
    '-', so '3 15 12', '3.15.12', '3-15-12' and '4. 7. 24.' all parse. A '-'
    directly before a digit, at the start or after a separator, is a minus
    sign: '-3 -15' and '3,-15' give -3, -15 and 3, -15. Every other
    character is part of a number, and a part that int() cannot read raises
    ValueError ('3a'). Text that parsed before these separators were added
    (numbers separated by white space) gives the same numbers.
    base 16: every character that is not a hex digit separates numbers."""
    if base == 16:
        return [int(x, 16) for x in _NOT_HEX.sub(" ", text).split()]
    return [int(x) for x in _DECIMAL_NUMBER.findall(text)]


def word_list_attack(words, search, render, result_type, perform_freq_analysis=False, freq_threshold=45.0):
    """The word-list attack of tools 74 (modular) and 75 (XOR), once the tool
    has read ``words`` and printed its settings.

    ``search(first, count)`` scores words first .. first+count-1 in C and
    returns (window rows, outside rows), each row (word index, n-gram cost,
    IoC); chunks of CHUNK_WORDS words run on compute.workers() threads. Kept:
    every IoC-window row, and the KEEP_OUTSIDE_WINDOW lowest-cost rows outside
    the window over all chunks (on a tie the later word is kept). With
    ``perform_freq_analysis`` a window row is kept only when its
    english_likeness is at most ``freq_threshold``, with its analyze_frequency
    report. ``render(word)`` gives a kept word's text. Returns rows (word,
    result_type, text, IoC, report, likeness score) sorted by likeness score
    and then n-gram cost with frequency analysis, else by n-gram cost."""
    import attack_support     # imported here: attack_support imports this module
    total_words = len(words)
    chunks = [(first, min(CHUNK_WORDS, total_words - first)) for first in range(0, total_words, CHUNK_WORDS)]
    parts = attack_support.parallel_chunks(
        lambda chunk: search(chunk[0], chunk[1]),
        chunks, lambda done, total: print(f"{GREY}Progress: {RED}{done}{RESET}/{YELLOW}{total}{RESET} parts "
                                          f"checked...{RESET}", end='\r'))
    window, outside, checked = [], [], 0
    for (first, count), part in zip(chunks, parts):
        if part is not None:
            window += part[0]
            outside += part[1]
            checked += count
    window.sort()
    # The lowest costs outside the window over all chunks (later word wins a tie).
    outside = sorted(outside, key=lambda row: (row[1], -row[0]))[:KEEP_OUTSIDE_WINDOW]
    outside.sort(key=lambda row: (row[1], row[0]))

    print(f"{GREY}Completed! {checked} words checked.{RESET}                ")

    results, costs = [], {}
    for index, cost, ioc in window:
        word = words[index]
        costs[word] = cost
        text = render(word)
        if not perform_freq_analysis:
            results.append((word, result_type, text, ioc, "", float('inf')))
        elif english_likeness(text) <= freq_threshold:     # the report is built only for kept rows
            freq_analysis, likeness_score = analyze_frequency(text)
            results.append((word, result_type, text, ioc, freq_analysis, likeness_score))
    for index, cost, ioc in outside:
        word = words[index]
        costs[word] = cost
        results.append((word, result_type, render(word), ioc, "", float('inf')))

    # Frequency-analysis score first if requested, then n-gram cost (lower = better).
    if perform_freq_analysis:
        results.sort(key=lambda x: (x[5], costs.get(x[0], 255)))
    else:
        results.sort(key=lambda x: costs.get(x[0], 255))
    return results


def _read_lines(file_path):
    """The lines of a text file and the encoding that read them: UTF-16 when
    the file starts with a UTF-16 byte-order mark, else UTF-8 (a byte-order
    mark is dropped), else Windows-1252 when the file is not valid UTF-8."""
    with open(file_path, 'rb') as f:
        start = f.read(2)
    encodings = ('utf-16',) if start in (b'\xff\xfe', b'\xfe\xff') else ('utf-8-sig', 'cp1252')
    for encoding in encodings:
        try:
            with open(file_path, 'r', encoding=encoding) as f:
                return f.readlines(), encoding
        except UnicodeDecodeError:
            if encoding == encodings[-1]:
                raise


def get_input_ciphertexts(prompt="Enter ciphertext"):
    """
    Asks user for manual input or file path.
    Returns a LIST of strings to be processed: one per non-empty line of a
    file (read as UTF-8, as UTF-16 when it starts with that byte-order mark,
    or as Windows-1252 when it is not UTF-8).
    """
    print(f"\n{YELLOW}Input Method:{RESET}")
    print(f"[{YELLOW}1{RESET}] Manual Entry")
    print(f"[{YELLOW}2{RESET}] Load from .txt file (Batch Process)")
    
    choice = input(f"{GREEN}Select option (1/2): {RESET}").strip()
    
    ciphertexts = []
    
    if choice == '2':
        file_path = input(f"{GREY}Enter file path (e.g. inputs.txt): {RESET}").strip()
        # Remove quotes if user dragged and dropped file
        file_path = file_path.replace('"', '').replace("'", "")
        
        if os.path.exists(file_path):
            try:
                file_lines, encoding = _read_lines(file_path)
                # Strip whitespace, ignore empty lines
                lines = [line.strip() for line in file_lines]
                ciphertexts = [line for line in lines if line]
                print(f"{GREEN}Successfully loaded {len(ciphertexts)} inputs from file.{RESET}")
                if encoding == 'cp1252':
                    print(f"{GREY}The file is not UTF-8; it was read as Windows-1252.{RESET}")
            except Exception as e:
                print(f"{RED}Error reading file: {e}{RESET}")
        else:
            print(f"{RED}File not found: {file_path}{RESET}")
    else:
        # Default to manual
        text = input(f"{GREY}{prompt}: {RESET}").strip()
        if text:
            ciphertexts.append(text)
            
    return ciphertexts
