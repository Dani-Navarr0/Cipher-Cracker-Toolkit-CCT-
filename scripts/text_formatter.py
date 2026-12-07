"""Tool 81: clean and reshape a ciphertext.

Options 1-4 work on letters as they always have (1 and 3 keep only the
str.isalpha characters). Options 5-9 are for ciphertexts written with digits
and other symbols: keep letters and digits, fold accents, list the symbols as
the solvers read them (symbols.py), and turn numbers into letters
(A = 1 + offset) or letters into numbers. Option 10 writes every word
backwards (a transposition inside each word)."""
import re
import unicodedata

import symbols as sy
from theme import GREEN, GREY, RED, RESET, YELLOW, banner

_LIGATURES = str.maketrans({"Œ": "OE", "œ": "oe", "Æ": "AE", "æ": "ae"})
_NUMBER = re.compile(r"\d+")
_DIGIT_READINGS = {"": "auto", "a": "auto", "c": "chars", "n": "numbers", "p": "pairs"}
_WORD = re.compile(r"[^\s.,;:!?\"()\[\]«»]+")    # a word: no spaces or sentence punctuation inside
_ELIDED = re.compile(r"^\w['’]")            # an elided prefix: l' d' j' (straight or curly apostrophe)


def keep_letters_and_digits(text: str) -> str:
    """Option 5: only the letters and digits of ``text`` (str.isalnum), in
    upper case; spaces, punctuation and signs are removed."""
    return "".join(filter(str.isalnum, text)).upper()


def fold_accents(text: str) -> str:
    """Option 6: ``text`` without accents: Unicode NFKD with the combining
    marks dropped (é -> e, Ç -> C), and the ligatures Œ œ Æ æ written as
    OE oe AE ae. NFKD also writes compatibility characters in their plain
    form (ﬁ -> fi, ² -> 2, a no-break space -> a space). Case is kept;
    letters with no decomposition (ß, ø, ł) are unchanged."""
    decomposed = unicodedata.normalize("NFKD", text.translate(_LIGATURES))
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def symbol_counts(text: str, digits: str = "auto"):
    """Option 7: (Tokens, [(symbol, count), ...] most frequent first) of
    ``text`` as the solvers read it (symbols.tokenize: case and accents
    folded, digits read as ``digits``). Raises ValueError as tokenize does."""
    tokens = sy.tokenize(text, digits)
    return tokens, sy.symbol_counts(tokens)


def numbers_to_letters(text: str, offset: int = 0, pairs: bool = False):
    """Option 8: every number from 1 + offset to 26 + offset replaced by its
    letter (A = 1 + offset, B = 2 + offset, ... Z = 26 + offset); other
    numbers and every other character are kept. A number is a run of digits,
    or with ``pairs`` each pair of digits of a run (0512 = 05 12; an odd last
    digit is a number of its own). Returns (text, numbers converted, numbers
    kept)."""
    converted = kept = 0

    def letter(number):
        nonlocal converted, kept
        value = int(number) - offset
        if 1 <= value <= 26:
            converted += 1
            return chr(64 + value)
        kept += 1
        return number

    def replace(match):
        run = match.group()
        if not pairs:
            return letter(run)
        return "".join(letter(run[i:i + 2]) for i in range(0, len(run), 2))

    return _NUMBER.sub(replace, text), converted, kept


def letters_to_numbers(text: str, offset: int = 0, separator: str = " ") -> str:
    """Option 9: every character whose upper case is one letter A-Z replaced
    by its number (A = 1 + offset ... Z = 26 + offset). ``separator`` goes
    between two numbers that would otherwise touch (two letters, or a letter
    and a digit of the text); every other character is kept, including
    letters outside A-Z (fold accents first with option 6)."""
    out = []
    previous = None      # 'letter' or 'digit' when the last character written was one
    for char in text:
        upper = char.upper()
        if len(upper) == 1 and "A" <= upper <= "Z":
            if previous is not None:
                out.append(separator)
            out.append(str(ord(upper) - 64 + offset))
            previous = "letter"
        else:
            if previous == "letter" and char.isdecimal():
                out.append(separator)
            out.append(char)
            previous = "digit" if char.isdecimal() else None
    return "".join(out)


def reverse_each_word(text: str) -> str:
    """Option 10: every word written backwards in place. Spaces and the
    punctuation around words stay where they are, and an elided prefix (one
    letter and an apostrophe, as in French l', d', j') stays in front of its
    word. Applying it twice gives the text back."""
    def flip(match):
        word = match.group()
        head = _ELIDED.match(word)
        head = head.group() if head else ""
        return head + word[len(head):][::-1]
    return _WORD.sub(flip, text)


def _ask_offset():
    answer = input(f"{GREY}Offset (A = 1 + offset; Enter = 0, so A = 1): {RESET}").strip()
    try:
        return int(answer or "0")
    except ValueError:
        print(f"{RED}The offset must be a whole number.{RESET}")
        return None


def run():
    banner("Text Formatter", "Clean and reshape ciphertext")
    
    text = input(f"{GREY}Enter text to format: {RESET}")
    if not text: return
    
    print(f"\n{YELLOW}Available Operations:{RESET}")
    print(f"({YELLOW}1{RESET}) Strip everything except letters (Uppercase)")
    print(f"({YELLOW}2{RESET}) Remove spaces only")
    print(f"({YELLOW}3{RESET}) Format into blocks of 5 (Standard Crypto Format)")
    print(f"({YELLOW}4{RESET}) Reverse the text")
    print(f"({YELLOW}5{RESET}) Keep letters and digits only (Uppercase)")
    print(f"({YELLOW}6{RESET}) Fold accents (é -> e, œ -> oe, æ -> ae)")
    print(f"({YELLOW}7{RESET}) List the distinct symbols with their counts")
    print(f"({YELLOW}8{RESET}) Numbers to letters (A = 1 + offset)")
    print(f"({YELLOW}9{RESET}) Letters to numbers (A = 1 + offset)")
    print(f"({YELLOW}10{RESET}) Reverse each word (an elided prefix such as l' or d' stays in front)")
    
    choice = input(f"{GREY}Selection: {RESET}").strip()
    
    if choice in ("1", "2", "3", "4", "5", "6", "10"):
        print(f"\n{GREEN}Result:{RESET}")
    if choice == '1':
        print("".join(filter(str.isalpha, text)).upper())
    elif choice == '2':
        print(text.replace(" ", ""))
    elif choice == '3':
        clean = "".join(filter(str.isalpha, text)).upper()
        print(" ".join(clean[i:i+5] for i in range(0, len(clean), 5)))
    elif choice == '4':
        print(text[::-1])
    elif choice == '5':
        print(keep_letters_and_digits(text))
    elif choice == '10':
        print(reverse_each_word(text))
    elif choice == '6':
        print(fold_accents(text))
    elif choice == '7':
        reading = input(f"{GREY}Read digits as (Enter = auto, c = single digits, n = numbers, "
                        f"p = pairs): {RESET}").strip().lower()
        try:
            tokens, counts = symbol_counts(text, _DIGIT_READINGS.get(reading, "auto"))
        except ValueError as error:
            print(f"{RED}{error}{RESET}")
            return
        if not counts:
            print(f"{RED}No letters, digits or signs in the text.{RESET}")
            return
        print(f"\n{GREEN}Result:{RESET} {tokens.describe()}"
              + (f"; digits read as {tokens.digit_mode}" if any(s.isdecimal() for s in tokens.alphabet) else ""))
        print(f"{GREY}Case and accents are folded, as the solvers read the text.{RESET}")
        print(f"{'Symbol':<8}{'Count':>7}{'%':>9}")
        for symbol, count in counts:
            print(f"{symbol:<8}{count:>7}{count / len(tokens) * 100:>8.2f}%")
    elif choice == '8':
        offset = _ask_offset()
        if offset is None:
            return
        pairs = input(f"{GREY}Numbers are (Enter = runs of digits, p = pairs of digits): {RESET}").strip().lower() == "p"
        result, converted, kept = numbers_to_letters(text, offset, pairs)
        print(f"\n{GREEN}Result:{RESET}")
        print(result)
        print(f"{GREY}{converted} numbers converted (A = {1 + offset} ... Z = {26 + offset})"
              + (f"; {kept} outside that range kept as they are" if kept else "") + f".{RESET}")
    elif choice == '9':
        offset = _ask_offset()
        if offset is None:
            return
        separator = input(f"{GREY}Separator between numbers (Enter = space): {RESET}") or " "
        print(f"\n{GREEN}Result:{RESET}")
        print(letters_to_numbers(text, offset, separator))
        others = sum(1 for char in text if char.isalpha() and not (len(char.upper()) == 1 and "A" <= char.upper() <= "Z"))
        if others:
            print(f"{GREY}{others} letters outside A-Z were kept as they are (option 6 folds accents).{RESET}")
    else:
        print(f"{RED}Invalid selection.{RESET}")


if __name__ == "__main__":
    run()
