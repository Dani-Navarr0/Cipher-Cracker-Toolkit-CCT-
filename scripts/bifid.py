"""Bifid (tool 72): encrypt or decrypt full-length Bifid (one block, the whole
text) with a keyed 5x5 square (J is read as I). Text and key keep only the
square's 25 letters: digits, punctuation and letters outside the square
(accented letters) are dropped."""
from theme import GREEN, GREY, RESET, YELLOW, banner

SQUARE_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"   # J is merged into I


def square_letters(text):
    """Upper case, J -> I, only the 25 letters of the square."""
    return "".join(ch for ch in text.upper().replace("J", "I") if ch in SQUARE_ALPHABET)


def build_square(key=""):
    key = "".join(dict.fromkeys(square_letters(key)))
    chars = key + "".join(c for c in SQUARE_ALPHABET if c not in key)
    return {chars[i]: ((i//5)+1, (i%5)+1) for i in range(25)}, {((i//5)+1, (i%5)+1): chars[i] for i in range(25)}


def encrypt_bifid(text, key):
    text = square_letters(text)
    char_to_coord, coord_to_char = build_square(key)
    rows = [char_to_coord[char][0] for char in text]
    cols = [char_to_coord[char][1] for char in text]
    combined = rows + cols
    return "".join(coord_to_char[(combined[i], combined[i + 1])] for i in range(0, len(combined), 2))


def decrypt_bifid(text, key):
    text = square_letters(text)
    char_to_coord, coord_to_char = build_square(key)
    coords = [value for char in text for value in char_to_coord[char]]
    half = len(coords) // 2
    return "".join(coord_to_char[(r, c)] for r, c in zip(coords[:half], coords[half:]))


def run():
    banner("Bifid Cipher", "Polybius-square fractionation cipher")

    mode = input(f"Choose a mode: ({YELLOW}1{RESET} = Encrypt, {YELLOW}2{RESET} = Decrypt): ")
    key = input(f"{GREY}Enter key (or leave blank): {RESET}")
    text = input(f"{GREY}Enter text: {RESET}")

    if mode == '1':
        print(f"\n{GREEN}Ciphertext:{RESET} {encrypt_bifid(text, key)}")
    elif mode == '2':
        print(f"\n{GREEN}Plaintext:{RESET} {decrypt_bifid(text, key)}")
