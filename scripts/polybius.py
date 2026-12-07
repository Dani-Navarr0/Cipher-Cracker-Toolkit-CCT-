from theme import GREEN, YELLOW, GREY, RESET, banner

SQUARE_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"   # I and J combined


def build_polybius_square(key=""):
    """Letter -> two-digit coordinates of the keyed 5x5 square: the key's letters
    (J read as I; repeats and characters outside the square dropped), then the
    rest of the alphabet."""
    key = "".join(dict.fromkeys(ch for ch in key.upper().replace("J", "I") if ch in SQUARE_ALPHABET))
    square_chars = key + "".join(c for c in SQUARE_ALPHABET if c not in key)
    return {square_chars[i]: f"{(i//5)+1}{(i%5)+1}" for i in range(25)}

def run():
    banner("Polybius Square", "Letters to grid coordinates and back")

    mode = input(f"Choose a mode:\n({YELLOW}1{RESET}) Encrypt\n({YELLOW}2{RESET}) Decrypt\n{GREY}Selection: {RESET}")
    key = input(f"{GREY}Enter optional key (leave blank for standard alphabet): {RESET}").upper()
    text = input(f"{GREY}Enter text: {RESET}").upper()

    square = build_polybius_square(key)
    inv_square = {v: k for k, v in square.items()}

    if mode == '1':
        result = " ".join(square[char] for char in text.replace("J", "I") if char in square)
        print(f"\n{GREEN}Ciphertext:{RESET} {result}")

    elif mode == '2':
        # Clean up input (remove spaces, get only numbers)
        clean_text = "".join(filter(str.isdigit, text))
        pairs = (clean_text[i:i + 2] for i in range(0, len(clean_text), 2))
        result = "".join(inv_square[pair] for pair in pairs if pair in inv_square)
        print(f"\n{GREEN}Plaintext:{RESET} {result}")