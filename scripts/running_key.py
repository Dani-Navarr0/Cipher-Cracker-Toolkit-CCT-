from utils.utils import get_input_ciphertexts

from crib_drag import key_fragment
from theme import RED, GREEN, YELLOW, GREY, RESET, banner

def decrypt_running_key(ciphertext: str, key_text: str) -> str:
    key_chars = [k for k in key_text.upper() if "A" <= k <= "Z"]
    if not key_chars: return ciphertext
    needed = sum(1 for char in ciphertext if char.isalpha())
    if len(key_chars) < needed:
        raise ValueError(f"Running key has {len(key_chars)} letters but the ciphertext needs {needed}.")

    plaintext = []
    k_idx = 0
    for char in ciphertext:
        if char.isalpha():
            shift = ord(key_chars[k_idx]) - 65
            base = 65 if char.isupper() else 97
            plaintext.append(chr(((ord(char) - base - shift + 26) % 26) + base))
            k_idx += 1
        else:
            plaintext.append(char)
    return "".join(plaintext)

def crib_drag(ciphertext: str, crib: str):
    """The Vigenere key snippet (K = C - P mod 26, tool 33's key_fragment)
    under the crib at every offset of the ciphertext's letters, unranked
    (tool 33 ranks the snippets and adds the Beaufort variants)."""
    ciphertext_chars = "".join(c for c in ciphertext.upper() if c.isalpha())
    crib_chars = "".join(c for c in crib.upper() if c.isalpha())

    if len(crib_chars) > len(ciphertext_chars):
        print(f"{RED}Crib is longer than ciphertext!{RESET}")
        return

    print(f"\n{YELLOW}--- Crib Drag Results for '{crib.upper()}' ---{RESET}")
    print(f"{GREY}Showing underlying key snippets if '{crib.upper()}' was at that position:{RESET}\n")

    for offset in range(len(ciphertext_chars) - len(crib_chars) + 1):
        snippet = key_fragment(ciphertext_chars[offset:offset + len(crib_chars)], crib_chars, "vigenere")
        print(f"Offset {offset:>3}: {GREEN}{snippet}{RESET}")

def run():
    banner("Running Key Cipher", "Book-key decryption and crib dragging")
    ciphers = get_input_ciphertexts()
    if not ciphers: return
    
    print(f"\n  ({YELLOW}1{RESET}) Direct Decryption (Provide full text key)\n  ({YELLOW}2{RESET}) Crib Dragging (Search for known plaintext words)")
    mode = input(">> ").strip()
    
    for cipher in ciphers:
        if mode == '1':
            key = input(f"{YELLOW}Enter the running key text:{RESET}\n>> ")
            try:
                print(f"\n{GREEN}Plaintext:{RESET}\n{decrypt_running_key(cipher, key)}")
            except ValueError as error:
                print(f"{RED}{error}{RESET}")
        elif mode == '2':
            while True:
                crib = input(f"\nEnter a Crib word to drag (or 'Q' to quit): ").strip()
                if crib.upper() == 'Q': break
                crib_drag(cipher, crib)