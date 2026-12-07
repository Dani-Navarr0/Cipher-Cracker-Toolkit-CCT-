"""Tool 2: index of coincidence of a ciphertext, counted over its symbols:
letters, digits, signs or whole numbers (symbols.py reads them)."""
import symbols as sy
from theme import GREY, RED, RESET, YELLOW, banner


def run():
    banner("Index of Coincidence", "English ~0.066, random letters ~0.038")
    tokens = sy.tokenize(input(f"{GREY}Enter ciphertext: {RESET}"))
    if len(tokens) < 2:
        print(f"{RED}Error: need at least two symbols.{RESET}")
        return
    value = sy.index_of_coincidence(tokens.codes)
    what = f"{len(tokens)} letters" if tokens.is_letters() else tokens.describe()
    print(f"{GREY}Index of Coincidence:{RESET} {YELLOW}{value:.4f}{RESET} {GREY}({what}){RESET}")
    if not tokens.is_letters():
        print(f"{GREY}A substitution by any symbols keeps the plaintext's IoC; a homophonic one "
              f"(more symbols than letters) lowers it.{RESET}")
    print(f"{GREY}English ~0.066 | random letters ~0.038. Short texts vary a lot around these; "
          f"1 Unknown Cipher Analyzer compares with references of the same length.{RESET}")


if __name__ == "__main__":
    run()
