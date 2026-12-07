"""Tool 5: Friedman's key-length estimate from the index of coincidence,
counted over the ciphertext's symbols (letters, digits, signs or numbers)."""
import symbols as sy
from theme import GREEN, GREY, RED, RESET, YELLOW, banner

KAPPA_PLAIN = 0.0667    # coincidence of English
KAPPA_RANDOM = 0.0385   # coincidence of random letters (1/26)


def estimate(codes, alphabet_size: int = 26):
    """(IoC, estimated key length or None when the IoC is at or below random).
    The random coincidence is 1/26 for letters, 1/size for larger alphabets."""
    ioc = sy.index_of_coincidence(codes)
    random_kappa = KAPPA_RANDOM if alphabet_size <= 26 else 1 / alphabet_size
    if ioc <= random_kappa:
        return ioc, None
    return ioc, (KAPPA_PLAIN - random_kappa) / (ioc - random_kappa)


def run():
    banner("Friedman Test", "Estimate a polyalphabetic key length from the IoC")
    tokens = sy.tokenize(input(f"{GREY}Enter ciphertext: {RESET}"))
    if len(tokens) < 10:
        print(f"{RED}Ciphertext too short for reliable estimation.{RESET}")
        return
    ioc, length = estimate(tokens.codes, tokens.size)
    print(f"\n{GREY}Text Length (N):{RESET} {len(tokens)}"
          + ("" if tokens.is_letters() else f" {GREY}({tokens.describe()}){RESET}"))
    print(f"{GREY}Calculated IoC:{RESET} {ioc:.4f}")
    print(f"{GREY}-{RESET}" * 40)
    if length is None:
        print(f"{RED}Estimated key length: Infinity (IoC is exactly random or worse){RESET}")
        return
    print(f"{YELLOW}Friedman estimate of the key length: {GREEN}{length:.1f}{RESET}")
    if ioc >= 0.06:
        print(f"{GREY}The IoC is English-like: probably not a polyalphabetic cipher at all "
              f"(substitution and/or transposition).{RESET}")
    else:
        print(f"{GREY}This is a rough estimate: one IoC value from a finite text can be off by a factor of two "
              f"(measured: a 7-letter key gave 9.9 and 12.5, a 10-letter key 7.5 and 15.8, on 906- and "
              f"468-letter texts). Use it as an order of magnitude; "
              f"21 Vigenere Auto-Solver tests each key length directly.{RESET}")


if __name__ == "__main__":
    run()
