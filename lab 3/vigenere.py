"""Lab 3 (Cryptography and Security) - Vigenere cipher for Romanian messages (31 letters), Task 3.2.

The letters are coded 0..30 in the order of the Romanian alphabet:
    A Ă Â B C D E F G H I Î J K L M N O P Q R S Ș T Ț U V W X Y Z
    encryption:  c_i = (m_i + k_i) mod 31
    decryption:  m_i = (c_i - k_i) mod 31

Usage:
    python vigenere.py      # interactive menu: encrypt / decrypt / show alphabet
"""

# sys is only needed to switch the console to UTF-8, so Ă Â Î Ș Ț are read and printed correctly on Windows
import sys

ALPHABET = "AĂÂBCDEFGHIÎJKLMNOPQRSȘTȚUVWXYZ"
N = len(ALPHABET)                      # 31 = the modulus used in every calculation
# it turns a letter into its number quickly (CODE["Ș"] = 22); ALPHABET[22] does the opposite
CODE = {ch: i for i, ch in enumerate(ALPHABET)}
MIN_KEY = 7                            # Task 3.2 requires a key of at least 7 letters

SAME = str.maketrans("ŞşŢţ", "ȘșȚț")
RANGE_HINT = ("allowed characters: 'A'-'Z', 'a'-'z' and the Romanian letters "
              "Ă Â Î Ș Ț / ă â î ș ț")
# A separate class lets the menu catch exactly these errors and ask the question again.
class InputError(ValueError):
    pass


def prepare(text, what):
    """Remove the spaces, turn everything to upper case and check that only the 31 letters remain."""
    # step 1: replace the cedilla letters Ş/Ţ with the correct Ș/Ț
    text = text.translate(SAME)
    # step 2: split() cuts the text at every space, "".join() glues the pieces back -> no spaces left;
    #         upper() turns everything into capitals:  "ana are mere" -> "ANAAREMERE"
    text = "".join(text.split()).upper()
    # step 3: collect every character that is NOT one of the 31 letters (digits, punctuation, ...)
    #         the set {} removes duplicates, sorted() gives them in order for the error message
    bad = sorted({c for c in text if c not in CODE})
    if bad:
        # invalid input -> stop and tell the user which characters are wrong and which are allowed
        # ("what" is the word "message", "cryptogram" or "key", so the message says which input is wrong)
        raise InputError(f"the {what} contains invalid characters: {' '.join(bad)}\n"
                         f"  {RANGE_HINT}")
    # step 4: nothing left after removing the spaces -> nothing to encrypt/decrypt
    if not text:
        raise InputError(f"the {what} is empty")
    return text                        # clean text: only letters from ALPHABET, upper case, no spaces


def prepare_key(key):
    # the key is cleaned and checked exactly like the message ...
    key = prepare(key, "key")
    # ... and in addition it must have at least 7 letters
    if len(key) < MIN_KEY:
        raise InputError(f"the key has {len(key)} letters, it must have at least {MIN_KEY}")
    return key

def vigenere(text, key, sign):
    """sign = +1 encrypts (c = m + k), sign = -1 decrypts (m = c - k), everything mod 31."""

    return "".join(ALPHABET[(CODE[c] + sign * CODE[key[i % len(key)]]) % N]
                   for i, c in enumerate(text))


# The two functions below check the input and then call vigenere() with the right sign.

def encrypt(message, key):
    return vigenere(prepare(message, "message"), prepare_key(key), +1)      # c = (m + k) mod 31


def decrypt(cryptogram, key):
    return vigenere(prepare(cryptogram, "cryptogram"), prepare_key(key), -1)  # m = (c - k) mod 31


# -----------------------------------

def table(text, key, sign):
    """The step-by-step table from the lab guide (letters, their codes and the result)."""
    # text of 18 letters + key CRIPTOGRAFIE (12 letters) -> CRIPTOGRAFIECRIPTO
    key = (key * (len(text) // len(key) + 1))[:len(text)]
    # the result row: the cryptogram (encrypt) or the decrypted message (decrypt)
    res = vigenere(text, key, sign)
    # name of the calculation row: M+K for encryption, C-K for decryption
    op = "M+K" if sign > 0 else "C-K"
    # the 6 rows of the table; each row = (row name, list with one value for every letter)
    rows = [("Text", list(text)), ("Key", list(key)),
            ("Text code", [CODE[c] for c in text]), ("Key code", [CODE[c] for c in key]),
            (f"{op} mod 31", [CODE[c] for c in res]), ("Result", list(res))]
    return "\n".join(f"{name:>12} | " + " ".join(f"{v:>2}" for v in vals) for name, vals in rows)




def ask(prompt, check):
    """Read a value until it is valid; the user is told what range of characters is accepted."""
    while True:                        # repeat until the input is valid
        value = input(prompt)          # read what the user types
        try:
            # check is prepare_key (for the key) or prepare (for the text);
            # if the input is valid, return the cleaned value and leave the loop
            return check(value)
        except InputError as e:
            print(f"  Error: {e}")     # invalid -> print the reason, the loop asks again


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdin.reconfigure(encoding="utf-8")
    print(f"Vigenere cipher, Romanian alphabet ({N} letters), key length >= {MIN_KEY}")
    while True:                        # the menu is shown again after every operation, until 0 is chosen
        print("\n1 - encrypt   2 - decrypt   3 - show the alphabet   0 - exit")
        choice = input("Choose the operation: ").strip()     # strip() removes extra spaces around the choice
        if choice == "0":              # 0 -> leave the loop, the program ends
            break
        if choice == "3":              # 3 -> print every letter with its code, on two lines (0-15 and 16-30)
            for start in (0, 16):
                print("  ".join(f"{c}={i:<2}" for i, c in enumerate(ALPHABET) if start <= i < start + 16))
            continue                   # back to the menu
        if choice not in ("1", "2"):   # any other choice is not a valid menu option
            print("  Error: choose 1, 2, 3 or 0")
            continue
        sign = 1 if choice == "1" else -1                     
        
        what = "message" if sign > 0 else "cryptogram"       
        key = ask("Key: ", prepare_key)
        # lambda makes a small function that calls prepare() with the word "message" or "cryptogram"
        text = ask(f"{what.capitalize()}: ", lambda s: prepare(s, what))
        # show the cleaned input (no spaces, upper case) and the key
        print(f"\nPrepared {what}: {text}")
        print(f"Key: {key} ({len(key)} letters)")
        # the step-by-step table only fits on the screen for short texts, so it is shown for <= 24 letters
        if len(text) <= 24:
            print(table(text, key, sign))
        # the actual encryption / decryption
        result = vigenere(text, key, sign)
        print(("Cryptogram: " if sign > 0 else "Decrypted message: ") + result)


if __name__ == "__main__":
    main()
