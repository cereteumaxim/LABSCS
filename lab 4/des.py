"""Lab 4 (Cryptography and Security) - the DES algorithm, Task 2.4.

Task 2.4: in the DES algorithm the message (8 characters) is given. Find L1.
(my number in the group list is n = 4, and n mod 11 = 4 -> Task 2.4)

In DES the 64-bit message block M first goes through the initial permutation IP
and the result is split into two halves of 32 bits:
    IP(M) = L0 R0
The first round of the Feistel network computes
    L1 = R0,   R1 = L0 XOR f(R0, K1)
so L1 is the right half of IP(M) and it does not depend on the key.

Usage:
    python des.py      # menu: enter a message / random message / show the tables
"""

# random - for the random message, string - the sets of characters it is made of,
# sys - only to switch the console to UTF-8
import random
import string
import sys

# IP: the initial permutation of DES. Bit number i of IP(M) is bit number IP[i] of M
# (the bits are counted from 1, from the left, as in the standard and in the guide).
IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

# the printable characters of the ASCII table: codes 32 (space) .. 126 (~)
FIRST, LAST = 32, 126
HEX_DIGITS = "0123456789ABCDEF"
RANGE_HINT = ("allowed characters: the ASCII table, codes 32-126 - the letters A-Z, a-z, "
              "the digits 0-9,\n  the space and the signs ! \" # $ % & ' ( ) * + , - . / "
              ": ; < = > ? @ [ \\ ] ^ _ ` { | } ~")
# the characters of a random message (the space is left out, so it is easy to read)
RANDOM_CHARS = string.ascii_letters + string.digits + string.punctuation


# A separate class lets the menu catch exactly these errors and ask again (as in Lab 3).
class InputError(ValueError):
    pass


# ------------------------------------------------------------------------------
# Checking of the input
# ------------------------------------------------------------------------------

def prepare_message(text):
    """Return the 8 bytes of the message.
    Normally 8 ASCII characters are expected; "0x" + 16 hex digits is also accepted,
    so the example from the guide (M = 0123456789ABCDEF) can be checked."""
    if text.lower().startswith("0x"):
        digits = "".join(text[2:].split()).upper()        # "0x01 23 ab" -> "0123AB"
        bad = sorted({c for c in digits if c not in HEX_DIGITS})
        if bad:
            raise InputError(f"after 0x only the hex digits 0-9, A-F may follow, "
                             f"not: {' '.join(bad)}")
        if len(digits) != 16:
            raise InputError(f"after 0x there are {len(digits)} hex digits, "
                             f"16 are needed (64 bits)")
        return bytes.fromhex(digits)
    # the spaces are NOT removed: a space is also a character of the message (code 32)
    bad = sorted({c for c in text if not FIRST <= ord(c) <= LAST})
    if bad:
        shown = " ".join(c if c.isprintable() else f"U+{ord(c):04X}" for c in bad)
        raise InputError(f"the message contains characters that are not in the ASCII "
                         f"table: {shown}\n  {RANGE_HINT}")
    if len(text) != 8:
        raise InputError(f"the message has {len(text)} characters, it must have exactly 8 "
                         f"(8 x 8 bits = 64 bits)")
    return text.encode("ascii")


def ask(prompt, check):
    """Read a value until it is valid; after an error the user is told what is accepted."""
    while True:
        value = input(prompt)
        try:
            return check(value)
        except InputError as e:
            print(f"  Error: {e}")


# ------------------------------------------------------------------------------
# The computation
# ------------------------------------------------------------------------------

def to_bits(data):
    # every byte (character code) is written with 8 bits: 67 -> "01000011"
    return "".join(f"{b:08b}" for b in data)


def bits_to_hex(bits):
    # groups of 4 bits -> one hex digit: "0100" -> "4"
    return "".join(HEX_DIGITS[int(bits[i:i + 4], 2)] for i in range(0, len(bits), 4))


def permute(bits, table):
    # output bit i is input bit table[i]; "- 1" because the table counts from 1
    return "".join(bits[t - 1] for t in table)


def group(bits, size):
    # only for printing: "11110000..." -> "1111 0000 ..."
    return " ".join(bits[i:i + size] for i in range(0, len(bits), size))


def find_l1(data):
    """All the steps of Task 2.4 for the 8 bytes of the message."""
    m = to_bits(data)                   # step 1: M, 64 bits
    ip = permute(m, IP)                 # step 2: the initial permutation
    l0, r0 = ip[:32], ip[32:]           # step 3: the two halves
    l1 = r0                             # step 4: round 1 of the Feistel network, L1 = R0
    return {"M": m, "IP": ip, "L0": l0, "R0": r0, "L1": l1}


# ------------------------------------------------------------------------------
# Printing of the tables and of the steps
# ------------------------------------------------------------------------------

def show_ip_table():
    print("Table IP (initial permutation), 8 x 8:")
    for row in range(8):
        print("  " + " ".join(f"{t:2}" for t in IP[8 * row:8 * row + 8]))


def show_ascii_table():
    # 95 printable characters in 5 columns: code in decimal, in hex and the character
    print("ASCII table (printable characters, codes 32-126):  dec hex char")
    codes = list(range(FIRST, LAST + 1))
    rows = (len(codes) + 4) // 5
    for r in range(rows):
        cells = [codes[r + rows * c] for c in range(5) if r + rows * c < len(codes)]
        print("  " + "     ".join(f"{c:3} {c:02X} {chr(c) if c != 32 else 'sp':<2}"
                                  for c in cells))


def show_steps(data):
    s = find_l1(data)
    m = s["M"]

    # Step 1 - the table of the codes of the 8 characters
    print("\nStep 1. Every character is replaced by its ASCII code, written with 8 bits:")
    # the space is written as "space" so it can be seen; bytes given in hex that are not
    # printable characters are shown as "-"
    chars = ["space" if b == 32 else chr(b) if FIRST < b <= LAST else "-" for b in data]
    print("  Character | " + " ".join(f"{c:>8}" for c in chars))
    print("  Decimal   | " + " ".join(f"{b:>8}" for b in data))
    print("  Hex       | " + " ".join(f"{b:02X}".rjust(8) for b in data))
    print("  Binary    | " + " ".join(f"{b:08b}" for b in data))
    print(f"M = {bits_to_hex(m)} (hex)")
    print(f"M = {group(m, 8)}")
    print("    (the bits of M are numbered 1..64 from the left)")

    # Step 2 - IP, row by row: the 8 positions of the table and the bits taken from M
    print("\nStep 2. Initial permutation: bit i of IP(M) = bit IP[i] of M")
    print("  table IP                     bits of M at these positions")
    for row in range(8):
        pos = IP[8 * row:8 * row + 8]
        half = "L0" if row < 4 else "R0"
        print("  " + " ".join(f"{t:2}" for t in pos) + "   ->   "
              + " ".join(m[t - 1] for t in pos) + f"    {half}")
    print(f"IP(M) = {group(s['IP'], 8)}")

    # Step 3 - the halves
    print("\nStep 3. IP(M) is divided into two halves of 32 bits:")
    print(f"L0 = {group(s['L0'], 4)}   ({bits_to_hex(s['L0'])})")
    print(f"R0 = {group(s['R0'], 4)}   ({bits_to_hex(s['R0'])})")

    # Step 4 - the first round; the key is not needed for L1
    print("\nStep 4. Round 1 of the Feistel network: L1 = R0,  R1 = L0 XOR f(R0, K1)")
    print("        (L1 does not depend on the key, so no key is needed)")
    print(f"\nL1 = {group(s['L1'], 4)}")
    print(f"L1 = {bits_to_hex(s['L1'])} (hex)")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdin.reconfigure(encoding="utf-8")
    print("DES, Task 2.4: the message (8 characters) is given, find L1")
    while True:                         # the menu is shown again until 0 is chosen
        print("\n1 - enter a message   2 - random message   3 - show the tables   0 - exit")
        choice = input("Choose the operation: ").strip()
        if choice == "0":
            break
        if choice == "1":
            data = ask("Message (8 characters, or 0x + 16 hex digits): ", prepare_message)
        elif choice == "2":
            text = "".join(random.choice(RANDOM_CHARS) for _ in range(8))
            print(f"Random message: {text}")
            data = text.encode("ascii")
        elif choice == "3":             # the tables used by the program
            show_ip_table()
            print()
            show_ascii_table()
            continue
        else:
            print("  Error: choose 1, 2, 3 or 0")
            continue
        show_steps(data)


if __name__ == "__main__":
    main()
