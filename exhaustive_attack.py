import itertools

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def letter_to_number(ch):
    return ALPHABET.index(ch.upper())


def number_to_letter(n):
    return ALPHABET[n % 26]


def exhaustive_attack(ciphertext, m, S):
    """Try all 26^m keywords. A keyword is compatible if every decrypted
    letter is in S. Stops checking a keyword at the first bad letter.
    Returns count of candidate keys or the key if there's only 1 candidate."""
    allowed = set(S)
    c_nums = [letter_to_number(c) for c in ciphertext]
    count = 0
    found = None
    for shifts in itertools.product(range(26), repeat=m):
        ok = True
        for i, c in enumerate(c_nums):
            if number_to_letter(c - shifts[i % m]) not in allowed:
                ok = False
                break  # early stop
        if ok:
            count += 1
            found = shifts  # only keep the last one, not all survivors
    key = "".join(number_to_letter(k) for k in found) if count == 1 else None
    # changed how this returns. sorry chang. didnt change much -gary
    if count == 1:
        return key
    else:
        return count
