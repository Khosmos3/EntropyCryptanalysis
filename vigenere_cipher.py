ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Helper function to translate letters to numbers
def letter_to_number(l):
    return ALPHABET.index(l.upper())

# Helper function to translate numbers to letters
def number_to_letter(n):
    return ALPHABET[n % 26]

# Encrypts y_i = (x_i + k_((i-1) mod m + 1)) mod 26
# Key repeats and a final partial block just uses a prefix of the keyword (no padding)
# Returns the string
def encrypt_vigenere(plaintext, key):
    encrypted = ""
    for index, p in enumerate(plaintext):
        encrypted += number_to_letter(letter_to_number(p) + letter_to_number(key[index % len(key)]))
    return encrypted

# Decrypts by subtracting the same shifts mod 26
# Returns the string
def decrypt_vigenere(ciphertext, key):
    decrypted = ""
    for index, c in enumerate(ciphertext):
        decrypted += number_to_letter(letter_to_number(c) - letter_to_number(key[index % len(key)]))
    return decrypted

# Names used in the project handout
encrypt = encrypt_vigenere
decrypt = decrypt_vigenere

if __name__ == "__main__":
    assert encrypt("ACFH", "DE") == "DGIL"
    assert decrypt("DGIL", "DE") == "ACFH"
    print("vigenere.py self-test passed")
