import math
import numpy as np
import re

english_freqs = np.array([0.0817, 0.0149, 0.0278, 0.0425, 0.1270, 0.0223, 0.0202, 0.0609, 0.0697, 0.0015, 0.0077, 0.0403, 0.0241, 0.0675, 0.0751, 0.0193, 0.0010, 0.0599, 0.0633, 0.0906, 0.0276, 0.0098, 0.0236, 0.0015, 0.0197, 0.0007])

# Helper function to translate letters to numbers
def letter_to_number(l):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return alphabet.index(l.upper())

# Helper function to translate numbers to letters
def number_to_letter(n):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return alphabet[n%26]

# Removes all unwanted characters from a passage
def clean_text(text):
    cleaned = ""
    removed = []
    for index, c in enumerate(text):
        if re.fullmatch(r"[a-zA-Z]", c):
            cleaned += c
        else:
            removed.append((index, c))

    return cleaned, removed

# Restores the punctuation, etc. from a passage of cleaned text
def restore_text(clean, to_add):
    for char in to_add:
        clean = clean[:char[0]] + char[1] + clean[char[0]:]
    return clean

# Finds the best autocorrelation value of passage C with English alphabet
def autocorrelation(C):
    # Find frequency distribution
    C_freqs = np.zeros(26)
    for c in C:
        C_freqs[letter_to_number(c)] += 1
    C_freqs /= len(C)

    # Find best shift
    best = 0
    best_shift = 0
    for i in range(26):
        C_freqs_shifted = np.roll(C_freqs, shift=i) # shift highest peak
        if (np.sum(C_freqs_shifted * english_freqs) > best): # choose best
            best = np.sum(C_freqs_shifted * english_freqs)
            best_shift = i
    return (best, number_to_letter(-best_shift%26)) # return autocorrelation value and key

# Receives a Vigenere ciphertext and decrypts it. Less reliable but cool.
def decrypt_vigenere(ciphertext):
    print("Autocorrelating...")
    AMOUNT = 7 # number of key lengths to check
    averages = np.zeros(AMOUNT + 1) # stores calculated RMSE averages
    keys = [""] * (AMOUNT+1) # stores keys
    prepared = clean_text(ciphertext)
    ciphertext = prepared[0].upper()

    # Find RMSE for each key length
    for i in range(1, AMOUNT + 1):
        # Find each possible shift autocorrelation value for the key length
        for j in range(i):
            auto = autocorrelation(ciphertext[j::i])
            keys[i] += auto[1]

        # Find the average RSME of autocorrelations from expectation
        average = 0
        expectation = 0.0656 # Standard for 26 letter English
        for j in range(i):
            rmse = (expectation-autocorrelation(ciphertext[j::i])[0])**2
            average += rmse
        print(f"Key length {i} - Average RSME {average/i}")
        averages[i] = average / i

    print("Complete")
    
    # select the lowest RMSE
    best = averages[1:].argmin()+1
    print(f"Selected promising key length of {best} with key {keys[best]}")
    print("Decrypting...")

    index = 0
    decrypted = ""
    for c in ciphertext:
        decrypted += number_to_letter(letter_to_number(c) - letter_to_number(keys[best][index%best]))
        index += 1
    print("Complete")
    print(restore_text(decrypted, prepared[1]))

# Recieves a Vigenere ciphertext and key and decrypts. Boring.
def decrypt_vigenere_with_key(ciphertext, key):
    decrypted = ""
    prepared = clean_text(ciphertext)
    ciphertext = prepared[0]
    for index, c in enumerate(ciphertext):
        decrypted += number_to_letter(letter_to_number(c) - letter_to_number(key[index%len(key)]))

    print(f"Text decrypted with key {key}:\n{restore_text(decrypted, prepared[1])}")

# Recieves a plaintext and key and encrypts into Vigenere. Necessary.
def encrypt_vigenere(plaintext, key):
    encrypted = ""
    for index, p in enumerate(plaintext):
        encrypted += number_to_letter(letter_to_number(p) + letter_to_number(key[index%len(key)]))

    # print(f"Text encrypted with key {key}:\n{encrypted}")
    return encrypted
 

with open("text.txt", "r", encoding="utf-8") as file:
    content = file.read()

# decrypt_vigenere_with_key(content, "BALLS")

# decrypt_vigenere(content)

# encrypt_vigenere("HELLOTHISFUNCTIONWORKSYAY", "LOL")