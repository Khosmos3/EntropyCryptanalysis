import math
import numpy as np

english_freqs = np.array([0.0817, 0.0149, 0.0278, 0.0425, 0.1270, 0.0223, 0.0202, 0.0609, 0.0697, 0.0015, 0.0077, 0.0403, 0.0241, 0.0675, 0.0751, 0.0193, 0.0010, 0.0599, 0.0633, 0.0906, 0.0276, 0.0098, 0.0236, 0.0015, 0.0197, 0.0007])

# Helper function to translate letters to numbers
def letter_to_number(l):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return alphabet.index(l.upper())

# Helper function to translate numbers to letters
def number_to_letter(n):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return alphabet[n%26]

# Finds the best autocorrelation value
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

# Receives a Vigenere ciphertext and decrypts it
def decrypt_vigenere(ciphertext):
    print("Autocorrelating...")
    AMOUNT = 10 # number of key lengths to check
    # to store calculated averages and keys
    averages = np.zeros(AMOUNT)
    keys = [""] * AMOUNT
    ciphertext = ciphertext.upper()

    for i in range(1, AMOUNT):
        print("Key length", i, ": ", end="")
        # Print raw autocorrelation values
        for j in range(i):
            auto = autocorrelation(ciphertext[j::i])
            print("[", f"{auto[0]:0.4f}", end="] ")
            keys[i] += auto[1]
        print("\nRMSE: ", end="")
        average = 0
        # Print RMSE values
        for j in range(i):
            rmse = (0.0656-autocorrelation(ciphertext[j::i])[0])**2
            average += rmse
            print("[", f"{rmse:0.4f}", end="] ")
        averages[i] = average / i
        print()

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
    print(decrypted)

with open("text.txt", "r", encoding="utf-8") as file:
    content = file.read()

decrypt_vigenere(content)