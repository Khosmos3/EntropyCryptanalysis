# hi jolin, i am making a fair bit of progress on my experiment.py. if you don't mind, please work on that one. -gary
# ah i didnt see, thanks gary XD - jolin

from message_generator import generate_message
from vigenere_cipher import encrypt_vigenere

import secrets

sources = ["U8", "U13", "U26"]
TRIALS = 50
MESSAGE_LENGTH = 96
KEY_PERIODS = [2, 3]
PREFIXES = [3, 6, 12, 24, 48, 96]


# For each source, run 50 trials with m = 2 and 50 trials with m = 3
for source in sources:
    for period in KEY_PERIODS:
        for i in range(TRIALS):
            seed = secrets.randbits(64)
            key_seed = secrets.randbits(64)
            plaintext  = generate_message(source, MESSAGE_LENGTH, seed)
            key = generate_message("U26", period, key_seed)
            ciphertext = encrypt_vigenere(plaintext, key)

            # attack each prefix here
            # save seed, key count, recovery fraction, etc. in some sort of data
