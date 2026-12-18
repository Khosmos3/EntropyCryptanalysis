# hi jolin, working on plotting the graphs rn. feel free to review the code -hgary
from message_generator import generate_message
from vigenere import encrypt_vigenere
from column_attack import column_attack
from exhaustive_attack import exhaustive_attack

import secrets
import random

sources = ["U8", "U13", "U26"]
sets = {}
sets["U8"] = "ACFHLQUY"
sets["U13"] = "ABDEGJKMPRTVY"
sets["U26"] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
TRIALS = 50
MESSAGE_LENGTH = 96
KEY_PERIODS = [2, 3]
PREFIXES = [3, 6, 12, 24, 48, 96]

# Set a master seed to make runs reproducible
MASTER_SEED = 418
master = random.random.Random(MASTER_SEED)
def new_seed():
    return secrets.randbits(64) if
MASTER_SEED is None else
master.getgrandbits(64)

recorded_data = dict()

# For each source, run 50 trials with m = 2 and 50 trials with m = 3
for source in sources:
    for period in KEY_PERIODS:
        for prefix_length in PREFIXES:
            ca_keys_total = 0
            ea_keys_total = 0
            ca_unique_count = 0
            ea_unique_count = 0

            for i in range(TRIALS):
                seed = new_seed()
                key_seed = new_seed()
                plaintext  = generate_message(source, MESSAGE_LENGTH, seed)
                key = generate_message("U26", period, key_seed)
                ciphertext = encrypt_vigenere(plaintext, key)
                S = sets[source]

                # attack each prefix here
                ca_spur_keys = column_attack(ciphertext, prefix_length, S)
                if isinstance(ca_spur_keys, str):
                    ca_spur_keys = 1
                    ca_unique_count += 1
                ca_keys_total += ca_spur_keys

                ea_spur_keys = exhaustive_attack(ciphertext, prefix_length, S)
                if isinstance(ea_spur_keys, str):
                    ea_spur_keys = 1
                    ea_unique_count += 1
                ea_keys_total += ea_spur_keys
            
            ca_keys_mean = ca_keys_total / TRIALS
            ea_keys_mean = ea_keys_total / TRIALS
            ca_recovery_frac = ca_unique_count / TRIALS
            ea_recovery_frac = ea_unique_count / TRIALS
            recorded_data[(source, period, prefix_length, "column", "mean")] = ca_keys_mean
            recorded_data[(source, period, prefix_length, "exhaustive", "mean")] = ea_keys_mean
            recorded_data[(source, period, prefix_length, "column", "frac")] = ca_recovery_frac
            recorded_data[(source, period, prefix_length, "exhaustive", "frac")] = ea_recovery_frac
                # save seed, key count, recovery fraction, etc. in some sort of data

