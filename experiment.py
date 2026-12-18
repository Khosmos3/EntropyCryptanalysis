# hi jolin, working on plotting the graphs rn. feel free to review the code -hgary
from message_generator import generate_message
from vigenere import encrypt_vigenere, decrypt_vigenere
from column_attack import column_attack
from exhaustive_attack import exhaustive_attack

import csv
import secrets
import random
import math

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
MASTER_SEED = 418 # 418 because its our course code but it can be anything
master = random.Random(MASTER_SEED)
def new_seed():
    return secrets.randbits(64) # if MASTER_SEED is None else master.getrandbits(64)

recorded_data = dict()
raw_rows = []

# For each source, run 50 trials with m = 2 and 50 trials with m = 3
for source in sources:
    for period in KEY_PERIODS:
        recorded_data[(source, period, "column", "mean")] = []
        recorded_data[(source, period, "exhaustive", "mean")] = []
        recorded_data[(source, period, "column", "frac")] = []
        recorded_data[(source, period, "exhaustive", "frac")] = []
        S = sets[source]

        trials = []
        for i in range(TRIALS):
            seed = new_seed()
            key_seed = new_seed()
            plaintext  = generate_message(source, MESSAGE_LENGTH, seed)
            key = generate_message("U26", period, key_seed)
            ciphertext = encrypt_vigenere(plaintext, key)
            assert decrypt_vigenere(ciphertext, key) == plaintext
            trials.append((i, seed, key_seed, key, ciphertext))
        
        for prefix_length in PREFIXES:
            ca_keys_total = 0
            ea_keys_total = 0
            ca_unique_count = 0
            ea_unique_count = 0
            
            for (i, seed, key_seed, key, ciphertext) in trials:
                # attack each prefix here
                ca_spur_keys = column_attack(ciphertext, prefix_length, S)
                if isinstance(ca_spur_keys, str):
                    assert ca_spur_keys.upper() == key # a unique key must be the true key
                    ca_spur_keys = 1
                    ca_unique_count += 1
                ca_keys_total += ca_spur_keys

                ea_spur_keys, ea_key = exhaustive_attack(ciphertext, prefix_length, S)
                if ea_key is not None:
                    assert ea_key == key
                    ea_spur_keys = 1
                    ea_unique_count += 1
                ea_keys_total += ea_spur_keys

                assert ca_spur_keys == ea_spur_keys, "attacks disagree"
                raw_rows.append(dict(source=source, m=period, trial=i, seed=seed, key_seed=key_seed,
                                     key=key, n=prefix_length, count=ca_spur_keys,
                                     spurious=ca_spur_keys - 1, unique=int(ca_spur_keys == 1)))
            
            ca_keys_mean = ca_keys_total / TRIALS - 1
            ea_keys_mean = ea_keys_total / TRIALS - 1
            ca_recovery_frac = ca_unique_count / TRIALS
            ea_recovery_frac = ea_unique_count / TRIALS
            recorded_data[(source, period, "column", "mean")].append(ca_keys_mean)
            recorded_data[(source, period, "exhaustive", "mean")].append(ea_keys_mean)
            recorded_data[(source, period, "column", "frac")].append(ca_recovery_frac)
            recorded_data[(source, period, "exhaustive", "frac")].append(ea_recovery_frac)
            # save seed, key count, recovery fraction, etc. in some sort of data

print(recorded_data)

def theory(S, m):
    # H_L, R_L, H(K), and n0 for source S and period m
    HL = math.log2(len(sets[S]))
    RL = 1 - HL / math.log2(26)
    HK = m * math.log2(26)
    n0 = m / RL if RL > 1e-12 else None
    return HL, RL, HK, n0

def bound_spurious(S, m, n):
    # Theorem 2.11 lower bound  26^m / 26^(n R_L) - 1
    RL = theory(S, m)[1]
    return max(0.0, 26 ** m / 26 ** (n * RL) - 1)

def exact_spurious(S, m, n):
    # Exact E[|K(y)|] - 1 for these sources
    # Columns are independent
    # E|K(y)| = prod_j sum_d (|S & (S-d)|/|S|)^(L_j), where L_j = length of column j
    allowed = {ord(c) - 65 for c in sets[S]}
    total = 1.0
    for j in range(m):
        L = len(range(j, n, m))
        f = 0.0
        for d in range(26):
            r = sum(1 for x in allowed if (x + d) % 26 in allowed)
            f += (r / len(allowed)) ** L
        total *= f
    return total - 1

def write_csv(name, rows):
    with open(name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

write_csv("results_raw.csv", raw_rows)

summary = []
for source in sources:
    for period in KEY_PERIODS:
        for n in PREFIXES:
            summary.append(dict(source=source, m=period, n=n, trials=TRIALS,
                                mean_spurious=recorded_data[(source, period, "column", "mean")][PREFIXES.index(n)],
                                unique_fraction=recorded_data[(source, period, "column", "frac")][PREFIXES.index(n)],
                                exact_expected=exact_spurious(source, period, n),
                                bound=bound_spurious(source, period, n)))
write_csv("results_summary.csv", summary)
