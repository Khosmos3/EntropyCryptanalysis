# hi jolin, working on plotting the graphs rn. feel free to review the code -hgary
from message_generator import generate_message
from vigenere_cipher import encrypt_vigenere, decrypt_vigenere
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
    return secrets.randbits(64) if MASTER_SEED is None else master.getrandbits(64)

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
                ca_spur_keys = column_attack(ciphertext[:prefix_length], period, S)
                if isinstance(ca_spur_keys, str):
                    assert ca_spur_keys.upper() == key # a unique key must be the true key
                    ca_spur_keys = 1
                    ca_unique_count += 1
                ca_keys_total += ca_spur_keys

                ea_spur_keys, ea_key = exhaustive_attack(ciphertext[:prefix_length], period, S)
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

theory_rows = []
for source in sources:
    for period in KEY_PERIODS:
        HL, RL, HK, n0 = theory(source, period)
        theory_rows.append(dict(source=source, size=len(sets[source]), m=period, HL=round(HL, 4),
                                RL=round(RL, 4), HK=round(HK, 4),
                                n0="none" if n0 is None else round(n0, 2)))
write_csv("theory.csv", theory_rows)

print("== Theory ==")
for r in theory_rows:
    print(r)
print("\n== Main experiment (MASTER_SEED =", MASTER_SEED, ") ==")
for r in summary:
    print(f"{r['source']:>3} m={r['m']} n={r['n']:>2}  mean spurious={r['mean_spurious']:10.2f} "
          f"(exact E={r['exact_expected']:10.2f}, bound={r['bound']:10.2f})  unique={r['unique_fraction']:.2f}")

# make figures
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

colors = {"U8": "#257de0", "U13": "#f47230", "U26": "#00b894"}
markers = {"U8": "o", "U13": "s", "U26": "^"}
plt.rcParams.update({"font.family": "serif", "font.size": 9})

for fig_name, key, ylabel, logy in [
        ("fig1_spurious.png", "mean_spurious", "1 + mean spurious-key count (log scale)", True),
        ("fig2_unique.png", "unique_fraction", "Unique-recovery fraction", False)]:
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), sharey=True)
    for ax, period in zip(axes, KEY_PERIODS):
        for source in sources:
            rows = [r for r in summary if r["source"] == source and r["m"] == period]
            x = [r["n"] for r in rows]
            y = [(1 + r[key]) if logy else r[key] for r in rows]
            ax.plot(x, y, marker=markers[source], color=colors[source], lw=1.6, ms=5, label=source)
            if logy and source != "U26":  # Theorem 2.11 lower bound, dotted
                ax.plot(x, [1 + r["bound"] for r in rows], ls=":", color=colors[source], lw=1.2)
            if not logy: # unicity-distance reference
                n0 = theory(source, period)[3]
                if n0:
                    ax.axvline(n0, ls=":", color=colors[source], lw=1.0)
        ax.set_xscale("log", base=2)
        ax.set_xticks(PREFIXES)
        ax.set_xticklabels(PREFIXES)
        if logy:
            ax.set_yscale("log")
        ax.set_xlabel("Ciphertext length n (letters)")
        ax.set_title(f"Key period m = {period}")
        ax.grid(alpha=0.25, lw=0.5)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    axes[0].set_ylabel(ylabel)
    axes[1 if logy else 0].legend(frameon=False, title="Source", loc="center right")
    fig.tight_layout()
    fig.savefig(fig_name, dpi=300)
    plt.close(fig)
