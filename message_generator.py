import math
import numpy as np
import random

sets = {}
sets["U8"] = "ACFHLQUY"
sets["U13"] = "ABDEGJKMPRTVY"
sets["U26"] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

def generate_message(S, n):
    message = ""
    for i in range(n):
        message += random.choice(sets[S])
    return message

print(generate_message("U8", 12))
print(generate_message("U13", 12))
print(generate_message("U26", 12))