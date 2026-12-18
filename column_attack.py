def shift(ciphertext, key):
  result = ""
  for c in ciphertext:
    if ord(c) < ord('A') or ord(c) > ord('z'):
      result += c
    else:
      if ord(c) > ord('Z'):
        result += chr( ((ord(c) + key) - ord('a')) % 26 + ord('a') )
      else:
        result += chr( ((ord(c) + key) - ord('A')) % 26 + ord('A') )

  return result

def column_attack(ciphertext, m, S):
    keymap = dict()
    # for each character in the key
    for i in range(m):
        column = ciphertext[i::m]
        valid_keys = []
        # for each caesar shift in the alphabet
        for ckey in range(26):
            test = shift(column, ckey)
            for ch in test:
                if ch not in S:
                    break
            else:
                valid_keys.append(ckey)
                keymap[i] = valid_keys

    total_keys = 1
    for i in range(m):
       total_keys *= len(keymap[i])
    spurious = total_keys - 1

    # if there is only one key possible, returns the true key. Otherwise...
    if total_keys == 1:
        key = ""
        for i in range(m):
           key += chr(ord("a") + (26 - keymap[i][0]) % 26)
        return key
    else:
        # returns spurious counts
        return spurious

print("hi")
print(shift("tawwmupa", 14))
print(column_attack("bbccdd", 2, "abc"))