def rotl(x, r, w=16):
    return ((x << r) & ((1 << w) - 1)) | (x >> (w - r))

def rotr(x, r, w=16):
    return (x >> r) | ((x << (w - r)) & ((1 << w) - 1))

def speck_key_schedule(k, rounds=22, w=16):
    l = k[1:]
    k = [k[0]]
    mask = (1 << w) - 1
    for i in range(rounds - 1):
        l_i = rotr(l[i], 8, w)
        l_i = ((l_i + k[i]) & mask) ^ i
        k_i = rotl(k[i], 3, w) ^ l_i
        l.append(l_i)
        k.append(k_i & mask)
    return k

def speck_encrypt_block(p, rk, w=16):
    mask = (1 << w) - 1
    x, y = p
    for k in rk:
        x = (rotr(x, 7, w) + y) & mask
        x ^= k
        y = rotl(y, 2, w) ^ x
    return x, y

def speck_decrypt_block(c, rk, w=16):
    mask = (1 << w) - 1
    x, y = c
    for k in reversed(rk):
        y = rotr(y ^ x, 2, w)
        x = ( ( (x ^ k) - y ) & mask )
        x = rotl(x, 7, w)
    return x, y

def text_to_blocks(text):
    data = [ord(c) for c in text]
    if len(data) % 2 != 0:
        data.append(0)
    return [(data[i], data[i + 1]) for i in range(0, len(data), 2)]

def blocks_to_text(blocks):
    chars = []
    for a, b in blocks:
        if a != 0:
            chars.append(chr(a))
        if b != 0:
            chars.append(chr(b))
    return ''.join(chars)

def encrypt_file(infile, outfile, rk):
    with open(infile, "r", encoding="utf-8") as f:
        text = f.read()
    blocks = text_to_blocks(text)
    encrypted = [speck_encrypt_block(b, rk) for b in blocks]
    with open(outfile, "w") as f:
        for a, b in encrypted:
            f.write(f"{a} {b}\n")
    print(f"Encrypted file saved as {outfile}")

def decrypt_file(encfile, outfile, rk):
    with open(encfile, "r") as f:
        lines = f.readlines()
    blocks = [(int(a), int(b)) for a, b in (line.split() for line in lines)]
    decrypted = [speck_decrypt_block(b, rk) for b in blocks]
    text = blocks_to_text(decrypted)
    with open(outfile, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"Decrypted file saved as {outfile}")
    print(f"Recovered Text: {text}")

if __name__ == "__main__":
    key = [0x1918, 0x1110, 0x0908, 0x0100]
    rk = speck_key_schedule(key)

    encrypt_file("input.txt", "speck_encrypted.txt", rk)
    decrypt_file("speck_encrypted.txt", "speck_decrypted.txt", rk)
