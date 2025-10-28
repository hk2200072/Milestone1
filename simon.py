
def rotl(x, r, w=16):
    return ((x << r) & ((1 << w) - 1)) | (x >> (w - r))

def rotr(x, r, w=16):
    return (x >> r) | ((x << (w - r)) & ((1 << w) - 1))

Z0 = 0b11111010001001010110000111001101111101000100101011000011100110

def simon_key_schedule(k, rounds=32, w=16):
    m = len(k)
    mask = (1 << w) - 1
    for i in range(m, rounds):
        tmp = rotr(k[i - 1], 3, w) ^ k[i - 3]
        tmp ^= rotr(tmp, 1, w)
        z = (Z0 >> ((i - m) % 62)) & 1
        k.append((~k[i - m] ^ tmp ^ z ^ 0x3) & mask)
    return k[:rounds]

def simon_encrypt_block(p, rk, w=16):
    mask = (1 << w) - 1
    l, r = p
    for k in rk:
        l, r = (r ^ ((rotl(l, 1, w) & rotl(l, 8, w)) ^ rotl(l, 2, w)) ^ k) & mask, l
    return l, r

def simon_decrypt_block(c, rk, w=16):
    mask = (1 << w) - 1
    l, r = c
    for k in reversed(rk):
        l, r = r, (l ^ ((rotl(r, 1, w) & rotl(r, 8, w)) ^ rotl(r, 2, w)) ^ k) & mask
    return l, r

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
    encrypted = [simon_encrypt_block(b, rk) for b in blocks]
    with open(outfile, "w") as f:
        for a, b in encrypted:
            f.write(f"{a} {b}\n")
    print(f"Encrypted file saved as {outfile}")

def decrypt_file(encfile, outfile, rk):
    with open(encfile, "r") as f:
        lines = f.readlines()
    blocks = [(int(a), int(b)) for a, b in (line.split() for line in lines)]
    decrypted = [simon_decrypt_block(b, rk) for b in blocks]
    text = blocks_to_text(decrypted)
    with open(outfile, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"Decrypted file saved as {outfile}")
    print(f"Recovered Text: {text}")

if __name__ == "__main__":
    key = [0x1918, 0x1110, 0x0908, 0x0100]
    rk = simon_key_schedule(key)
    encrypt_file("input.txt", "simon_encrypted.txt", rk)
    decrypt_file("simon_encrypted.txt", "simon_decrypted.txt", rk)
