import re
n = 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
h1 = bytes([0x42]*66)
H = int.from_bytes(h1, 'big')
z_old = (H & ((1<<521)-1)) % n      # ecdsa 0.17.0: low 521 bits
z_new = (H >> 7) % n                # ecdsa 0.17.1 / RFC 6979 bits2int: leftmost 521 bits
def parse(fn):
    t=open(fn).read(); m=re.search(r'r=([0-9a-f]+) s=([0-9a-f]+)', t); return int(m.group(1),16), int(m.group(2),16)
r0,s0 = parse('/tmp/claude-0/s/304957330756/scratchpad/sig_0170.txt')
r1,s1 = parse('/tmp/claude-0/s/304957330756/scratchpad/sig_0171.txt')
print("same r across versions (same k):", r0==r1)
print("different s across versions   :", s0!=s1)
k = (z_old - z_new) * pow(s0 - s1, -1, n) % n
d = (s0*k - z_old) * pow(r0, -1, n) % n
# expected d from the PoC: bytes i*73+5 with byte0 = 0
exp_d = bytearray((i*73+5)&0xff for i in range(66)); exp_d[0]=0
print("recovered d == signer's d     :", d == int.from_bytes(exp_d,'big'))
print("d =", hex(d))
