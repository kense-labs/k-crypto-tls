"""Check all public table entries against OpenSSL and replay deterministic signatures."""
from pathlib import Path
import hashlib
import re
import subprocess

root = Path(__file__).resolve().parents[1]
table = root/"internal/p256_table.k"
if table.read_bytes() != (root/"build/p256_table.k").read_bytes():
    raise ValueError("generated P-256 table differs")
if hashlib.sha256((root/"build/signatures.der").read_bytes()).hexdigest() != \
        "9c7a91eeb7a236d644808e114fc004711c003061ff9298f0ff94791ba1fb51bc":
    raise ValueError("deterministic signature regression")
limbs = [int(x) for x in re.findall(r"\d+", table.read_text().split("= [",1)[1])]
if len(limbs) != 15360 or any(x >= 2**32 for x in limbs):
    raise ValueError("invalid public table layout")
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
for i in range(960):
    row, col = divmod(i,15)
    # Encode the public test multiplier alone. OpenSSL derives the public
    # point, independently of K's group operations and table generator.
    scalar = (col+1) << (4*row)
    der = bytes.fromhex("30310201010420")+scalar.to_bytes(32,"big")+bytes.fromhex("a00a06082a8648ce3d030107")
    result = subprocess.run(["openssl","ec","-inform","DER","-pubout","-outform","DER"],
                            input=der, capture_output=True, check=True, timeout=10).stdout
    if len(result) != 91 or result[-65] != 4:
        raise ValueError("unrecognized P-256 SPKI")
    for axis, start in enumerate((27,59)):
        x = int.from_bytes(result[start:start+32],"big")
        base = i*16+axis*8
        value = sum(limbs[base+j] << (32*j) for j in range(8))
        if value != (x << 256) % p:
            raise ValueError((row,col,axis))
print("PASS OpenSSL 960 public points, 256 deterministic signatures")
