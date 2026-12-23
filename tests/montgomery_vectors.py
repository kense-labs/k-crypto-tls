"""Independent expected outputs for the production fixed-width multiplier."""
from pathlib import Path
import random
import subprocess
import tempfile

PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def vectors(modulus):
    # Include pairs at every internal limb boundary and near the modulus.
    boundaries = [0, 1, 2, modulus - 2, modulus - 1]
    for bit in range(32, 256, 32):
        boundaries.extend([2**bit - 1, 2**bit, 2**bit + 1])
    cases = [(x, y) for x in boundaries for y in boundaries]
    rng = random.Random(256)
    cases.extend((rng.randrange(modulus), rng.randrange(modulus)) for _ in range(4096 - len(cases)))
    factor = pow(2**256, -1, modulus)
    for x, y in cases:
        yield b"".join(v.to_bytes(32, "big") for v in (x, y, x*y*factor % modulus))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "vectors.bin"
        path.write_bytes(b"".join(vectors(PRIME)) + b"".join(vectors(ORDER)))
        subprocess.run(["build/products", path], check=True, timeout=30)
