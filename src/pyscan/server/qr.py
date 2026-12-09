"""A QR code, made here: the enrollment link for an authenticator app never leaves the console.

A two-factor secret drawn by a web service would hand that service the
secret. This encodes it locally, in byte mode at error correction level M,
versions 1 to 10 (up to 213 bytes: an otpauth:// link is about 120), following
ISO/IEC 18004. The result is a square of booleans; the page draws it on a
canvas, so no markup is ever built from it.
"""

from __future__ import annotations

# Level M, per version: (EC codewords per block, [(blocks, data codewords per block), ...]).
_BLOCKS: dict[int, tuple[int, list[tuple[int, int]]]] = {
    1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]),
    6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]),
    10: (26, [(4, 43), (1, 44)]),
}
_ALIGN: dict[int, list[int]] = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
    9: [6, 26, 46], 10: [6, 28, 50],
}
MAX_VERSION = 10
_LEVEL_M = 0  # the format bits of level M


class QrError(ValueError):
    """Too much to fit in a code this module makes."""


# -- Reed-Solomon over GF(256), polynomial 0x11d ------------------------------------
def _multiply(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _multiply(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _multiply(root, 0x02)
    return result


def ecc(data: list[int], degree: int) -> list[int]:
    """The error correction codewords for one block."""
    divisor = _divisor(degree)
    result = [0] * degree
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coefficient in enumerate(divisor):
            result[i] ^= _multiply(coefficient, factor)
    return result


# -- the codewords ---------------------------------------------------------------------
def _capacity(version: int) -> int:
    return sum(count * size for count, size in _BLOCKS[version][1])


def _version_for(length: int) -> int:
    for version in range(1, MAX_VERSION + 1):
        count_bits = 8 if version < 10 else 16
        if 4 + count_bits + 8 * length <= 8 * _capacity(version):
            return version
    raise QrError(f"{length} bytes do not fit in a version {MAX_VERSION} code.")


def codewords(payload: bytes, version: int) -> list[int]:
    """Data and error correction codewords, interleaved, for a byte-mode payload."""
    bits: list[int] = []

    def put(value: int, width: int) -> None:
        bits.extend((value >> i) & 1 for i in range(width - 1, -1, -1))

    put(0b0100, 4)
    put(len(payload), 8 if version < 10 else 16)
    for byte in payload:
        put(byte, 8)
    capacity = _capacity(version) * 8
    put(0, min(4, capacity - len(bits)))
    put(0, (8 - len(bits) % 8) % 8)
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(data) < _capacity(version):
        data.append(pad)
        pad ^= 0xEC ^ 0x11
    degree, groups = _BLOCKS[version]
    blocks: list[list[int]] = []
    at = 0
    for count, size in groups:
        for _ in range(count):
            blocks.append(data[at:at + size])
            at += size
    out = [block[i] for i in range(max(map(len, blocks))) for block in blocks if i < len(block)]
    corrections = [ecc(block, degree) for block in blocks]
    out += [block[i] for i in range(degree) for block in corrections]
    return out


# -- the matrix --------------------------------------------------------------------------
class _Grid:
    def __init__(self, version: int) -> None:
        self.version = version
        self.size = 17 + 4 * version
        self.dark = [[False] * self.size for _ in range(self.size)]
        self.fixed = [[False] * self.size for _ in range(self.size)]

    def set(self, x: int, y: int, dark: bool) -> None:
        self.dark[y][x] = dark
        self.fixed[y][x] = True

    def functions(self) -> None:
        size = self.size
        for i in range(size):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < size and 0 <= y < size:
                        self.set(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        spots = _ALIGN[self.version]
        last = len(spots) - 1
        for i, cy in enumerate(spots):
            for j, cx in enumerate(spots):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0)
        if self.version >= 7:
            remainder = self.version
            for _ in range(12):
                remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
            bits = self.version << 12 | remainder
            for i in range(18):
                dark = (bits >> i) & 1 == 1
                a, b = size - 11 + i % 3, i // 3
                self.set(a, b, dark)
                self.set(b, a, dark)

    def format_bits(self, mask: int) -> None:
        size = self.size
        data = _LEVEL_M << 3 | mask
        remainder = data
        for _ in range(10):
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
        bits = (data << 10 | remainder) ^ 0x5412

        def bit(i: int) -> bool:
            return (bits >> i) & 1 == 1

        for i in range(6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(8):
            self.set(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, size - 15 + i, bit(i))
        self.set(8, size - 8, True)

    def place(self, words: list[int]) -> None:
        size, i, total = self.size, 0, len(words) * 8
        right = size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(size):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = size - 1 - vert if upward else vert
                    if not self.fixed[y][x] and i < total:
                        self.dark[y][x] = (words[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def masked(self, mask: int) -> list[list[bool]]:
        out = [row[:] for row in self.dark]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fixed[y][x] and MASKS[mask](x, y):
                    out[y][x] = not out[y][x]
        return out


MASKS = (
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)


def _penalty(grid: list[list[bool]]) -> int:
    size = len(grid)
    score = 0
    for lines in (grid, [list(col) for col in zip(*grid, strict=True)]):
        for line in lines:
            run, colour = 0, None
            for cell in line:
                if cell == colour:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + run - 5
                    run, colour = 1, cell
            if run >= 5:
                score += 3 + run - 5
    for y in range(size - 1):
        for x in range(size - 1):
            if grid[y][x] == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, grid))
    score += abs(dark * 20 - size * size * 10) // (size * size) * 10
    return score


def encode(text: str) -> list[list[bool]]:
    """The modules of a QR code for `text`, row by row, True for dark; no quiet zone."""
    payload = text.encode("utf-8")
    version = _version_for(len(payload))
    grid = _Grid(version)
    grid.functions()
    grid.place(codewords(payload, version))
    best: tuple[int, int, list[list[bool]]] | None = None
    for mask in range(8):
        grid.format_bits(mask)
        candidate = grid.masked(mask)
        score = _penalty(candidate)
        if best is None or score < best[0]:
            best = (score, mask, candidate)
    if best is None:  # pragma: no cover - eight masks were tried
        raise QrError("No mask was tried.")
    grid.format_bits(best[1])
    return grid.masked(best[1])


def rows(text: str) -> list[str]:
    """The code as strings of 0 and 1, the form the console page draws."""
    return ["".join("1" if cell else "0" for cell in row) for row in encode(text)]
