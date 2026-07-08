"""usid_math.py — pure functions for uSID (NEXT-C-SID) address arithmetic.

A uSID *container* is one 128-bit IPv6 address that carries an entire
micro-program (RFC 9800): a 32-bit locator block followed by consecutive
16-bit micro-SIDs, zero-padded at the tail. Consuming the *active* uSID
(the one immediately after the block) is a 16-bit left shift of everything
after the block, with zero fill — the End.uN forwarding primitive.

This lab's geometry (from the behavior registry): block fcbb:3000::/32,
lblen 32, nflen 16.
"""

import ipaddress

BLOCK_BITS = 32          # locator-block length (lblen)
USID_BITS = 16           # micro-SID length (nflen)
END_OF_CONTAINER = 0     # all-zero uSID marks the end of the container


def addr_bytes(addr: str) -> bytes:
    return ipaddress.IPv6Address(addr).packed


def addr_str(b: bytes) -> str:
    return str(ipaddress.IPv6Address(b))


def usid_list(container: str, block_bits: int = BLOCK_BITS) -> list[int]:
    """The 16-bit micro-SIDs carried after the block, up to (excluding)
    the first end-of-container marker (0x0000)."""
    b = addr_bytes(container)
    start = block_bits // 8
    usids = []
    for i in range(start, 16, USID_BITS // 8):
        v = (b[i] << 8) | b[i + 1]
        if v == END_OF_CONTAINER:
            break
        usids.append(v)
    return usids


def usid_hex(v: int) -> str:
    """Human form of one micro-SID, zero-padded to 16 bits ("0007")."""
    return f"{v:04x}"


def block_of(container: str, block_bits: int = BLOCK_BITS) -> str:
    """The locator block as a prefix string ("fcbb:3000::/32")."""
    net = ipaddress.IPv6Network(f"{container}/{block_bits}", strict=False)
    return str(net)


def shift(container: str, block_bits: int = BLOCK_BITS,
          shift_bits: int = USID_BITS) -> str:
    """End.uN consumption: remove the active uSID (the shift_bits directly
    after the block), move everything behind it up, zero-fill the tail.

    This is the byte-exact transformation Phase 2 verified for BH001:
    out[0:4] == in[0:4], out[4:14] == in[6:16], out[14:16] == 0.
    """
    b = addr_bytes(container)
    blk, sh = block_bits // 8, shift_bits // 8
    return addr_str(b[:blk] + b[blk + sh:] + bytes(sh))


def is_shift_of(da_in: str, da_out: str, block_bits: int = BLOCK_BITS,
                shift_bits: int = USID_BITS) -> bool:
    """Byte-level fact: is da_out exactly da_in with one uSID consumed?"""
    di, de = addr_bytes(da_in), addr_bytes(da_out)
    blk, sh = block_bits // 8, shift_bits // 8
    return (de[:blk] == di[:blk]
            and de[blk:16 - sh] == di[blk + sh:]
            and de[16 - sh:] == bytes(sh))


def in_prefix(addr: str, prefix: str) -> bool:
    return (ipaddress.IPv6Address(addr)
            in ipaddress.IPv6Network(prefix, strict=False))


def prefix_len(prefix: str) -> int:
    return ipaddress.IPv6Network(prefix, strict=False).prefixlen


def longest_prefix_match(addr: str, prefixes: list[str]) -> str | None:
    """LPM over a list of prefix strings — models the FIB lookup that
    selects which localSID (if any) a destination address matches."""
    best, best_len = None, -1
    a = ipaddress.IPv6Address(addr)
    for p in prefixes:
        net = ipaddress.IPv6Network(p, strict=False)
        if a in net and net.prefixlen > best_len:
            best, best_len = p, net.prefixlen
    return best
