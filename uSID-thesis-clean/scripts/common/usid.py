#!/usr/bin/env python3
"""The single implementation of SRv6 uSID (NEXT-CSID) address arithmetic.

Every stage that needs to know what a uSID carrier looks like before or after an
endpoint has acted on it imports this module. There is deliberately only one
implementation:

    Stage 1  derives the expected carrier progression when it builds a plan.
    Stage 2  labels the active uSID at each hop of a journey.
    Stage 3  recomputes the shift and checks the observed address against it.
    analysis decodes the active uSID out of a captured destination address.

If Stage 1 and Stage 3 ever computed the shift differently, Stage 3 would be
verifying its own arithmetic rather than the router's, and the disagreement
would present as a PASS. Keeping one implementation removes that failure mode;
`tests/test_usid.py` pins the behaviour.

Reference: RFC 9800 Sections 4.1.1 (uN) and 4.1.2 (uA). A uSID carrier is a
128-bit IPv6 address made of a Locator-Block of `block_len` bits followed by
fixed-width uSIDs of `node_len` bits each. The endpoint copies the bits after
the active uSID up into its place and zero-fills the vacated low bits. The
reserved uSID value 0 marks the end of the carrier.
"""

import ipaddress

# The geometry every implementation must support (RFC 9800 Section 4.1): a
# 32-bit Locator-Block and 16-bit uSIDs. Used only where a declared local SID
# omits lblen/nflen; a SID that states its own geometry always wins.
DEFAULT_BLOCK_LEN = 32
DEFAULT_NODE_LEN = 16

# A 128-bit address with a 32-bit block holds at most six 16-bit uSIDs. The
# bound exists only so a malformed local-SID set cannot shift forever.
MAX_CARRIER_HOPS = 16

# RFC 9800 Section 2: the uSID value 0 is reserved and marks the end of a
# carrier. Bits beyond it are not uSIDs and must not ride along in a shift.
END_OF_CARRIER = 0


def normalize(addr):
    """Canonical IPv6 string, so a full-form and a compressed address compare equal.

    A value that is not a valid IPv6 address is handed back as text rather than
    rejected: callers compare it, they do not do arithmetic on it, and an
    unparseable address is a finding for the caller to report rather than an
    error to raise here.
    """
    if not addr:
        return None
    text = str(addr).strip()
    try:
        return str(ipaddress.IPv6Address(text))
    except ValueError:
        return str(addr)


def bare_address(value):
    """An address with any prefix length removed: 'fc00::1/64' -> 'fc00::1'."""
    if not value:
        return None
    text = str(value).strip()
    try:
        # IPv6Interface understands "address/prefixlen"; ".ip" drops the prefix.
        return str(ipaddress.IPv6Interface(text).ip)
    except ValueError:
        return normalize(value)


def in_block(addr, block):
    """Whether an address falls inside a declared SRv6 Locator-Block."""
    if not block:
        return False
    try:
        address = ipaddress.IPv6Address(addr)
        network = ipaddress.IPv6Network(block, strict=False)
        return address in network
    except ValueError:
        return False


def shift_carrier(addr, block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
    """The carrier after one NEXT-CSID shift: drop the active uSID, zero-fill.

    Keeps the leading `block_len` bits - the Locator-Block - unchanged and
    shifts everything below it left by one uSID, zero-filling the freed low
    bits. This is the transformation uN and uA apply to the destination address
    (RFC 9800 4.1.1, 4.1.2), so it is also the transformation an observed
    address is checked against.

    Raises:
        ValueError: `addr` is not a valid IPv6 address.
    """
    value = int(ipaddress.IPv6Address(addr))

    # 1s in the top `block_len` bits (the Locator-Block), 0s below.
    block_mask = ((1 << block_len) - 1) << (128 - block_len)
    tail_bits = 128 - block_len

    # Take the part below the block, shift it up by one uSID, and keep only the
    # bits that still fit under the block. The shift is what zero-fills the low
    # end, which is the behaviour RFC 9800 requires.
    tail_shifted = (value & ~block_mask) << node_len
    shifted = tail_shifted & ((1 << tail_bits) - 1)

    return str(ipaddress.IPv6Address((value & block_mask) | shifted))


def active_usid(addr, block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN,
                pad=False):
    """The uSID in the active position, as lowercase hex.

    Args:
        pad: zero-pad to the full width of a uSID ('0007' rather than '7').
            Use it when the value is shown next to others in a table; leave it
            off when the value is only compared.

    Raises:
        ValueError: `addr` is not a valid IPv6 address.
    """
    value = int(ipaddress.IPv6Address(addr))

    # The active uSID sits immediately after the Locator-Block. Slide it down to
    # the low bits and keep `node_len` of them.
    active = (value >> (128 - block_len - node_len)) & ((1 << node_len) - 1)

    if pad:
        return format(active, "0" + str(node_len // 4) + "x")
    return format(active, "x")


def active_usid_in_block(addr, block, node_len=DEFAULT_NODE_LEN):
    """The active uSID of a carrier, or None when the address is not a carrier.

    Used when reading captured packets, where a destination address may be a
    native address that a decapsulation behaviour has already exposed. Such an
    address carries no uSID, and reporting None keeps it out of a carrier trace
    rather than decoding meaningless bits.

    Args:
        block: the declared Locator-Block, as an `IPv6Network` or a string.
    """
    if not addr or block is None:
        return None
    try:
        network = ipaddress.IPv6Network(block, strict=False)
        address = ipaddress.IPv6Address(str(addr).strip())
    except ValueError:
        return None

    if address not in network:
        return None
    if 128 - network.prefixlen - node_len < 0:
        return None

    return active_usid(address, network.prefixlen, node_len, pad=True)


def walk_carrier(segment, block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
    """Read the uSIDs out of one carrier, returning (usid, carrier) per hop.

    Each returned address is the carrier as it appears while that uSID is
    active, so the sequence is the full destination-address progression a packet
    will show as it crosses the domain. Reading stops at the reserved uSID value
    0, and bits beyond it are dropped rather than shifted along - which is the
    one respect in which this is stricter than repeatedly calling
    `shift_carrier`. On a well-formed carrier (nothing but zeroes after the last
    uSID) the two agree, and `tests/test_usid.py` pins that.

    Returns:
        A list of (int usid, IPv6Address carrier) pairs; empty when `segment` is
        not a valid IPv6 address.
    """
    results = []

    try:
        value = int(ipaddress.IPv6Address(segment))
    except ValueError:
        return results

    block = (value >> (128 - block_len)) << (128 - block_len)
    tail_mask = (1 << (128 - block_len)) - 1

    # Read every uSID up to the end-of-carrier marker, repacking them so they
    # start immediately after the block with nothing trailing the last one.
    usids = []
    pending = 0
    position = 0
    offset = block_len
    while offset <= (128 - node_len):
        usid = (value >> (128 - offset - node_len)) & ((1 << node_len) - 1)
        if usid == END_OF_CARRIER:
            break
        usids.append(usid)
        pending = pending | (usid << (128 - block_len - (position + 1) * node_len))
        position = position + 1
        offset = offset + node_len

    # One (usid, carrier) pair per uSID, shifting the remainder up each time so
    # the next uSID moves into the active position.
    for usid in usids:
        results.append((usid, ipaddress.IPv6Address(block | pending)))
        pending = (pending << node_len) & tail_mask

    return results


def carrier_progression(segment, block_len=DEFAULT_BLOCK_LEN,
                        node_len=DEFAULT_NODE_LEN):
    """The destination addresses a carrier passes through, as canonical strings.

    The plain-text form of `walk_carrier`, for comparing a declared progression
    against an observed one.
    """
    return [str(carrier) for _usid, carrier in walk_carrier(segment, block_len, node_len)]
