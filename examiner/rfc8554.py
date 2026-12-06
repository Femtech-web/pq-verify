"""Independent, deliberately straightforward RFC 8554 verification.

Written from RFC 8554 sections 4.6, 5.4.2 and 6.3. No project verifier or
signer code is imported. SHA-256 M32/N32 types only. Not a production library.
"""
from hashlib import sha256
from hmac import compare_digest

LMOTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}
LMS_HEIGHT = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}


class InvalidEncoding(ValueError):
    pass


def u32(value):
    return value.to_bytes(4, "big")


def number(data, offset):
    if offset < 0 or offset + 4 > len(data):
        raise InvalidEncoding("truncated uint32")
    return int.from_bytes(data[offset:offset + 4], "big")


def coefficient(data, index, width):
    byte = data[index * width // 8]
    shift = 8 - width - ((index * width) % 8)
    return (byte >> shift) & ((1 << width) - 1)


def signature_length(signature):
    """Length of first complete LMS signature; permits a following HSS key."""
    ots_type = number(signature, 4)
    if ots_type not in LMOTS:
        raise InvalidEncoding("unsupported LM-OTS type")
    _, chains, _ = LMOTS[ots_type]
    lms_offset = 40 + chains * 32
    lms_type = number(signature, lms_offset)
    if lms_type not in LMS_HEIGHT:
        raise InvalidEncoding("unsupported LMS type")
    size = lms_offset + 4 + 32 * LMS_HEIGHT[lms_type]
    if len(signature) < size:
        raise InvalidEncoding("truncated authentication path")
    return size


def verify_lms(public_key, message, signature):
    """Return False for every malformed encoding and invalid signature."""
    try:
        if len(public_key) != 56:
            return False
        lms_type, ots_type = number(public_key, 0), number(public_key, 4)
        if lms_type not in LMS_HEIGHT or ots_type not in LMOTS:
            return False
        width, chains, checksum_shift = LMOTS[ots_type]
        height = LMS_HEIGHT[lms_type]
        if len(signature) != 44 + 32 * (chains + height):
            return False
        leaf_index = number(signature, 0)
        if leaf_index >= 2 ** height or number(signature, 4) != ots_type:
            return False
        if number(signature, 40 + chains * 32) != lms_type:
            return False
        identifier = public_key[8:24]
        prefix = identifier + u32(leaf_index)
        digest = sha256(prefix + b"\x81\x81" + signature[8:40] + message).digest()
        checksum = sum((1 << width) - 1 - coefficient(digest, i, width)
                       for i in range(256 // width)) << checksum_shift
        expanded_digest = digest + checksum.to_bytes(2, "big")
        chain_ends = []
        for chain_index in range(chains):
            temporary = signature[40 + chain_index * 32:72 + chain_index * 32]
            for step in range(coefficient(expanded_digest, chain_index, width), (1 << width) - 1):
                temporary = sha256(prefix + chain_index.to_bytes(2, "big") + bytes([step]) + temporary).digest()
            chain_ends.append(temporary)
        ots_public_key = sha256(prefix + b"\x80\x80" + b"".join(chain_ends)).digest()
        node_index = (1 << height) + leaf_index
        node = sha256(identifier + u32(node_index) + b"\x82\x82" + ots_public_key).digest()
        path_offset = 44 + chains * 32
        for level in range(height):
            sibling = signature[path_offset + level * 32:path_offset + (level + 1) * 32]
            children = sibling + node if node_index & 1 else node + sibling
            node_index //= 2
            node = sha256(identifier + u32(node_index) + b"\x83\x83" + children).digest()
        return compare_digest(node, public_key[24:56])
    except (InvalidEncoding, OverflowError, IndexError):
        return False


def verify_hss(public_key, message, signature):
    """RFC 8554 section 6.3; requires exactly the declared number of levels."""
    try:
        if len(public_key) != 60:
            return False
        levels = number(public_key, 0)
        if not 1 <= levels <= 8 or number(signature, 0) != levels - 1:
            return False
        key, offset = public_key[4:], 4
        for _ in range(levels - 1):
            length = signature_length(signature[offset:])
            child = signature[offset + length:offset + length + 56]
            if len(child) != 56 or not verify_lms(key, child, signature[offset:offset + length]):
                return False
            key = child
            offset += length + 56
        return verify_lms(key, message, signature[offset:])
    except (InvalidEncoding, OverflowError, IndexError):
        return False
