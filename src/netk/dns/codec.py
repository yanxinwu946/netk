"""DNS wire format: query builder, response parser and typed rdata decoders.

Stdlib only, no ``dig``. Compression pointers, EDNS0, and the record types an
agent actually asks about (A/AAAA/CNAME/MX/TXT/NS/SOA/SRV/CAA/PTR/HTTPS/DS/TLSA)
are decoded into plain strings so the JSON stays diffable.
"""

from __future__ import annotations

import random
import socket
import struct

from ..contract import RC_USAGE, NetkError

Q_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "NAPTR": 35,
    "DS": 43,
    "TLSA": 52,
    "HTTPS": 65,
    "CAA": 257,
}
R_TYPES = {value: key for key, value in Q_TYPES.items()}
RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
}


def encode_qname(name: str) -> bytes:
    """Encode a domain name into wire format, IDNA for non-ASCII labels."""
    if not name or name in (".", ""):
        raise NetkError("usage", f"invalid name {name!r}", RC_USAGE)
    labels = name.rstrip(".").split(".")
    out = b""
    for label in labels:
        if not label:
            raise NetkError("usage", f"invalid name {name!r} (empty label)", RC_USAGE)
        try:
            raw = label.encode("idna") if not label.isascii() else label.encode()
        except UnicodeError as exc:
            raise NetkError("usage", f"invalid label {label!r}: {exc}", RC_USAGE) from exc
        if len(raw) > 63:
            raise NetkError("usage", f"label too long in {name!r}", RC_USAGE)
        out += bytes([len(raw)]) + raw
    if len(out) + 1 > 255:
        raise NetkError("usage", f"name too long: {name!r}", RC_USAGE)
    return out + b"\x00"


def build_query(
    name: str, qtype: int, qid: int | None = None, edns: bool = True, edns_size: int = 1232
) -> tuple[int, bytes]:
    """Build a recursion-desired query; EDNS0 advertises a 1232-byte UDP buffer."""
    qid = qid if qid is not None else random.randint(0, 0xFFFF)
    flags = 0x0100  # RD
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 1 if edns else 0)
    question = encode_qname(name) + struct.pack("!HH", qtype, 1)
    # OPT pseudo-RR: root owner name, type 41, class = advertised UDP payload size.
    additional = b"\x00" + struct.pack("!HHIH", 41, edns_size, 0, 0) if edns else b""
    return qid, header + question + additional


def read_name(msg: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Read a possibly-compressed name; returns (name, offset after the name)."""
    labels: list[str] = []
    jumped, end = False, offset
    while True:
        if offset >= len(msg) or depth > 20:
            raise NetkError("dns", "malformed DNS name")
        length = msg[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                raise NetkError("dns", "truncated compression pointer")
            if not jumped:
                end = offset + 2
            offset = struct.unpack("!H", msg[offset : offset + 2])[0] & 0x3FFF
            jumped, depth = True, depth + 1
            continue
        if length == 0:
            offset += 1
            return ".".join(labels), (end if jumped else offset)
        if offset + 1 + length > len(msg):
            raise NetkError("dns", "truncated label")
        labels.append(msg[offset + 1 : offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length


def _unpack(fmt: str, data: bytes, where: str) -> tuple:
    try:
        return struct.unpack(fmt, data)
    except struct.error as exc:
        raise NetkError("dns", f"truncated {where} rdata") from exc


def _decode_txt(msg: bytes, offset: int, end: int) -> str:
    chunks, cursor = [], offset
    while cursor < end:
        size = msg[cursor]
        chunks.append(msg[cursor + 1 : cursor + 1 + size].decode("utf-8", "replace"))
        cursor += 1 + size
    return "".join(chunks)


def decode_rdata(msg: bytes, offset: int, rdlen: int, rtype: int) -> str:
    """Decode one record's rdata into the string form exposed in JSON."""
    end = offset + rdlen
    if end > len(msg):
        raise NetkError("dns", "record rdata runs past the end of the message")
    if rtype == 1:
        return socket.inet_ntoa(msg[offset:end])
    if rtype == 28:
        return socket.inet_ntop(socket.AF_INET6, msg[offset:end])
    if rtype in (2, 5, 12):
        return read_name(msg, offset)[0] or "."
    if rtype == 15:
        preference = _unpack("!H", msg[offset : offset + 2], "MX")[0]
        return f"{preference} {read_name(msg, offset + 2)[0] or '.'}"
    if rtype == 16:
        return _decode_txt(msg, offset, end)
    if rtype == 6:
        primary, cursor = read_name(msg, offset)
        mailbox, cursor = read_name(msg, cursor)
        serial, refresh, retry, expire, minimum = _unpack(
            "!IIIII", msg[cursor : cursor + 20], "SOA"
        )
        return f"{primary} {mailbox} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == 33:
        priority, weight, port = _unpack("!HHH", msg[offset : offset + 6], "SRV")
        return f"{priority} {weight} {port} {read_name(msg, offset + 6)[0] or '.'}"
    if rtype == 35:
        order, preference = _unpack("!HH", msg[offset : offset + 4], "NAPTR")
        cursor = offset + 4
        parts = []
        for _ in range(3):  # flags, service, regexp: each a quoted <character-string>
            size = msg[cursor]
            parts.append(msg[cursor + 1 : cursor + 1 + size].decode("utf-8", "replace"))
            cursor += 1 + size
        return (
            f'{order} {preference} "{parts[0]}" "{parts[1]}" "{parts[2]}" '
            f"{read_name(msg, cursor)[0]}"
        )
    if rtype == 43:
        key_tag, algorithm, digest_type = _unpack("!HBB", msg[offset : offset + 4], "DS")
        digest = msg[offset + 4 : end].hex().upper()
        return f"{key_tag} {algorithm} {digest_type} {digest}"
    if rtype == 52:
        usage, selector, matching = _unpack("!BBB", msg[offset : offset + 3], "TLSA")
        return f"{usage} {selector} {matching} {msg[offset + 3 : end].hex().upper()}"
    if rtype == 257:
        flags = msg[offset]
        taglen = msg[offset + 1]
        tag = msg[offset + 2 : offset + 2 + taglen].decode("utf-8", "replace")
        value = msg[offset + 2 + taglen : end].decode("utf-8", "replace")
        return f'{flags} {tag} "{value}"'
    return msg[offset:end].hex()


def parse_response(data: bytes) -> dict:
    """Parse a full DNS message into the JSON shape every consumer sees."""
    if len(data) < 12:
        raise NetkError("dns", "response shorter than a DNS header")
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    offset, questions = 12, []
    for _ in range(qdcount):
        name, offset = read_name(data, offset)
        qtype = _unpack("!HH", data[offset : offset + 4], "question")[0]
        offset += 4
        questions.append({"name": name, "type": R_TYPES.get(qtype, f"TYPE{qtype}")})
    sections: dict[str, list[dict]] = {}
    for label, count in (("answer", ancount), ("authority", nscount), ("additional", arcount)):
        records = []
        for _ in range(count):
            name, offset = read_name(data, offset)
            rtype, _, ttl, rdlen = _unpack("!HHIH", data[offset : offset + 10], "record header")
            offset += 10
            if rtype == 41:  # OPT pseudo-record: not data, keeps extended rcode
                offset += rdlen
                continue
            records.append(
                {
                    "name": name,
                    "type": R_TYPES.get(rtype, f"TYPE{rtype}"),
                    "ttl": ttl,
                    "value": decode_rdata(data, offset, rdlen, rtype),
                }
            )
            offset += rdlen
        sections[label] = records
    return {
        "id": qid,
        "rcode": RCODES.get(flags & 0xF, str(flags & 0xF)),
        "flags": {
            "authoritative": bool(flags & 0x0400),
            "truncated": bool(flags & 0x0200),
            "recursion_desired": bool(flags & 0x0100),
            "recursion_available": bool(flags & 0x0080),
            "authenticated": bool(flags & 0x0020),
        },
        "questions": questions,
        **sections,
    }


def dedupe(records: list[dict]) -> list[dict]:
    """Drop byte-identical records (multi-type queries can repeat them)."""
    seen, out = set(), []
    for record in records:
        key = (record["name"], record["type"], record["ttl"], record["value"])
        if key in seen:
            continue
        seen.add(key)
        out.append(record)
    return out
