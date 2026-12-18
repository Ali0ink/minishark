import struct
from typing import TypedDict


PROTO_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP"
}


class IPv4(TypedDict):
    version : int
    ihl : int
    header_len : int
    dscp : int
    total_len : int
    id : int
    flags : int
    frag_offset : int
    ttl : int
    protocol : int
    ip_checksum : int
    src_ip : str
    dst_ip : str 
    ip_payload : bytes
    proto_name : str


def ip_str(byte:bytes) -> str:
    return ".".join(str(x) for x in byte)


def ipv4_parser(buf:bytes) -> IPv4:

    ip4_format = "!BBHHHBBH4s4s"

    if len(buf) < 20 :
        raise ValueError("Too short for ip header")
    
    ver_ihl, dscp, total_len, ident, flags_frag, ttl, protocol, checksum, src, dst = \
        struct.unpack(ip4_format, buf[:20])

    version = ver_ihl >> 4 & 0xF
    ihl = ver_ihl & 0xF

    if ihl < 5:
        raise ValueError(f"Invalid IHL: {ihl} must be >= 5")

    header_len = ihl * 4 
    flags = flags_frag >> 13 & 0x7
    frag_off = flags_frag & 0x1FFF

    ip_payload = buf[header_len:total_len]

    return{
        "version" : version,
        "ihl" : ihl,
        "header_len" : header_len,
        "dscp" : dscp,
        "total_len" : total_len,
        "id" : ident,
        "flags": flags,
        "frag_offset" : frag_off,
        "ttl" : ttl,
        "protocol" : protocol,
        "ip_checksum" : checksum,
        "src_ip" : ip_str(src),
        "dst_ip" : ip_str(dst),
        "ip_payload" : ip_payload,
        "proto_name": PROTO_NAMES.get(protocol, f"Unknown({protocol})")
    }