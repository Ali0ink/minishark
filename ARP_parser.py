import struct
from typing import TypedDict


class ARPHeader(TypedDict):
    hw_type: int
    proto_type: int
    hw_len: int
    proto_len: int
    op: int
    src_mac: str
    src_ip: str
    dst_mac: str
    dst_ip: str

def arp_mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)

def arp_ip_str(b: bytes) -> str:
    return ".".join(str(x) for x in b)

def arp_parser(buf: bytes) -> ARPHeader:

    arp_format = "!HHBBH6s4s6s4s"

    if len(buf) < 28 :
        raise ValueError("Too short for ARP header")

    hw_type, proto_type, hw_len, proto_len, op, src_mac, src_ip, dst_mac, dst_ip = \
        struct.unpack(arp_format, buf[:28])

    return {
        "hw_type" : hw_type,
        "proto_type" : proto_type,
        "hw_len" : hw_len,
        "proto_len" : proto_len,
        "op" : op,
        "src_mac" : arp_mac_str(src_mac),
        "src_ip" : arp_ip_str(src_ip),
        "dst_mac" : arp_mac_str(dst_mac),
        "dst_ip" : arp_ip_str(dst_ip)
    }

