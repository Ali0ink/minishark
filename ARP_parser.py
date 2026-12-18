import struct


def arp_mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)

def arp_ip_str(b: bytes) -> str:
    return ".".join(str(x) for x in b)

def arp_parser(buf: bytes) -> int:

    arp_format = "!HHBBH6s4s6s4s"

    hw_type, proto_type, hw_len, proto_len, op, src_mac, src_ip, dst_mac, dst_ip = \
        struct.unpack(arp_format, buf[:42])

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

