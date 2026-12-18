import struct
from typing import TypedDict


ETHERTYPE = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x86DD: "IPv6",
    0x8100: "VLAN"
}

class EthernetHeader(TypedDict):
    dst_mac : str
    src_mac : str
    eth_type : int
    ethertype_name : str

def eth_string(byte: bytes)-> str:
    return ":".join(f"{x:02x}" for  x in byte)


def eth_parser(buf:bytes) -> EthernetHeader:

    eth_format = "!6s6sH"

    if len(buf) < 14 :
        raise ValueError("Too short for ethernet header")

    dst_mac, src_mac, eth_type = struct.unpack(eth_format, buf[:14])

    return{
        "dst_mac": eth_string(dst_mac),
        "src_mac": eth_string(src_mac),
        "eth_type": eth_type,
        "ethertype_name": ETHERTYPE.get(eth_type, f"Unknown(0x{eth_type:04x})")
    }
