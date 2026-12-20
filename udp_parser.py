import struct
from typing import TypedDict


class UDPHeader(TypedDict):
    src_port : int
    dst_port : int
    length : int
    checksum : int
    payload : bytes


def udp_parser(buf:bytes) -> UDPHeader:

    udp_format = "!HHHH"

    if len(buf) < 8 :
        raise ValueError("Too short for udp header")

    src_port, dst_port, length, checksum = struct.unpack(udp_format, buf[:8])

    if len(buf) < length:
        raise ValueError(f"Buffer shorter than UDP length ({length})")
    
    payload = buf[8:length]

    return {
        "src_port" : src_port,
        "dst_port" : dst_port,
        "length" : length,
        "checksum" : checksum,
        "payload" : payload
    }