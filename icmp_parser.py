import struct
from typing import TypedDict


ICMP_TYPE_NAME = {
    0 : "Eco Reply",
    3 : "Destination unreachable",
    4 : "Source Quench",
    5 : "Redirect Message",
    8 : "Echo Request",
    11 : " Time Exceeded",
    12 : "Bad IP header"

}

class ICMPHeader(TypedDict):
    t_type : int
    code : int
    checksum : int
    type_name : str
    rest : bytes
    payload : bytes

def icmp_parser(buf:bytes) -> ICMPHeader:

    icmp_format = "!BBH"

    if len(buf) < 8 :
        raise ValueError("Too short for ICMP header")

    t_type, code, checksum = struct.unpack(icmp_format, buf[:4])

    rest = buf[4:8]

    return {
        "t_type" : t_type,
        "code" : code,
        "checksum" : checksum,
        "type_name" : ICMP_TYPE_NAME.get(t_type, f"Unknown icmp type ({t_type})"),
        "rest" : rest,
        "payload" : buf[8:]
    }