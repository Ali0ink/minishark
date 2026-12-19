import struct
from typing import TypedDict


class TcpHeader(TypedDict):
    src_port : int
    dst_port : int
    seq : int
    ack : int
    data_offset : int
    reserved : int
    flags : list[str]
    window : int
    urgent : int
    option : bytes
    payload : bytes


def flags_decoder(flags:bytes)->list:
    FLAGS = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
    active_flags = []
    for i, name in enumerate(FLAGS):
        if (flags >> i) & 1:
            active_flags.append(name)

    return active_flags


def tcp_parser(buf:bytes):

    tcp_format = "!HHIIBBHHH"

    if len(buf) < 20 :
        raise ValueError("Too short for TCP header")

    src_port, dst_port, seq, ack, data_reserved, flags, window, checksum, urgent = \
        struct.unpack(tcp_format, buf[:20])

    data_offset = (data_reserved >> 4) & 0xF
    reserved = data_reserved & 0xF

    hdr_len = data_offset * 4

    if len(buf) < hdr_len :
        raise ValueError(f"Buffer is less than TCP header len ({hdr_len})")

    option = buf[20:hdr_len]
    payload = buf[hdr_len:]

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "data_offset": data_offset,
        "reserved": reserved,
        "flags": flags_decoder(flags),
        "window": window,
        "checksum": checksum,
        "urgent" : urgent,
        "option": option,
        "payload": payload,
        "hdr_len" : hdr_len
    }
