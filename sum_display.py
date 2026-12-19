def sum_display(pkt):
    eth = pkt["ethernet"]
    ip_v4 = pkt["IPv4"]
    arp = pkt["arp"]
    tcp = pkt["TCP"]

    src_mac = eth["src_mac"]
    dst_mac = eth["dst_mac"]
    proto_no = eth["eth_type"]
    proto = eth["ethertype_name"]

    print(f"Ethernet :{src_mac} -> {dst_mac} / protocol -> {proto_no:04x} ({proto})")

    if ip_v4:
        src_ip = ip_v4["src_ip"]
        dst_ip = ip_v4["dst_ip"]
        proto_num = ip_v4["protocol"]
        proto_name = ip_v4["proto_name"]
        print(f"IPv4 :{src_ip} -> {dst_ip} / protocol -> {proto_num:04x} ({proto_name})")

        if tcp:
            src_port = tcp["src_port"]
            dst_port = tcp["dst_port"]
            hdr_len = tcp["hdr_len"]
            flags = tcp["flags"]
            payload = tcp["payload"]
            print(f"TCP :{src_port} -> {dst_port} / len = {hdr_len} / Flags = {flags}")
            print(f"TCP payload : {payload}")


    if arp:
        op = arp["op"]
        src_mac = arp["src_mac"]
        src_ip = arp["src_ip"]
        dst_mac = arp["dst_mac"]
        dst_ip = arp["dst_ip"]
        print(f"ARP : op = {op} {src_mac} + {src_ip} -> {dst_mac} + {dst_ip}")

    print("=======================================================\n")
