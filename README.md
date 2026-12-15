# MiniShark

A manual Wireshark-like packet analyzer written in Python using `struct`.

## Features
- Packet capture (raw socket)
- Ethernet / IP / TCP / UDP header parsing
- ...

## Requirements
- Python 3.x
- root/sudo (for raw sockets)

## Usage
```bash
sudo python3 minishark.py <iface>
