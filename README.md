# Basic Network Sniffer

CodeAlpha Cyber Security Internship, Task 1
**Author:** Salami Bukola

## Overview
A Python program that captures network packets, shows their source and destination IP addresses, protocol, ports and payload, and saves them for analysis in Wireshark.

## Tools
- Kali Linux
- Python 3 and Scapy
- Wireshark

## How to run
```bash
sudo apt install python3-scapy
sudo python3 sniffer.py
```
While it captures (60 seconds), generate traffic in a second terminal:
```bash
ping -c 4 google.com
curl http://example.com
```
`sudo` is needed because capturing packets requires administrator rights.

## Key concepts
- **Packet:** a small unit of data sent across a network. It is built in layers, and each layer has its own header.
- **Packet sniffing:** capturing packets as they pass through a network interface, to study or troubleshoot traffic.
- **IP address:** identifies where a packet comes from and where it is going. IPv4 looks like `10.0.2.15`. IPv6 is longer and written in hexadecimal.
- **Port:** identifies the service or program on a device. DNS uses port 53 and HTTP uses port 80.
- **TCP:** sets up a connection before sending data and resends anything lost. Web traffic commonly uses it.
- **UDP:** sends data without setting up a connection. It is faster but does not guarantee delivery. Most simple DNS lookups use it.
- **ICMP / ICMPv6:** carries status and error messages. `ping` uses its echo request and echo reply.
- **DNS:** translates names such as `google.com` into IP addresses.
- **HTTP:** transfers web pages without encryption. HTTPS is the encrypted version.

## How data flows in this test
When I run `curl http://example.com`:

1. My computer asks a DNS server for the address of `example.com`.
2. The DNS server replies with its IPv4 and IPv6 addresses.
3. My computer opens a TCP connection to port 80 using a three-step handshake: SYN, SYN-ACK, ACK.
4. It sends an HTTP `GET /` request.
5. The server replies with `200 OK` and the web page.
6. The connection is closed.

## How the code works

### Imports
```python
from scapy.all import sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, Raw
```
- `sniff` captures packets from the network.
- `wrpcap` writes packets to a `.pcap` file.
- `IP`, `IPv6`, `TCP`, `UDP` and `ICMP` are the protocol layers to look for.
- `Raw` is data that Scapy has not decoded further.

### The `show` function
`def show(pkt):` runs once for each captured packet, held in `pkt`.

**Step 1: find the IP version**
```python
if IP in pkt:
    ip, number = pkt[IP], pkt[IP].proto
elif IPv6 in pkt:
    ip, number = pkt[IPv6], pkt[IPv6].nh
else:
    return
```
`ip` holds the IP layer, which contains the addresses. `number` says what comes next, for example 6 for TCP, 17 for UDP, 1 for ICMP and 58 for ICMPv6. Packets without IP, such as ARP, are skipped.

**Step 2: identify the protocol**

The `if` / `elif` chain checks for TCP, UDP, ICMP and ICMPv6. For TCP and UDP it also reads `sport` (source port) and `dport` (destination port).

**Step 3: display the result**
```python
print(f"{ip.src} -> {ip.dst} | {proto}")
```
`ip.src` is the sender and `ip.dst` is the receiver.

**Step 4: display the payload**
```python
if Raw in pkt:
    print(f"   Payload: {pkt[Raw].load[:60]}")
```
`[:60]` limits the output to the first 60 bytes. Bytes that are not readable text appear as `\x..`. Scapy decodes DNS itself, so DNS packets show no raw payload.

### Capture and save
```python
packets = sniff(prn=show, timeout=60)
wrpcap("capture.pcap", packets)
```
- `prn=show` calls `show` for every packet.
- `timeout=60` stops the capture after 60 seconds.
- All captured packets, including those not printed, are saved to `capture.pcap`.

## What I did and observed
I ran the sniffer, used `ping` and `curl` to create traffic, then opened the capture in Wireshark.

| Wireshark filter | What I saw |
|---|---|
| `dns` | A (IPv4), AAAA (IPv6) and PTR (reverse) lookups on port 53 |
| `icmp` | 4 echo requests and 4 echo replies |
| `http` | `GET /` and `200 OK`, sent over IPv6 |

## Screenshots
![Capture](sniffer.py_1.PNG)
![DNS filter](sniffer.py_2.PNG)
![ICMP filter](sniffer.py_3.PNG)
![HTTP filter](sniffer.py_4.PNG)

## What I learned
- How DNS, ICMP, TCP and HTTP appear on a network
- That HTTP is unencrypted, so its contents can be read
- Why checking results against a trusted tool matters

## Ethical use
Only capture traffic on your own device or on a network you have permission to monitor.
