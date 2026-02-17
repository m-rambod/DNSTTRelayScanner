# DNSTTRelayScanner

🚧 **Work in Progress**

DNSTTRelayScanner is a fast, multi-threaded DNS scanner designed to discover **low‑latency, DNSTT‑ready DNS resolvers**.

## What is DNSTT?
DNSTT (DNS over TXT Tunneling) is one of the protocols that can establish **a minimal and very slow form of connectivity** when normal internet access is disrupted or heavily restricted.  
It works by encapsulating network traffic inside DNS TXT records, allowing data to pass through DNS infrastructure when other protocols are blocked.

## Why this scanner?
Not every DNS server can be used as a DNSTT relay.

A DNSTT‑ready DNS server must:
- Respond quickly to DNS queries
- Support **TXT records**
- Have **real internet access** (not just cached responses)
- Be reachable from within the affected network

Realistically, the DNS servers must also be **within the same IP range / region where “the internet is having a bad day”** — you know which places this usually applies to 🙂

This scanner helps identify suitable DNS relays by:
- Measuring DNS query latency (RTT)
- Verifying TXT record support
- Checking real internet connectivity via the DNS server
- Exporting valid results in structured JSON format

## Use case
DNSTTRelayScanner is intended for research, network resilience testing, and building DNSTT tunnels in restricted or degraded network environments.

## License
MIT License
