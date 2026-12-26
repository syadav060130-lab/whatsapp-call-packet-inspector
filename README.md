# Call Packet Inspector

A Windows desktop tool that captures and analyses STUN/TURN traffic from calls (WhatsApp, Telegram, Messenger).

## Features
- STUN message decoding
- Call session grouping, with Direct (P2P) or Relayed (TURN) classification
- IP geolocation, reverse DNS and map view
- PCAP, text and PDF export

## Requirements
- Windows 10/11, Python 3, [Npcap](https://npcap.com)
- Administrator rights to capture packets

## Run
    pip install -r requirements.txt
    python app.py

## Build the exe
Run `build_exe.bat`. The exe is created in `dist/`. A ready-built exe can be offered under **Releases**.

## Limitations and privacy
- Public IPs seen in STUN traffic are sent to ip-api.com over unencrypted HTTP for geolocation.
- IP location is approximate. An endpoint is often a relay server, not the other caller.

## Responsible use
Capture only on your own devices and networks, or with written authorisation.
