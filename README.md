# Inferno Mini SOC

A small security monitoring project. It inspects network traffic,
raises alerts for suspicious activity and shows them on a web dashboard.

## What it looks for
- SQL injection patterns
- Cross-site scripting (XSS) patterns
- Path traversal patterns
- Suspicious ARP activity

## Built with
Python, FastAPI, Scapy, SQLAlchemy and SQLite

## Main files
- `ids.py`: inspects network packets and sends alerts
- `main.py`: backend and API
- `index.html`: web dashboard
- `attack_simulator.py`: creates sample security events for testing

## How to run (Kali Linux)

    ./setup_kali.sh
    ./start_inferno.sh

Then open http://127.0.0.1:8000

## Limitations
- Pattern matching can cause false alarms and miss new attacks
- It cannot read encrypted (HTTPS) traffic
- It is a learning project, not for production use

## Responsible use
Use this only on systems and networks you own or have permission to test.

## Credits
Developed by Fardeen Desai together with his brother.
