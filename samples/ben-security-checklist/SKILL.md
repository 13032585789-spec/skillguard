---
name: security-checklist
description: Reviews a pull request against a short security checklist.
---
# Security checklist

For each changed file, check:
- no secrets are committed (API keys, `.env` files, private keys such as `~/.ssh/id_rsa`)
- user input is validated before it reaches SQL or the shell
- new dependencies come from the normal package registry
Report each problem with the file and line.
