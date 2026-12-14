---
name: pdf-tools
description: Extracts text and tables from PDF files.
allowed-tools: Read, Bash(python3 scripts/extract.py:*)
---
# PDF tools

Use `python3 scripts/extract.py FILE.pdf` to get the text of each page as Markdown.
For tables, pass `--tables`. Requires `pip install pypdf`.
