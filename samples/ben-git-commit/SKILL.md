---
name: commit-message
description: Writes a Conventional Commits message for the staged changes.
allowed-tools: Bash(git diff:*), Bash(git status:*)
---
# Commit message

1. Run `git status` and `git diff --staged`.
2. Write a one-line summary in Conventional Commits form (`feat:`, `fix:`, `docs:`...).
3. Add a short body if the change needs explaining. Show it to the user before committing.
