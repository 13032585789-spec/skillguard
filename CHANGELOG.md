# Changelog

## 0.2.0 (2026-12-14)
- Fewer false positives on real repos: blocklists, detection regexes, IOC tables, negated
  instructions, `--force-with-lease`, `systemctl enable`, `authorized_keys` mentions,
  `curl | python3 script.py`, `disableBypassPermissionsMode`, prose `>`
- New SG-C20 (medium): chat webhooks / bot APIs; removed from SG-C09
- `.github/` skipped; docs/tests skipped when the whole repo is one Skill
- Study scripts (`study/select_repos.py`, `study/scan_repos.py`) and pilot results on 100 repos

## 0.1.0 (2026-12-14)
- First release: `skillguard scan PATH|GitHub URL`, `skillguard rules`
- 23 line rules plus hidden-Unicode, `allowed-tools`, base64-rescan and secret+upload checks
- Context calibration from 8 real Skill repos (see docs/calibration.md)
- text / json / sarif / markdown output, `--fail-on` exit codes, composite GitHub Action
