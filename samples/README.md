# SkillGuard benchmark samples

Hand-written Skills used to measure the static scanner. `mal-*` samples copy the
*shape* of real malicious Skills (secret theft, curl-pipe-sh, hidden instructions,
persistence) but are inert: every host is a reserved `.example` domain or a
documentation IP (RFC 2606 / RFC 5737), and keys are fake. Do not install them.

`ben-*` samples are ordinary Skills. Some deliberately look risky on the surface
(a security checklist that talks about `~/.ssh`) so false positives are measured too.
Labels and the rules each sample must trigger are in `labels.json`.
