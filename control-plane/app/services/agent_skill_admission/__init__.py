# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill admission: what a version needs before it is published.

* `scan_queue`: a scan is queued here and run by the Core Gateway's scan
  worker, which has the skill runner scan the version's exact content in
  its sandbox (no network, no credentials) with the Cisco AI Defense
  skill-scanner 2.3.2 or NVIDIA SkillSpector 2.13.7 (local static analysers
  only) and records the normalised, redacted result as evidence bound to
  that content hash. The Control Plane never calls the runner.
* `policy`: the tenant's admission policy, versioned and audited.
* `content_check`: Brutor's own check of a version's files, in the Control
  Plane: commands a host would run on load, and shells `allowed-tools`
  pre-approves without limits.
* `decision`: the decision for one version (content identity, trusted
  origin, each required scanner, the content check, separation of duties).
* `rescan`: when a published version is scanned again, and what a new result
  means for it (`app/services/agent_skill_rescan_sweep.py` asks and commits).
* `authorship`: who wrote a version (`agent_skills.content_authors`).
* `service`: queue scans, decide, publish through admission, exceptions.

"Not scanned" is never clean, and neither is a scan still queued or
running; a required scanner's pending scan, error, timeout, partial
analysis or not running blocks publication (and distribution). Both
editions (Community).

This module imports nothing itself: the database models load `authorship`.
"""
