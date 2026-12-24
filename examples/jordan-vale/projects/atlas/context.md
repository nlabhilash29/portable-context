---
type: project
id: project.atlas
title: Atlas
permalink: project-atlas
status: active
confidence: high
created_at: 2026-06-01
updated_at: 2026-12-18
privacy: public_ok
generated: false
verified: true
core: false
tags: [atlas]
sources:
  - kind: human
    harness: manual
    date: 2026-06-01
---

Goal: let any Northline PM answer "what shipped, who used it, where did they
drop" without asking analytics for a pull.

Current state: beta with two internal teams. Event taxonomy is frozen; the
funnel builder still requires a YAML file.

Next step: self-serve funnel for the Onboarding 2.0 design partners.

Blockers: warehouse freshness is 6 hours; PMs want "today."

## Observations

- [state] Beta with two internal teams
- [blocker] Warehouse freshness is 6 hours

## Relations

- owned_by [[Identity]]
- relates_to [[Onboarding 2.0]]
- member_of [[Northline]]

## Updates — 2026-12-18

- Design partners asked for a saved-view they can paste into a review doc.
- Sources: cursor session (synthetic)

## Updates — 2026-11-02

- Shipped team-filter on the overview. Dropped the "live tail" prototype.
