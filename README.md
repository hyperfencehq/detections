# Hyperfence detections

Free detection rules and hunting queries from [Hyperfence](https://hyperfence.com/?utm_source=github&utm_medium=referral&utm_campaign=detections), published with each threat write-up. No sign-up needed.

Each pack lists the logs it needs, ships Sigma sources with converted Splunk (SPL) and Microsoft Sentinel / Defender (KQL) queries, and includes synthetic test events: a suspicious case that must alert and a normal case that must not.

## Packs

| Pack | What it covers | Write-up |
|---|---|---|
| [artex](artex/) | ARTEX, the AI agent framework attackers use against Entra ID and web servers: 3 Hyperfence rules, 1 hunt, 89 SigmaHQ rules pinned to commit 9688134, FBI indicators as CSV | [Tool page](https://hyperfence.com/tools/artex-detections?utm_source=github&utm_medium=referral&utm_campaign=detections) and [defender playbook](https://hyperfence.com/insights/artex-defender-playbook?utm_source=github&utm_medium=referral&utm_campaign=detections) |

## Before you alert on anything

These queries are a starting point. Check the required logs, tables and fields, test each query against your own data, and tune it before it pages anyone. A match is a lead to investigate, not attribution. Each pack's README explains its limits.

## License and credit

Detection Rule License (DRL) 1.1. Rules taken from [SigmaHQ](https://github.com/SigmaHQ/sigma) keep their upstream author, rule ID, pinned source link and license notice; keep those notices when you redistribute. Rules written by Hyperfence (`hf_*.yml`) use the same license.

## Problems or improvements

Open an issue with the rule name, your log source and what you saw. False positive reports are welcome.

## How the rules are tested

Every change runs [the tests](.github/workflows/tests.yml) on GitHub's machines:

1. Every rule parses as Sigma and passes the SigmaHQ checks.
2. Every Hyperfence rule and hunt has synthetic test events: a suspicious case that must alert and a normal case that must not. The Sigma logic runs over them in SQLite, the approach Zircolite uses.
3. Every KQL query is checked against Microsoft's documented table schemas for columns, types and known values.

The tests also run weekly, so a change in the tools is caught even when the rules do not change.
