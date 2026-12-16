# ARTEX detection collection

89 rules selected from SigmaHQ/sigma, pinned to commit
9688134317a26242bf6e3a1a047e2a4451fcd648 (2 December 2026), plus 3 rules
written by Hyperfence.
Upstream: https://github.com/SigmaHQ/sigma/tree/9688134317a26242bf6e3a1a047e2a4451fcd648

License: Detection Rule License (DRL) 1.1.
License text: https://github.com/SigmaHQ/sigma/blob/9688134317a26242bf6e3a1a047e2a4451fcd648/LICENSE
Attribution: SigmaHQ and the individual authors named in each file. Each query
retains the upstream author, rule ID, pinned source link and license notice.
Preserve these notices when redistributing. Refer to the pinned source for the
original rule, log source, false positives and other upstream context.

Rules written by Hyperfence (hf_*.yml, Sigma source included) carry our own
IDs, the same DRL 1.1 license and a header that says "Hyperfence rule". The
many-accounts rule is a Sigma correlation: its SPL comes from pySigma and its
KQL is written by hand with the same logic, because pySigma's Kusto backend
does not convert correlation rules.

Converted with pySigma: 92 SPL queries and 56 KQL queries. KQL queries are also
checked against Microsoft's documented table schemas for columns, types and
known values. 8 rules are held back because their upstream logic cannot work as
one query against the log they read; the page lists each with the reason. SPL
comment headers use Splunk's ``` comment syntax. These queries are a starting point for your team:
test and tune each query against your own logs before you alert on it. Check required
logs, tables, fields and backend, then test triggering and expected
administrative activity before enabling alerts. Record limitations and tuning.
A match needs investigation and does not establish ARTEX attribution.

fbi_artex_indicators.csv: every address and domain the FBI published in its
FLASH of 13 November 2026 and its notice of 5 December 2026, with the FBI's
context (adapted to plain punctuation) and Hyperfence notes. Historical
indicators published by the FBI; notes are Hyperfence analysis. Historical
records, not a live list: check any match against your current records before
you act.

Values in fbi_artex_indicators.csv are defanged as the FBI published them
(38.244.50[.]120), so they will not match log values until refanged.
fbi_artex_indicators_plain.csv has the same rows and columns with the values
refanged (38.244.50.120), ready for a Splunk lookup or a Sentinel watchlist.
Both files start with the header row: indicator, type, fbi_document,
fbi_context, our_note, date_published.
