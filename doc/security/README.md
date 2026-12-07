<!--
Copyright (c) 2026 Jurjen Stellingwerff
SPDX-License-Identifier: LGPL-3.0-or-later
-->
# Security write-ups

Each finding fixed in this repository is written up here once its fix has been installable
for a week ([SECURITY.md](https://github.com/loft-lang/loft/blob/main/SECURITY.md)): what was
wrong, who could reach it and how, the cause, the cure, and the tests that guard it.  Each of
those tests names its write-up.  `sec#N` is the number a finding had while it was private;
the reviews below cite findings by it.

| sec# | Write-up | Published issue |
|---|---|---|
| 18 | [`server` library logged full malformed WebSocket frame contents including control characters](2026-11-server-dropped-frame-log.md) | — |
