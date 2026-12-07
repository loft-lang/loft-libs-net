# `server` library logged full malformed WebSocket frame contents including control characters

## What was wrong

When a client sent a WebSocket text frame without the protocol's expected message-ID prefix, `server` wrote the entire frame payload — up to 16 MiB, raw newlines and terminal escape sequences included — into the server log.

## Who could reach it and how

Any WebSocket client connected to a server using `loft-libs-net/server`, allowing log flooding and forged multi-line or ANSI-escaped log entries.

## Cause in the code

`server/src/server.loft` interpolated the full rejected frame string directly into its warning log message when the frame failed header parsing.

## Cure

`server/src/server.loft` logs only the rejected frame's byte length (`dropped malformed frame (<n> bytes)`), never echoing untrusted payload text or control characters to the log.

Fixed in `loft-libs-net` commit `be97835912` (PR #37, `72225a9fb9`), published as `server` `0.7.7` (`tag: server-v0.7.7`, `2026-11-20`); end-to-end log test landed on `main` in `75e326b3a8` (PR #39).

## Tests that guard it

- `server/tests/dropped_frame_log.loft` — `test_a_dropped_frame_is_logged_by_its_size` (sends an unprefixed frame from a worker, inspects the captured log, and verifies the byte count is logged while the payload text is absent, on interpreter and `--native`).
