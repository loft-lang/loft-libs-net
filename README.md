<!--
Copyright (c) 2026 Jurjen Stellingwerff
SPDX-License-Identifier: LGPL-3.0-or-later
-->

# loft-libs-net — networking libraries for loft

Multi-package chunk repo for HTTP / WebSocket / game-networking
primitives.

Per the chunked-repo design in
[loft's lib_plans/12-library-extraction/](https://github.com/loft-lang/loft/blob/main/doc/claude/lib_plans/12-library-extraction/README.md)
§ Chunk grouping.

## Packages

| Subdir | Package |
|---|---|
| [`web/`](web/) | `web` — HTTP client + WebSocket client |
| [`server/`](server/) | `server` — HTTP server + WebSocket server (depends on `web`) |
| [`game_protocol/`](game_protocol/) | `game_protocol` — per-tick state-update + event framing (depends on `web` + `server`) |
| [`ssh/`](ssh/) | `ssh` — SSH client (interactive remote shell; password auth) |

Each package's version is the `version` in its `loft.toml`; the registry lists every
published one (`loft api --registry`).  Every package has a guide at
`docs/01-getting-started.loft`.

Internal chunk dependency graph:

```
web ← server ← game_protocol
       ↑__________________|
```

`web` has no internal deps (publish first); `server` consumes
`web`; `game_protocol` consumes both.

## Installing a package

```sh
loft install web        # HTTP client + WS
loft install server     # HTTP server (pulls in web as a transitive dep)
loft install game_protocol
loft install ssh        # SSH client (interactive remote shell)
```

## Versioning + tags

Each package versions independently.  Git tags use the **`<package>-v<version>`**
convention (`web-v0.5.0`).

## License

LGPL-3.0-or-later — see [LICENSE](LICENSE).
