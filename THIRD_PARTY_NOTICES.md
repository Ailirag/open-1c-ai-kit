# Third-Party Notices

This project integrates or interoperates with the following open-source software:

## 1. onec-vecgraph / onec-lite
- Author: Ailirag
- License: MIT
- Source: https://github.com/Ailirag/onec-vecgraph

## 2. cc-1c-skills
- Copyright (c) 2025-2026 Nick Shirokov
- License: MIT
- Source: https://github.com/Nikolay-Shirokov/cc-1c-skills
- Usage: Referenced/installed as an external dependency for atomic XML, form, DCS, MXL, and CFE operations.

## 3. BSL Language Server
- License: LGPL-3.0
- Source: https://github.com/1c-syntax/bsl-language-server
- Usage: Invoked as an external CLI tool (`bsl-language-server.exe` or `java -jar bsl-language-server-*-exec.jar`) by `onec-bsl-mcp`.

## 4. ripgrep
- Author: Andrew Gallant
- License: MIT / Unlicense
- Source: https://github.com/BurntSushi/ripgrep
- Usage: Optional fast text search executable used by `onec-lite` and developer agents.

## 5. bsl-analyzer
- Author: itrous
- License: MIT
- Source: https://github.com/itrous/bsl-analyzer
- Usage: Default native Rust BSL analyzer binary (Zero-Java) downloaded with SHA-256 verification by `onec-bsl-mcp`.

## 6. Optional Community DSH Packs (Declarative Metadata)
- `@fission-ai/openspec` (MIT) — structured specification workflow (`/opsx-propose`).
- `dsh-lsp-actions` (Apache-2.0) — optional LSP actions integration.
- `dsh-always-status-bar`, `dsh-auto-collapse`, `dsh-turn-navigator`, `craft-mermaid` (MIT) — optional DSH UI polish extensions.
