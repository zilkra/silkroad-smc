# Contributing

silkroad-smc describes the retail vSRO 1.188 Service Manager protocol. The rule that governs
everything else: **layouts cite the retail binaries, never another project's code.** If a field
layout, opcode or string cannot be pointed at a retail DLL function or address, it does not go in.

## 1. Binary manifest

[docs/BINARIES.md](docs/BINARIES.md) lists the SHA-256, size and file version of `SMC.exe` and
each `SMPlugins/*.dll` this project was derived from. The binaries are not in the repository.
Before contributing, hash your copy and confirm it matches the manifest. If it does not, say so
in your pull request: your findings may describe a different build.

## 2. Export recipe

Contributors regenerate their own decompile exports; exports are never committed.

1. Obtain the retail files from the manifest.
2. Open each DLL in Ghidra (headless analysis is fine) or Binary Ninja and export the decompiled
   functions to text, one file per DLL.
3. Keep the exports outside the repository working tree.
4. Work from your own export. Use function names such as `FUN_10010830` as the tools produce them.

## 3. Citation format

Cite DLL plus function, or DLL plus address:

```
ServerControl.dll FUN_10010830
ServerControl.dll 0x10010830
```

Do not cite line numbers of an export file, and do not cite paths of exports. Those are
meaningless outside the machine that produced them. Place the citation next to the layout it
supports, in the protocol notes under `docs/` and in a comment above the codec function.

## 4. Golden-bytes tests

Every codec ships with golden-bytes tests: a hand-written byte sequence, taken from the retail
function's read/write order, that the codec must parse to the expected fields and serialise back
to the same bytes. Tests must check behaviour, not restate source text.

## 5. Live captures (optional)

A capture from a real retail service manager session can back a layout. Scrub it first: remove
account names, passwords, password hashes, session keys, IP addresses and character names. Keep
opcodes, lengths and structure. Say how the capture was made and which build produced it.

## C++ style

- C++17 only. No compiler extensions.
- Windows and Linux are both supported. CI builds and tests on both.
- Public headers are in `cpp/include/silkroad/smc/`, in the namespace `silkroad::smc`. Code that only the console
  needs is in `cpp/app/`. The library never includes it.
- 4-space indent, no tabs, braces on the same line, `#pragma once` in headers.
- Types are `PascalCase`, functions `PascalCase`, locals and members `snake_case`.
- Wire integers use fixed-width types from `<cstdint>`; parsers bounds-check every read.
- No raw owning pointers; no exceptions across the wire-parsing boundary (return a result).
- MSVC builds at warning level 3 or higher and must stay warning-free.

## Tests

- `ctest` must pass before a pull request is opened.
- New codec: golden-bytes round trip plus at least one malformed input (truncated, oversize
  count) that must be rejected without reading out of bounds.
- A bug fix comes with a test that fails without the fix.
- CI runs by manual dispatch only; run the build and tests locally.
