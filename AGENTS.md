# AGENTS.md

`flutter_sign_keypair`: hardware-backed ES256 signing for Flutter. Dart
(`lib/`), Kotlin (`android/`) and one Swift source shared by iOS and macOS.
`CLAUDE.md` is a link to this file.

## Commands

[Testing and proof](docs/guide/testing.md) has the Dart, Swift and Kotlin test
commands. Also:

```bash
node ci/docs-check.mjs                       # page length and this file's budget
cd docs && pnpm install && pnpm build        # the docs site; a dead link fails it
```

## Rules

- No Markdown page over 2,400 words. The README keeps install, use and links,
  500 words at most.
- The architecture is the arc42 in `docs/architecture/`. Update the section a
  change alters in the same pull request.
- A change to the wire vocabulary changes `models.dart`, `Wire.kt` and `Wire.swift`
  together; the wire-contract tests pin all three.
- Conventional Commits; CI checks the pull request title.
