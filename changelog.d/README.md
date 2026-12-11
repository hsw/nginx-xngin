# Changelog fragments

`CHANGELOG.md` is assembled at release time; it is not edited in pull
requests. Every PR appended a bullet to the same `### Fixed` list, so
each merge to main conflicted the next open PR — and GitHub's merge
ignores the `merge=union` driver in `.gitattributes`, so the conflict
never resolved itself. Fragments have unique filenames and can no
longer collide.

## Adding an entry

Create `changelog.d/<name>.<category>.md` — `<name>` is usually the PR
or issue number, `<category>` one of the table below. The name must
not match the fuzzing artifact globs in `.gitignore` (`crash-*`,
`leak-*`, `timeout-*`, `oom-*`): git silently ignores such a file, so
`leak-watch.added.md` would never be committed. Check with
`git check-ignore -v changelog.d/<file>`.

| category    | lands under             |
| ----------- | ----------------------- |
| `breaking`  | `### Changed (breaking)` |
| `added`     | `### Added`             |
| `changed`   | `### Changed`           |
| `fixed`     | `### Fixed`             |

A name other than a number must not start with `crash-`, `leak-`,
`timeout-` or `oom-`: `.gitignore` ignores fuzzer output by those
prefixes anywhere in the tree, so such a fragment is never committed.

A fragment holds one or more bullets, each a `- ` line followed by
indented continuation lines, exactly as entries read in `CHANGELOG.md`
(a leading `-` is added at assembly if the first line lacks one).
Write the entry as it should read in the release; `<!-- -->` comment
lines are stripped at assembly and are free for maintainer notes.

If the change *revises* an existing entry, put the bullet's full new
text in the fragment and mark it `<!-- revises existing entry -->`;
the old text is dropped when splicing.

No changelog entry is needed for changes invisible to a deployer
(test-only, refactors with no behavior change, CI tweaks).

## Assembling a release

```sh
python3 changelog.d/assemble.py 1.2.3            # write CHANGELOG.md, drop fragments
python3 changelog.d/assemble.py 1.2.3 --dry-run  # preview, touch nothing
```

This splices every fragment under a new `## [1.2.3] - <date>` heading
below `## [Unreleased]`, grouped in the table's order, then deletes
the fragment files (`--keep` retains them).
