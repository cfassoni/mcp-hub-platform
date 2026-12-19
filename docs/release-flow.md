# Release Flow

Versions and releases are automated by release-please (`.github/workflows/release.yml`).

| Branch    | Config                                | Manifest                                | Produces                                                          |
| :-------- | :------------------------------------ | :-------------------------------------- | :---------------------------------------------------------------- |
| `preview` | `release-please-config.preview.json` | `.release-please-manifest.preview.json` | `vX.Y.Z-rc.N` GitHub pre-release; image tags `X.Y.Z-rc.N`, `sha-*`, `preview` |
| `main`    | `release-please-config.json`          | `.release-please-manifest.json`         | `vX.Y.Z` GitHub release and `CHANGELOG.md`; image tags `X.Y.Z`, `X.Y`, `sha-*`, `latest` |

## Release candidate (`preview`)

1. Feature and fix PRs are squash-merged into `preview`.
2. release-please opens or updates `chore(preview): release X.Y.Z-rc.N`. The first candidate after a final release is `rc.1`; later merges increment `N`.
3. The maintainer merges that PR. The workflow creates the tag and the GitHub pre-release and publishes the image. The maintainer pulls the `preview` image on the staging stack to test.

## Final release (`main`)

1. Open the Release PR `preview` ➔ `main` titled `chore(release): vX.Y.Z — <summary>`, listing `Closes #N` for every delivered issue. The maintainer merges it **with a merge commit** (not squash) so `main` and `preview` keep a common history.
2. release-please opens `chore(main): release X.Y.Z` (computed from the commits since the last final release, not from the rc numbers). The maintainer merges it; the workflow creates the release and publishes `latest`.
3. The agent closes every issue listed in the Release PR with `Released in vX.Y.Z`.
4. Sync back: open a PR from a branch off `preview` that merges `origin/main` and sets `.release-please-manifest.preview.json` to the new final version `X.Y.Z`, so the next candidate starts at the next `rc.1`.
