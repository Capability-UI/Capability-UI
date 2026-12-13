# Publishing `@grantbound/core`

`@grantbound/core` is MIT-licensed and distributed in two ways:

1. **Public GitHub Release tarball (no token required):** Each tagged release attaches a prebuilt `grantbound-core-<version>.tgz` archive and `checksums.txt` so anyone can install with `npm i` and zero authentication.
2. **GitHub Packages mirror (`npm.pkg.github.com`):** Published under the `Grantbound` org (`@grantbound` scope) with `publishConfig.access: "public"`. Note that GitHub Packages' npm registry still requires a personal access token (classic) with `read:packages` even for public packages.

## Package layout

`package.json` maps the public ESM entry to compiled output:

- `main` / `exports.import`: `dist/src/index.js`
- `exports.types`: `dist/src/index.d.ts`
- `bin.grantbound`: `dist/src/bin/grantbound.js`
- `files`: `dist/src`, `sql`, `README.md`, `LICENSE` (tests under `dist/test` are not published)
- `publishConfig.registry`: `https://npm.pkg.github.com`
- `publishConfig.access`: `public`

`prepack` runs `npm run build` so `npm pack` and `npm publish` always emit `dist/` first. Do not put tokens in `.npmrc`. The committed `.npmrc` only scopes `@grantbound` to GitHub Packages.

## Publish from CI

Workflow: `.github/workflows/package.yml`. Jobs install Node from `.nvmrc` (22).

On a `v*.*.*` tag push, the workflow runs:

- `test`: builds, runs tests, and verifies `npm pack --dry-run`
- `publish`: publishes `@grantbound/core` to GitHub Packages using `GITHUB_TOKEN` (`packages: write`)
- `publish-release-tarball`: packs `grantbound-core-<version>.tgz` and `checksums.txt` and uploads them to the `v<version>` GitHub Release using `GITHUB_TOKEN` (`contents: write`)

The org must allow that GitHub App installation to create packages. A 403 like `installation not allowed to Create organization package` means Actions (or the PAT) cannot create org packages yet. An org owner should enable package creation for GitHub Actions, then retry the tag or dispatch. A human PAT with `write:packages` (SSO-authorized) can also publish once:

```bash
NODE_AUTH_TOKEN=TOKEN npm publish
```

Publish a new version (for example `0.4.0`) after merging to `main`:

1. Confirm `package.json` `version` matches the target version (for example `0.4.0`).
2. Tag the merge commit and push the tag:

```bash
git tag -a v0.4.0 -m "Grantbound Core v0.4.0"
git push origin v0.4.0
```

Or run **Actions > Package > Run workflow** (`workflow_dispatch`) on `main` (you can toggle `publish_package` and `upload_release_tarball` independently).

A tag `vX.Y.Z` must match `package.json` `version`. Republishing the same version to GitHub Packages fails; bump the version for a new release.

## Consumer install

### Public install (no PAT required)

Install the prebuilt tarball from GitHub Releases (pass `--allow-remote=all` on npm 12+):

```bash
npm i --allow-remote=all https://github.com/Grantbound/grantbound/releases/download/v0.4.0/grantbound-core-0.4.0.tgz
```

Or install directly from the public GitHub tag (pass `--allow-git=all` on npm 12+):

```bash
npm i --allow-git=all github:Grantbound/grantbound#v0.4.0
```

### Optional: GitHub Packages registry

GitHub Packages' npm registry requires a classic PAT with `read:packages` even when package visibility is set to public (do not commit the token):

```ini
# .npmrc
@grantbound:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=TOKEN
```

```bash
npm i @grantbound/core@0.4.0
```

Equivalent environment-based auth:

```bash
export NODE_AUTH_TOKEN=TOKEN
npm i @grantbound/core@0.4.0
```

Package URL: `https://github.com/orgs/Grantbound/packages/npm/package/core`.
Make sure the package visibility in **Package settings > Danger Zone > Change visibility** is set to **Public** so non-org GitHub users can pull it with their own `read:packages` token.
