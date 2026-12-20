# Workspace Agent Rules

These rules apply to every coding agent working on this repository (Claude Code, Google Antigravity, and any agent adopted later). `CLAUDE.md` imports this file; other agents read it directly.

The file has two parts. **Part A** (between the `common` markers) is kept word for word identical across the maintainer's repositories (e.g. `cfassoni/RecompPro-core`); a change to it is proposed in one repository and mirrored in the others by a separate PR. **Part B** holds the rules specific to `mcp-hub-platform`.

<!-- common:start -->

# Part A — Shared Rules

## A0. Execution Environment (Hybrid Cloud/Local, Agent-Agnostic)

- Agents run either in **ephemeral cloud sessions** (remote/mobile) or **locally on the maintainer's laptop**. Never assume a cloud session has local desktop tools, and never hardcode machine-specific paths or plugins into the repository.
- Use the Git and GitHub credentials provided by the current execution environment: in cloud sessions, rely only on the environment's injected credentials (never personal SSH keys or desktop plugins); in local sessions, use the machine's configured `git`/SSH/`gh` and local container runtime as available.
- Rules in this file describe required outcomes (e.g. "open a PR targeting `preview`"), not specific tools. Use whichever CLI or API your environment supports to achieve them.
- If your environment mandates a branch name (e.g. `claude/*`), use it; otherwise use `<type>/<slug>` (`feat/`, `fix/`, `docs/`, `chore/`, `ci/`, `test/`, `refactor/`). The Conventional Commits type always appears in the PR title, which is what CI validates.
- In ephemeral cloud sessions, anything not committed and pushed is lost when the environment is reclaimed—always push work-in-progress branches before ending a session. In local sessions, push WIP branches when handing off work to continue from another device or cloud session.
- Always state which verification steps ran and which could not run in your environment (e.g. no Docker daemon in cloud sessions).
- **Language**: everything written to the repository or GitHub (code, comments, docs, commit messages, PR/issue titles and bodies, GitHub comments, release notes) is in English (en_US), except where Part B allows a user-facing locale. Replies to the maintainer in chat follow the maintainer's language (currently Portuguese).
- **Environment limits**: if your environment refuses a GitHub operation this file asks for (e.g. some cloud sessions cannot create releases or edit branch protection), do not work around it. Tell the maintainer, and give a ready-to-use link or step-by-step instructions instead.
- **CLI safety**: pass multiline Markdown (PR bodies, issue bodies, comments) through a file (`--body-file`, `--input`), never inline flags. Keep scratch files in the gitignored `scratch/` directory and never stage them.

## A1. Agent Identification (Required)

Every commit, Pull Request, issue, and GitHub comment created by an agent must identify the agent. GitHub may show the maintainer's account or a bot as the author, so identification lives in the content itself.

- **Agent ID fields**:
  - `Agent-Id`: the agent's short lowercase ID from the registry below.
  - `Agent-Model`: the exact model ID in use, as reported by your environment (e.g. `claude-opus-5-5`). If the environment does not expose an ID, use the model name shown in the agent's settings, lowercase with hyphens; never guess a version.
  - `Agent-Session`: session URL or ID, when the environment exposes one; omit otherwise.
- **Registry**: `claude` (Claude Code), `agy` (Google Antigravity). New agents (e.g. `codex`, `hermes`, `openbot`) are added here by the maintainer before they start contributing. An agent without a registered ID must ask the maintainer instead of inventing one.
- **Commits**: commit with the agent's own Git author/committer identity (e.g. `google-antigravity <noreply@antigravity.google>` for `agy`, `Claude <noreply@anthropic.com>` for `claude`), never the maintainer's personal Git author, and append the fields as Git trailers after a blank line at the end of the message, including a `Co-Authored-By` trailer so agent attribution survives GitHub squash merges:

  ```text
  feat(fiainvest): add option chain tool

  Adds a read-only tool that returns the upstream option chain unchanged.

  Refs #140

  Agent-Id: claude
  Agent-Model: claude-opus-5-5
  Agent-Session: https://claude.ai/code/session_...
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  ```

  Query with `git log --format='%h %(trailers:key=Agent-Id,valueonly) %s'`.
- **Pull Requests and issues**: start the body (after any attribution lines your environment requires) with:

  ```markdown
  <!-- agent-id: <Agent-Id>/<Agent-Model> -->
  **Agent:** <Agent-Id> · **Model:** <Agent-Model> · **Session:** <Agent-Session>
  ```

  and apply the label `agent:<Agent-Id>` (e.g. `agent:claude`, `agent:agy`).
- **Comments**: end with `— <Agent-Id> (<Agent-Model>)`.
- Never impersonate another agent or the maintainer, and never remove another agent's identification when editing a PR or issue.

## A2. Branching, PRs and Issues

```
main (Production, tagged releases only)
  ▲
  │ (Release PR, human merge)
preview (Default branch, staging / integration base)
  ▲
  │ (Feature/fix PR, merged on maintainer approval)
feature branches (feat/*, fix/*, docs/*, ... or the environment-mandated name)
```

- All work happens on a dedicated branch created off the latest `preview`. Feature and fix PRs **always** target `preview`.
- Direct pushes to `main` or `preview` are forbidden. `main` only receives Release PRs promoted from `preview`.
- One topic per branch and PR. Keep PRs small (target ≤ 400 changed lines, excluding lockfiles and fixtures). If the maintainer asks to bundle an unrelated topic into an open PR, propose a separate branch instead.
- PRs are squash-merged.
- **PR titles** follow Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `style:`, `refactor:`, `perf:`, `test:`, `build:`, `ci:`, `revert:`, optional scope, `!` for breaking changes). CI validates them. Release PRs to `main` use `chore(release): v<version> — <summary>`.
- **GitHub Releases** are titled strictly with the version code (e.g. `v0.3.0`, `v0.3.0-rc.1`).
- **Issue references**: `preview` is the default branch, so closing keywords (`Closes`, `Fixes`, `Resolves`) in a PR to `preview` close the issue before the release candidate is tested. Feature and fix PRs and their commits use **`Refs #<issue>`** only. Release PRs (`preview` ➔ `main`) list **`Closes #<issue>`** for every issue delivered in that cycle; because `main` is not the default branch, GitHub does not act on them, so after the maintainer merges the Release PR the agent closes each listed issue (state reason `completed`) with the comment `Released in vX.Y.Z`.
- **Testing model**: the maintainer tests release candidates (`vX.Y.Z-rc.N` images published from `preview`), not feature branches. Fixes found while testing go into a new branch and ship in the next `rc.N`.
- **Never delete Git branches** without explicit instruction from the maintainer (the repository may delete merged branches automatically; that is fine).

## A3. Approval Gates

| Action | Allowed autonomously? | Requirement |
| :--- | :---: | :--- |
| Reading code, docs, issues, CI results | **YES** | Proactive exploration. |
| Editing code, tests and docs on a feature branch | **YES** | Keep changes focused on the active task. |
| Running the verification suite (Part B) | **YES** | Always, before declaring work complete; report any step that could not run. |
| Starting the app in the agent's own environment for smoke tests | **YES** | Only against instances the agent started. Never probe the maintainer's environments (VPS, desktop). |
| Creating a branch, committing, pushing it, opening a PR to `preview` | **YES** | After verification passes. Conventional Commits plus agent identification. |
| Creating issues for follow-up work | **YES** | With agent identification and the `agent:<id>` label. |
| Merging a PR into `preview` | **ON APPROVAL** | Only after the maintainer's explicit approval in the current conversation, with CI green. |
| Pre-release (`vX.Y.Z-rc.N`) | **ON REQUEST** | Default for any release requested while work is on `preview`. |
| Final release (`vX.Y.Z` on `main`) | **ON MAIN RELEASE** | Only when the maintainer explicitly starts a production release. |
| Pushing to or merging into `main` | **NEVER** | Human-only. The only path into `main` is the Release PR, merged by the maintainer. Agents may act with tokens that technically allow more; this rule still applies. |

- Once the maintainer approves shipping (e.g. "aprovado, merge e prossiga"), merge the approved PR into `preview`, update from `origin/preview`, and continue with the next milestone without further pauses.
- For reversible technical choices with low product impact, pick the simplest standards-compliant option, and state it in the PR body. Ask the maintainer only about product scope, UX, client compatibility, or irreversible steps, with a clear recommendation.

## A4. CI/CD Etiquette

- Do not poll, sleep, or loop on GitHub Actions runs, PR checks, or image builds. Use PR activity subscriptions when your environment offers them; otherwise post the URL and end the turn.
- Treat every red check as blocking, even when it is not marked as required.
- Workflow hygiene: pin third-party actions to a full commit SHA with the version in a comment, give each workflow least-privilege `permissions`, and set `timeout-minutes` on every job.

<!-- common:end -->

# Part B — mcp-hub-platform Rules

## B1. Product and Stack

- Multi-tenant MCP gateway: `apps/mcp-gateway` (Streamable HTTP + OAuth 2.1 server), `apps/hub-web` (portal), `packages/mcp-core` (contracts, crypto), `packages/storage-sqlite` (`IStorageDriver` on `node:sqlite`), and connector plugins under `plugins/<slug>/`.
- Node.js 26 and TypeScript only, organized as `npm workspaces` (`apps/*`, `packages/*`, `plugins/*`). No Python.
- Runtime target: rootless OCI container (`Containerfile`) on Podman behind `cloudflared`, with separate staging and production instances. Core code stays on Web Standards (`Request`/`Response`, `fetch`, `crypto.subtle`) behind `IStorageDriver` so a Cloudflare Workers/D1 target remains possible.
- **User-facing locale exception**: MCP tool/resource/prompt names and descriptions and portal copy MAY use `pt-BR` when a plugin or surface explicitly targets Brazilian users (e.g. `plugins/fiainvest`), as declared in its spec. Everything else follows A0.

## B2. Source of Truth

- `docs/rules/core-invariants.md` holds the non-negotiable protocol, auth, crypto, privacy and portability invariants. Every change must comply with it.
- `docs/architecture/` holds specs; `docs/architecture/decisions/adr-XXXX-slug.md` holds ADRs; `docs/backlog.md` is the task queue.
- The maintainer's Obsidian vault (`02-PROJECTS/mcp-hub-platform/`, pt-BR) is optional background reference when available; distill anything used into `docs/` in en-US.

## B3. Workflow

One flow for every change, from typo to new feature:

1. Branch off `preview` (A2).
2. Write a failing test that reproduces the bug or describes the new behavior (skip only for docs-only or config-only changes, and say "no test surface" in the PR).
3. Implement the minimum code to make it pass. No speculative features, wrappers, or config; no drive-by refactors or reformatting.
4. Run the verification suite (B4) and fix until green.
5. Review your own diff against `docs/rules/core-invariants.md` and run the security checks (B5).
6. Commit, push, and open the PR to `preview` (A2, A3), including the red and green test evidence in the PR body.

**Written specs** are required only when a change introduces or alters a public contract (MCP tool schemas, HTTP endpoints, storage schema), or touches auth, crypto, SSRF or tenant-isolation boundaries. Write a short spec in `docs/architecture/<slug>.md` (scope and non-scope, input/output contract, invariants and failure modes, verification criteria) and include it in the same PR; the maintainer reviews it there. Add an ADR for decisions that are hard to reverse.

There is no hand-written audit log: history lives in Conventional Commit PR titles, the release-please `CHANGELOG.md`, and ADRs. Do not recreate `docs/log.md`.

## B4. Verification Suite and Coverage

- Required before any PR: `npm ci`, `npm run build`, and `npm run gate` (lint, format check, typecheck, tests with coverage). Also build the container (`docker build -f Containerfile .` or `podman build`) when a container runtime is available, and say so when it is not.
- **Coverage**: 100% statement coverage on changed modules in `packages/*`, `apps/mcp-gateway`, and `plugins/*`. In `apps/hub-web`, 100% on business logic and helpers plus tests for critical flows, without forcing coverage of purely presentational markup.
- `/* v8 ignore next */` is allowed only for unreachable defensive or runtime-specific branches, with an inline comment explaining why.
- Workflow files have contract tests (`test/*-workflow.test.ts`); update them in the same PR as any workflow change.

## B5. Security Checks

Before opening a PR:

- Scan the diff, commit messages, PR title and body for secrets, tokens, keys and PII.
- Run `npm audit --audit-level=high` when dependencies change.
- Never log, return, commit, or write to any agent memory store: passwords, upstream credentials, JWTs, Bearer tokens, `ENCRYPTION_MASTER_KEY`, private keys, or customer PII.

## B6. Protocol and Upstream Fidelity

- Follow the ratified standards exactly: MCP Core Protocol, Streamable HTTP (`2026-07-28`), SEP-973 in-protocol metadata, OAuth 2.1 with PKCE S256, Client ID Metadata Documents with strict anti-SSRF, RFC 8414, RFC 7591 and RFC 9728. Never invent ad-hoc manifest endpoints (e.g. `/.well-known/mcp-app.json`).
- **Upstream contract inviolability**: never invent parameters, synthesize fields, round or alter values, or heuristically reshape upstream data, regardless of client expectations. If upstream does not provide it, it does not exist here.
- When an upstream endpoint needs a parameter that is optional in the MCP tool, resolve it through upstream discovery endpoints, never by guessing.
- Wrap upstream failures in `UpstreamClientError` with sanitized bodies; refresh upstream tokens transparently on HTTP `401` where supported; set explicit upstream timeouts (`AbortSignal.timeout(30_000)` minimum on heavy analytical endpoints).

## B7. Versioning and Releases

- Versions are managed by release-please (`release-please-config.json`, `.release-please-manifest.json`) from Conventional Commit PR titles; never edit versions or `CHANGELOG.md` by hand.
- Release candidates (`vX.Y.Z-rc.N`) are cut from `preview` and publish the container image to GHCR with the `X.Y.Z-rc.N`, `sha-*` and moving `preview` tags. Pre-releases never move `latest`.
- Final releases (`vX.Y.Z`) are cut on `main` after the maintainer merges the Release PR, and publish `X.Y.Z`, `X.Y` and `latest`.
- If the environment cannot merge a release-please PR or create a release, hand the maintainer the PR link or a prefilled `https://github.com/cfassoni/mcp-hub-platform/releases/new?...` link (A0).
- Docker named volumes use explicit names, and pre-existing volumes are declared `external: true`.
