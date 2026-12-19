# MCP Hub Platform

Multi-tenant MCP gateway. It hosts connector plugins (currently FIA Invest, `plugins/fiainvest`) behind one OAuth 2.1 authorization server and serves each one over Streamable HTTP at `/<slug>/mcp`, plus an onboarding portal at `/`.

Engineering rules live in [AGENTS.md](AGENTS.md); the backlog and specs live in [docs/](docs/).

## Local development

Requires Node.js 26.

```sh
npm ci
npm run build
npm run gate   # lint, format check, typecheck, tests with 100% statement coverage
```

`docker-compose.yaml` builds the image from local source (`mcphub:local`) for testing the container before a release.

## First-time host setup

Run once on the host (VPS) that serves the gateway:

```sh
cp .env.example .env
# Set APP_BASE_URL to the public HTTPS origin and ENCRYPTION_MASTER_KEY to a new 256-bit key:
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
docker volume create mcphub-data
```

Keep `.env` out of Git. The master key encrypts stored upstream credentials: losing it makes existing sessions unreadable, so back it up separately from the volume.

If the `ghcr.io/cfassoni/mcp-hub-platform` package is private, log in once with a GitHub token that has `read:packages`:

```sh
docker login ghcr.io -u <github-user>
```

To expose the gateway, adapt [deploy/cloudflared.example.yml](deploy/cloudflared.example.yml).

## Deploy a release

Every release merged on `main` publishes a multi-arch (`linux/amd64`, `linux/arm64`) image tagged with its version. Pick a version from [Releases](https://github.com/cfassoni/mcp-hub-platform/releases) or [CHANGELOG.md](CHANGELOG.md) and run:

```sh
MCPHUB_VERSION=0.2.1 docker compose -f docker-compose.prod.yaml up -d
curl -fsS http://127.0.0.1:8787/health
```

`MCPHUB_VERSION` is required; compose refuses to start without it rather than pulling an unpinned image. The production file uses the same `.env`, `mcphub-data` volume, port, and container name (`mcphub-local`) as `docker-compose.yaml`, so switching from a local build keeps all data.

With Podman, use `podman compose` with the same arguments.

## Upgrade

Read the release notes, then rerun with the new version. Compose pulls the new tag and recreates the container; data stays in `mcphub-data`.

```sh
MCPHUB_VERSION=<new version> docker compose -f docker-compose.prod.yaml up -d
```

## Roll back

Rerun with the previous version:

```sh
MCPHUB_VERSION=<previous version> docker compose -f docker-compose.prod.yaml up -d
```

A rollback reuses the same SQLite file, so check the release notes of the version you are leaving for storage changes first.

## Inactivity purge

Users inactive for `USER_INACTIVITY_TTL_DAYS` (default 60) are deleted by a daily systemd timer that execs into the `mcphub-local` container. Install [deploy/mcphub-purge.service](deploy/mcphub-purge.service) and `deploy/mcphub-purge.timer` under `/etc/systemd/system/`, then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now mcphub-purge.timer
```

The service calls `podman exec`; on a Docker host, change `ExecStart` to `/usr/bin/docker exec`.
