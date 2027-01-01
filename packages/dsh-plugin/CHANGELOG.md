# Changelog

## 2.0.0

- Migrated to scoped public npm package `@cycliclab/dsh-chrome-group-control` (`"type": "module"`, OIDC Provenance).
- Pinned runtime contract to Node `^24.22.3 || >=26.13.1`, DSH `>=0.3.0-rc.4 <0.4.0-0`, `@deepseek-ai/cordis` `^4.2.0`, and `react` `^19.0.0`.
- Replaced in-process fleet state and live video streaming with stateless Control Plane REST proxy (`X-CGC-Protocol-Version: 1`) and static WebP `<img>` `GroupControlWall`.
- Added in-wall Fleet & Node Configuration Panel backed by Control Plane PostgreSQL REST endpoints (compatible with non-loopback Tailnet browser origins #9103).
