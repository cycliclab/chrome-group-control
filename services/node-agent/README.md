# `services/node-agent`

Outbound Chrome Node Agent runtime (planned in Wave 3).

- Connects outbound over the Headscale WireGuard mesh to the Control Plane (`tag:controller`).
- Exposes zero inbound network ports on `tailscale0` or LAN.
- Manages task-scoped Chrome lifecycles, zero-CDP `<profile_dir>/Default/Preferences` download paths, declarative `CompletionSpec` verification (`inotify`/`stat`), and signed HTTPS artifact uploads.
- Communicates with loopback-only Selkies (`127.0.0.1`) `/api/computer-use` (X11 XTEST / Wayland Smithay).
