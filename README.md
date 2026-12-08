# LinumIQ Home Assistant apps: this repository has moved

The two apps that lived here continue in repositories of their own, each together with an
integration for the Home Assistant Marketplace:

| App | New repository | Last version here |
|---|---|---|
| **Caddy mTLS Proxy** | [LinumIQ/ha-caddy-mtls](https://github.com/LinumIQ/ha-caddy-mtls) | 2.3.0 |
| **LinumIQ Tunnel** (here: "FRP Tunnel") | [LinumIQ/ha-linumiq-tunnel](https://github.com/LinumIQ/ha-linumiq-tunnel) | 2.4.3 |

**This repository gets no further versions.** New installations: use the new repositories;
their READMEs explain the installation (with the Marketplace, or the app alone).

## If you installed an app from this repository

Your installation keeps working, but it will not be offered updates any more. For Home
Assistant an app from another repository is a different app: nothing is updated in place and
nothing moves over by itself. Each new repository describes the move step by step:

- Caddy mTLS Proxy:
  [Moving from the old repository](https://github.com/LinumIQ/ha-caddy-mtls/blob/main/caddy-mtls/DOCS.md#moving-from-the-old-repository)
  (the new app creates a new certificate authority: every device needs its new client
  certificate).
- LinumIQ Tunnel:
  [Moving from the old repository](https://github.com/LinumIQ/ha-linumiq-tunnel/blob/main/linumiq-tunnel/DOCS.md#moving-from-the-old-repository)
  (unpair the old app first, then pair the new one; your subdomain stays yours).

After the move, remove this repository from **Settings > Apps > App store > Repositories**
(Home Assistant allows that once no app from it is installed).

## What is still here

The source of the last versions published from this repository (`caddy-mtls/` 2.3.0,
`frp-tunnel/` 2.4.3), their changelogs and their images in GHCR
(`ghcr.io/linumiq/{aarch64,amd64}-addon-caddy-mtls`, `...-addon-frp-tunnel`), which installed
copies keep using. Issues: please open them in the new repositories.

## License

Apache License 2.0, see [LICENSE](LICENSE); third-party parts are listed in [NOTICE](NOTICE).
