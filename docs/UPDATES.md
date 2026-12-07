# Installing and updating ASTNet

The updater is optional, separate from the native protocol, and requires ordinary HTTPS access to GitHub, curl, jq, and standard Linux utilities. It supports Linux x86_64, i686, aarch64 and experimental prereleases. It selects the highest complete numeric release among the newest 100 GitHub releases, never downgrades a numbered release automatically, and checks the exact archive against SHA256SUMS before replacing /usr/local/bin/astnet atomically. It does not restart running nodes.

## Install the updater

On Arch Linux (requires the usual sudo access):

```sh
sudo pacman -S --needed curl jq
curl -fLO https://raw.githubusercontent.com/astatdeglebantiy/astnet/v0.0.3/tools/astnet-update
# Review the script before installing it as root.
sudo install -m 0755 astnet-update /usr/local/bin/astnet-update
sudo astnet-update
astnet --version
```

## Development channel

After successful main-branch CI, a rolling prerelease named nightly publishes the three architecture archives, BUILD_SHA (the full SHA-256 Git commit ID), and SHA256SUMS. The current updater downloads public nightly release assets directly over HTTPS with cache-busting query parameters, without GitHub REST API requests or jq in development mode. It verifies BUILD_SHA against SHA256SUMS, the archive against the same manifest, and the binary version against BUILD_SHA. A consistently stale CDN response remains possible; no independent freshness guarantee is provided. Numbered release selection still uses one API request and jq. Its tag is only a release label; BUILD_SHA and the binary's --version identify the actual source commit. The versioned release pipeline remains independent.

For development, use the v0.0.3 updater or newer (review before installing):

```sh
curl -fL https://raw.githubusercontent.com/astatdeglebantiy/astnet/v0.0.3/tools/astnet-update -o astnet-update
sh -n astnet-update && sudo install -m 0755 astnet-update /usr/local/bin/astnet-update
sudo astnet-update --dev
astnet --version
sudo astnet-update --stable
```

The first command opts into development for this invocation and installs the latest complete nightly. Repeat --dev to update it. The default command leaves an installed development build alone; --stable explicitly switches back to the highest available numbered release, including experimental prereleases. No identity files are changed. Stop running nodes before switching; wire or state format compatibility is not guaranteed. A failed checksum or version check leaves the previous executable installed. During concurrent publication, a transient checksum error is possible; retry once publication completes. The daily timer does not opt into development.
 
## Optional automatic checks

From a checked-out ASTNet repository:

```sh
sudo install -m 0644 tools/astnet-update.service tools/astnet-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now astnet-update.timer
```

Disable with `sudo systemctl disable --now astnet-update.timer`. Inspect logs with `journalctl -u astnet-update.service`.

The timer is opt-in. Offline failures leave the installed executable unchanged; the next check can retry. Stop ASTNet before updating if testing wire compatibility between versions.

## Security and limitations

SHA-256 checks corruption and consistency with the published manifest, but a compromised release publisher could replace both the archive and checksum. Independent signed manifests and rollback/recovery policy remain future work. Only install this root-run updater if you trust the project repository and release pipeline. The updater does not update itself automatically. The architecture must remain usable without this tool.

## Transport 0.0.4 compatibility

Stop and upgrade every participating node before sending ASTFILE2 files. The file manifest and resume ACK are incompatible with older development versions. Preserve identities and checkpoint directories when upgrading within a compatible version. Output files are not overwritten. Once the numbered v0.0.4 assets are published, use sudo astnet-update --stable to switch from nightly to the numbered prerelease.
