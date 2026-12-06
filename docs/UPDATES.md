# Installing and updating ASTNet

The updater is optional, separate from the native protocol, and requires ordinary HTTPS access to GitHub, curl, jq, and standard Linux utilities. It supports Linux x86_64, i686, aarch64 and experimental prereleases. It selects the highest complete numeric release among the newest 100 GitHub releases, never downgrades, and checks the exact archive against SHA256SUMS before replacing /usr/local/bin/astnet atomically. It does not restart running nodes.

## Install the updater

On Arch Linux (requires the usual sudo access):

```sh
sudo pacman -S --needed curl jq
curl -fLO https://raw.githubusercontent.com/astatdeglebantiy/astnet/main/tools/astnet-update
# Review the script before installing it as root.
sudo install -m 0755 astnet-update /usr/local/bin/astnet-update
sudo astnet-update
astnet --version
```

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
