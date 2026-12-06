# Root filesystem deployment for mitre

The shared deployment driver is in the [Crawl4AI deployment repository](https://github.com/TakashiSasaki/crawl4ai-mcp/tree/main/deploy/rootfs).
On arm the wrapper uses its normal /data checkout while preparing releases.
Set `ARM_ROOTFS_DRIVER` to use a different path to the checked-out driver.
Running services use files from the selected release on the root filesystem.

Populate `~/.local/share/service-rootfs/state/mitre/` with the existing ATT&CK dataset directory and version subdirectories. Keep the existing socket and socket drop-in enabled. The deployed service uses the same dataset on updates.

```sh
./deploy/rootfs/rollout stage
```

The stage command archives the selected Git commit, builds any runtime
dependencies in a fresh, private root-filesystem release, and prints its path.
Use `stage --revision REF` to stage a specific commit. For activation, assign
the reported absolute directory to `release`.

```sh
./deploy/rootfs/rollout activate "$release"
```

The existing systemd unit must already supply the service’s credentials, bind
address and any socket activation settings. The driver installs a release
drop-in, restarts the service, and verifies its loopback health endpoint.

To switch Caddy assets, pass the active Caddy file that contains the current
web root and the exact value of that root. Both paths are discovered from the
existing Caddy configuration. For a web-only change, use `--static-only`.

```sh
./deploy/rootfs/rollout activate "$release" --caddy-file "$config" --old-web "$old_web"
```

The driver validates the shared Caddy configuration before reloading it.

The release's private `rollback/` directory maps saved configurations to their
previous paths. For a manual rollback restore those files, remove a newly
created release drop-in if it had no prior copy, run `systemctl --user daemon-reload`,
and restart the affected service. Reload Caddy when its configuration changes.
Verify the loopback health and tool listing again. Keep the persistent state
directory when switching between releases.
