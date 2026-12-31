# SaveProbe — PS5 LAN save synchronization

**Experimental community preview based on SaveProbe 1.3.4.** A self-hosted
alternative to manually transferring your own saves between two homebrew-capable
PS5 consoles. A PS5-side ELF monitors game lifecycle and sends verified backups
to a local Docker service. Explicitly enrolled, compatible games can then
synchronize in both directions. No cloud account is required.

This is source code, not a preconfigured payload. The generalized configuration
and public package have not yet been validated on PS5 hardware. Previous private
builds were exercised on two consoles, including bidirectional GTA saves and
Life is Strange. That is not a compatibility guarantee for other users.

## Scope

| Feature | Default preview |
| --- | --- |
| Discover and archive native PS5 saves (PPSA titles) | Yes; validated snapshots when safely idle |
| Sync existing compatible protected native slots | Explicit enrollment; matching inventory, metadata and allocation required |
| Conflicts | Block, retain both versions, ask which to keep |
| New/removed native slots, first save on empty target, legacy/PPR layouts | Experimental opt-in only; may block |
| New games | Discovered automatically; backup only until enrolled |
| PS4, arbitrary homebrew saves, emulator/port saves (including Zelda) | Not supported in this distribution |
| Automatic payload launch or persistence across reboot | Not provided |

The initial comparison must use independently backed-up saves. **Never start
a game while the ELF is transferring.** The console has no enforced launch
lock. Wait for the Ready to play notification. A blocked or interrupted job is
not an instruction to retry. Preserve recovery data and inspect the logs.

## Requirements

- Two compatible PS5s with a working ELF loader and the required native
  savedata services already available. SaveProbe does not install a jailbreak.
- A trusted private LAN with stable NAS IPv4 address, a Linux Docker host,
  Python 3, sufficient free storage for full snapshots and recovery copies.
- A separately obtained, compatible PS5 Payload SDK archive, with the
  ps5-payload-sdk directory at its root. Compiler compatibility must be
  established for your target environment. The SDK is not included.
- Intended foreground user on each console, its local UID and account ID.
  This release requires **different local UIDs** on the two consoles.

This release uses HTTP with bearer tokens on the LAN. It is not designed for
Internet exposure, shared/untrusted Wi-Fi or public WebDAV. Use an isolated
trusted network; do not forward port 8795.

## Fresh installation

Do not replace an existing SaveProbe store or run another agent alongside
this one. Use a fresh directory, port and backups. Keep both PS5s off until
the server setup is complete.

1. Extract/clone the source on the Docker host. Run the local wizard:

   ```sh
   python3 configure.py
   ```

   It creates **private/** with locally generated, distinct credentials and
   the two console configurations. Never commit or share this folder.
   To obtain the profile values, use a decrypted save belonging to your
   intended profile (e.g. your own Garlic export). The included read-only
   helper can read a compatible local param.sfo:

   ```sh
   python3 profile-id.py /path/to/sce_sys/param.sfo
   ```

   This file and its output are personal identifiers; keep them private.
   Double-check the foreground user and account IDs before proceeding.

2. Build locally. Supply your own SDK ZIP. Docker may need sudo on a NAS.

   ```sh
   bash build.sh /absolute/path/to/compatible-sdk.zip
   ```

   The script runs host regression tests, then builds two ELFs in
   private/build/. Both contain local configuration and **secret tokens**;
   neither is suitable for public GitHub releases. Do not send your binaries
   to other users. A failed build leaves its build directory; inspect it
   before removing that directory and retrying.

3. Start the server:

   ```sh
   bash start.sh
   ```

   It creates a separate container named saveprobe-public. The dashboard is
   at http://YOUR_NAS_IP:8795/. If an existing server uses that port, do not
   stop or overwrite it blindly. The server starts paused. Read the admin
   token locally using `cat private/store/admin.token` and enter it in
   the dashboard. Do not paste it in bug reports.

4. Stop any previous save agent. Start the consoles, keep games closed, and
   load saveprobe-console_a.elf on console A and saveprobe-console_b.elf on
   console B using your usual loader. Wait for fresh observations in the
   dashboard. Compare backup history and compatibility for a nonessential
   test game first. Keep a separate backup made with an independent tool.

5. With sync paused, enroll a compatible title and explicitly choose the
   authoritative console. Resume and wait for confirmation on both.
   A transfer can overwrite the target save; checked recovery backups are
   retained. Verify loading the intended progress in-game.
   Then create a distinguishable save, exit the game, wait for a verified
   NAS backup, and test the other console. Repeat in the reverse direction.

6. After a console reboot, reload its matching ELF. Do not assume it has
   survived sleep or restart: check the latest agent heartbeat and Ready to
   play message. After a server restart, review the paused state before
   resuming.

For inspection:

```sh
docker logs --tail 100 saveprobe-public
docker exec saveprobe-public python /app/control-v09.py status
```

Agent log: /data/ps5-saveprobe-public.log on the console. Redact logs,
identifiers, hostnames, tokens, save content and snapshot metadata before
sharing. Raw archives are SaveProbe backups, not universal import ZIPs.

## Experimental features

Only when intentionally testing disposable saves, configure a new isolated
installation with `python3 configure.py --experimental-native` instead of
the default wizard. This enables controls for first-save creation, PPR,
and native slot additions/removals. Enrollment is still explicit unless
you also opt into the automatic first-save test mode. There may be native
API, filesystem, metadata, or firmware limitations. Never use experimental
writes as the first test on an irreplaceable save.

## Design

1. The console monitors foreground title and process activity.
2. On confirmed idle it snapshots the active profile and hashes files.
3. The NAS checks blobs and maintains independent observations/revisions.
4. Only an enrolled, compatible, uncontested target can claim a transfer.
5. The console checks its baseline, prepares and verifies candidates and
   recovery copies, and requests authorization before replacing live data.
6. Both image content and relevant save database metadata must be verified.
   An interruption is retained for review; there is no blind retry.

Native backup containers are archived but not synchronized. Some title-
specific local-only containers are excluded. The code includes inactive
legacy Zelda implementation/test fixtures for reference; the public runtime
deliberately rejects that title and has no configured Zelda path.

## Test status & contributions

See [TESTING.md](TESTING.md) for what was actually tested; [NOTICE.md](NOTICE.md)
for attribution and licensing. Please report firmware, SDK version, title ID,
compatibility classification and a **redacted** error. Do not upload
save images, account IDs, tokens, firmware files or preconfigured ELFs.
The first public release should be marked pre-release and tested by volunteers
using disposable saves. No affiliation with Sony or game publishers.

Use at your own risk. There is no warranty. See the license.
