# Validation status

- 62 inherited Python repository/protocol regression tests: passing with
  synthetic profiles and metadata.
- Four public configuration and HTTP tests: passing (startup pause,
  authentication, experimental route blocking, profile validation,
  wrong-profile rejection, unsupported title rejection, and no secret
  overwrite).
- Nine inherited C host test executables: passing, using the bundled SQLite
  source on the development host.
- Original private builds were tested on the original two-console setup.
  This generalized release is not hardware-validated. Do not represent it
  as compatible with every firmware, save layout or title.

Run locally:

```sh
python3 test-sync-v13.py
python3 test-public.py
```

The build script also runs the native C host test executables before
cross-compilation; see build output. Host tests do not establish native
firmware/API behavior. For hardware testing use independent backups,
disposable progress, both directions, a pause/resume and reboot, stale
observations, and a deliberately conflicting save. Never select a source
until you know which progress you want.
