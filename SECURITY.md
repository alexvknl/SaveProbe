# Security and privacy

- This project is a LAN-only, experimental save synchronizer. Do not expose
  the HTTP server to the Internet. Bearer credentials and data are not
  encrypted in transit.
- Never commit private/, tokens, generated ELF files, save snapshots,
  databases, logs, SDK archives or decrypted SFO files.
- If a token or generated payload is exposed, stop the agents and service.
  Treat the credential as compromised. Replace the affected tokens and
  rebuild the corresponding payloads before resuming. Never delete existing
  recovery backups to rotate credentials.
- Report vulnerabilities privately to the repository maintainer if possible.
  Use a redacted description and synthetic data; do not attach real saves,
  passwords, account IDs or authentication tokens.
- SaveProbe modifies save data and relevant native metadata only when a
  transfer is authorized. Keep independent recovery backups. If any transfer
  is blocked, do not remove its journal or repeat it blindly.
