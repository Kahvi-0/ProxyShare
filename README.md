# relay_shares

Enumerate SMB shares reachable through **ntlmrelayx** SOCKS relay sessions — pure impacket over the tunnel, no proxychains required.

Takes the relayed NTLM identities from an ntlmrelayx SOCKS session table (or its live HTTP API) and replays them through the SOCKS5 proxy ntlmrelayx exposes, binding each request to the captured session via the type-3 NTLM message. A dummy password is fine: the relay never verifies credentials.

```
SOCKS5 CONNECT -> NetBIOSTCPSession(sock=tunnel) -> SMB3 (or SMB1) -> SMBConnection
```

## Requirements

- Python 3 with [imacket](https://github.com/SecureAuthCorp/impacket): `pip install impacket`
- A running ntlmrelayx instance with its SOCKS proxy enabled (default port `1080`)
- Optional: `proxychains4` + `smbmap` for the `--smbmap` cross-check (skipped cleanly if absent)

## Input

Pick one or both sources:

| Source | How |
|---|---|
| Session table file | positional arg — the txt output of ntlmrelayx's SOCKS table (`Protocol Target Username AdminStatus Port ID`), or a JSON list-of-lists export |
| Live API | `--api` (default URL `http://127.0.0.1:9090/ntlmrelayx/api/v1.0/relays`, override with `--api-url`) |

Example `sessions.txt`:

```
Protocol  Target        Username        AdminStatus  Port  ID
SMB       10.10.10.246  DOMAIN/USER1  FALSE        445   1
SMB       10.10.10.246  DOMAIN/MachineUser$  FALSE      445   2
```

Only SMB rows are processed; duplicates of `(target, port, username)` are collapsed. The SOCKS endpoint is a single global setting (`--socks`) — the table carries no SOCKS info; ntlmrelayx multiplexes all relays through its one listener and matches on the target:port you CONNECT to.

## Syntax

```
./relay_shares.py [sessions_file] [options]
```

### Common usage

```bash
# Validate parsing only — no network activity
./relay_shares.py sessions.txt --dry-run

# Basic enumeration: shares + read-access per share
./relay_shares.py sessions.txt

# Full sweep: recursive sensitive-file harvest + download flagged files
./relay_shares.py sessions.txt --deep --download --probe-write --threads 8

# Sessions straight from the live ntlmrelayx API
./relay_shares.py --api --socks 10.10.14.5:1080

# Force SMB1 transport (skip the SMB2/3 attempt)
./relay_shares.py sessions.txt --smb1
```

### Options

| Option | Default | Description |
|---|---|---|
| `sessions_file` | — | txt/JSON session table (positional, optional if using `--api`) |
| `--api` | off | also pull sessions from the live ntlmrelayx HTTP API |
| `--api-url URL` | `http://127.0.0.1:9090/ntlmrelayx/api/v1.0/relays` | relay API URL |
| `--socks HOST:PORT` | `127.0.0.1:1080` | ntlmrelayx SOCKS proxy endpoint |
| `--timeout SECS` | `20` | per-socket timeout |
| `--threads N` | `4` | concurrent sessions |
| `--outdir DIR` | `relay_share_results` | output directory |
| `--deep` | off | recursively walk readable disk shares, flag sensitive files |
| `--download` | off | with `--deep`: save flagged files to `outdir/hits/` |
| `--probe-write` | off | test write access (creates + deletes a probe file per share) |
| `--max-depth N` | `6` | deep mode: max directory depth |
| `--max-entries N` | `5000` | deep mode: max entries walked per share |
| `--smb1` | off | force SMB1 transport |
| `--no-fallback` | off | do not retry over SMB1 when SMB2/3 negotiation fails |
| `--smbmap` | off | best-effort smbmap cross-check via proxychains4 |
| `--dry-run` | off | parse and print the session list, touch nothing else |

**Default behavior (no extra options):** lists shares via `NetShareEnum` and probes read access per share (one root-level listing — no file walking, no downloads). Write access is *not* tested unless `--probe-write` is given.

## Output

Console output is buffered per session and flushed as one smbmap-style block, so threaded runs stay readable:

```
[+] 10.10.10.246:445\DOMAIN/USER          SMB2/3  admin=FALSE
        Share                    Access      Comment
        -----                    ------      -------
        ADMIN$                   NO ACCESS   Remote Admin
        C$                       NO ACCESS   Default share
        IPC$                     NO ACCESS   Remote IPC
        Users                    READ

[*] 1/1 sessions alive, 4 share(s) enumerated, 0 sensitive hit(s)
```

Files written to `--outdir` (default `relay_share_results/`):

| Path | Contents |
|---|---|
| `summary.csv` | one row per share/hit/dead-session: target, port, username, admin, dialect, share, type, access, status, source, notes |
| `logs/<session>.log` | detailed timestamped log per session |
| `dead_sessions.txt` | sessions that failed to authenticate, with NTLM status |
| `hits/` | (with `--deep --download`) flagged files, mirrored by target/user/share |

### What deep mode flags

- **Extensions:** `.kdbx .ppk .pem .key .pfx .p12 .ovpn .rdg .vmdk .vhdx .bak .dmp .kirbi .ccache .accdb .mdb .pst .ost`
- **Keywords:** password, secret, credential, token, api_key, vault, laps, autologon, unattend, gpp, groups.xml, kerberos, keytab, backup, dump, hash, confidential, admin, ...
- **GPP cpassword files:** `groups.xml`, `services.xml`, `scheduledtasks.xml`, `datasources.xml`, `drivemaps.xml`, `printers.xml`

## Notes

- Machine accounts (`USER$`) relay fine but often have limited share visibility.
- A session marked `[dead]` with `STATUS_ACCESS_DENIED` usually means the type-3 NTLM message could not be matched against the captured relay — re-check the session table is fresh and the identity spelling matches (`DOMAIN/USER`).
- SMB2/3 is attempted first; on negotiation-level failures the tool automatically retries over SMB1 with a fresh tunnel unless `--no-fallback` is set.
- This tool is for authorized penetration testing only.
