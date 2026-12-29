# Windows Log Parser

A small Python script that reads logon events from the Windows Security log, lists them, and flags brute-force patterns.

## Features

- Reads successful (Event ID 4624) and failed (4625) logons using `wevtutil`
- Shows time, result, user, source IP, logon type and failure reason
- Raises **BRUTE FORCE** when one user or IP reaches the failure threshold within the time window
- Raises **POSSIBLE BREACH** when a successful logon follows such a burst
- Hides routine successful logons by system and machine accounts (use `--all` to show them)

## Requirements

- Windows
- Python 3.6 or later (standard library only)
- A terminal opened as Administrator, to read the Security log

## Usage

```bash
python logon_monitor.py
python logon_monitor.py --hours 24
python logon_monitor.py --user alice --ip 192.168.1.20
python logon_monitor.py --threshold 3 --window 10
```

| Option | Default | Description |
|---|---|---|
| `--count N` | 500 | Number of newest events to read |
| `--hours N` | off | Only events from the last N hours |
| `--user NAME` | off | List only this user |
| `--ip ADDRESS` | off | List only this source IP |
| `--all` | off | Include successful logons by system and machine accounts |
| `--threshold N` | 5 | Failures that count as brute force |
| `--window MINUTES` | 5 | Time window for counting failures |

## Example alerts

Illustrative output from sample data:

```
2026-01-01 15:30:04  BRUTE FORCE: 5 failed logons for user bob within 5 min
2026-01-01 15:30:04  BRUTE FORCE: 5 failed logons for IP 10.0.0.5 within 5 min
2026-01-01 15:30:10  POSSIBLE BREACH: successful logon by bob from 10.0.0.5 after repeated failures for user bob
```

## Limitations

- Detection covers only the events read, so raise `--count` on busy machines.
- `--user` and `--ip` filter the listing, not the alerts.
- Password spraying is caught only when it comes from a single source IP that reaches the threshold.
- An alert is a lead to investigate, not proof of compromise.
