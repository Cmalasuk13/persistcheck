# persistcheck

A read-only PowerShell script that lists the places a Windows computer starts programs automatically, and flags the entries
that look unusual.

Attackers who get onto a machine want to survive a reboot, so they register something to start automatically. This is one
of the first things an incident responder checks. persistcheck does that check in a few seconds and explains each flag,
tagged with the matching [MITRE ATT&CK](https://attack.mitre.org/) technique.

It is a sibling of [authwatch](https://github.com/Cmalasuk13/authwatch) (which spots attacks in logs) and
[winaudit](https://github.com/Cmalasuk13/windows-audit) (which checks settings). Those two look at what happened and how a
machine is configured. This one looks for what an attacker would leave behind.

> **Status:** the decision logic has unit tests (Pester). Add a real screenshot of your own run to this README once you
> have run it on your machine. Expect a few "Review" entries on a normal PC; that is by design.

## Quick start

Open **PowerShell as administrator** (right-click > Run as administrator). Without admin rights it still works, but
scheduled tasks and WMI may be incomplete.

```powershell
git clone https://github.com/Cmalasuk13/persistcheck.git
cd persistcheck

powershell -ExecutionPolicy Bypass -File .\persistcheck.ps1                  # only entries with findings
powershell -ExecutionPolicy Bypass -File .\persistcheck.ps1 -All             # full inventory
powershell -ExecutionPolicy Bypass -File .\persistcheck.ps1 -Format Json -OutFile persistence.json
```

`-ExecutionPolicy Bypass` applies to that one command only. Read the script first (it is one file) before running anything
you download.

Exit code: `0` when nothing is Suspicious, `1` when at least one entry is.

## What it reads

| Place | What it is | MITRE ATT&CK |
| --- | --- | --- |
| Run and RunOnce registry keys | Programs started at logon (machine and current user) | T1547.001 |
| Startup folders | Files and shortcuts started at logon | T1547.001 |
| Scheduled tasks | Everything outside the `\Microsoft\` folder | T1053.005 |
| Automatic services | Services set to start with Windows | T1543.003 |
| Winlogon `Shell` and `Userinit` | What runs when a user signs in | T1547.004 |
| Image File Execution Options | A "debugger" that replaces a program | T1546.012 |
| WMI event consumers | Command or script actions triggered by system events | T1546.003 |

## How it judges an entry

| Rule | What it looks for | Level |
| --- | --- | --- |
| P-01 | Runs from a folder any user can write to (AppData, Temp, Downloads, Public, ProgramData). Fine if validly signed; a review if unsigned; suspicious if the signature no longer matches the file, or if it is unsigned and runs as SYSTEM | Review / Suspicious |
| P-02 | PowerShell with encoded, hidden or download-and-run options; `mshta`, `regsvr32`, `rundll32`, `certutil` or `bitsadmin` used to fetch or run remote content. Plain `wscript`, `cscript` and `mshta` at startup | Suspicious / Review |
| P-03 | A web address inside the command | Review |
| P-04 | The program file does not exist | Review |
| P-05 | A service path with spaces and no quotes (the "unquoted service path" weakness) | Review |
| P-10 | Winlogon `Shell` is not `explorer.exe`, or `Userinit` has extra programs | Suspicious |
| P-11 | An Image File Execution Options debugger (Visual Studio's own is only a review) | Suspicious / Review |
| P-12 | A WMI event consumer that runs commands or scripts | Suspicious |

The worst finding sets the entry's level. **Review means "a person should look at this", not "this is malware".**
Updaters, game launchers and vendor tools trigger it all the time. A good analyst checks the program's publisher, when it
was added and whether it matches something they installed.

## How it works

The script is split in two on purpose:

- **`Get-PersistItems`** is the only part that touches Windows. It reads the places above with built-in commands and the
  registry, and returns plain data. If one place can't be read, the others still run.
- **`Test-PersistItem`** takes one entry and returns its findings. It is pure logic with no side effects.

That split makes the rules testable: the tests feed in made-up entries (an encoded PowerShell command, a changed Winlogon
shell, an unsigned program running as SYSTEM) and check the verdicts, with no real Windows machine in a particular state.

Other design choices:

- **Read-only.** It never changes or removes anything. Cleaning up is a human decision.
- **Honest about signatures.** An unchecked signature is treated as "not validly signed", never as "fine".
- **Quoted and unquoted paths.** Windows commands may or may not have quotes around a path with spaces. A small parser
  handles both, and is tested.
- **ASCII only and PowerShell 5.1 compatible,** so it runs on a default Windows install.

## Tests

```powershell
Install-Module Pester -MinimumVersion 5.0 -Force -SkipPublisherCheck
Invoke-Pester -Path .\tests
```

The tests cover path parsing, the user-writable folder list, every rule's positive and negative cases (including that
`-ExecutionPolicy` is not mistaken for the `-e` option), the SYSTEM account's different spellings, the Winlogon defaults,
and the text report's sorting and counts.

## Limits

- It reads the current user's `HKCU` keys only, not other users'.
- It uses simple rules, not a malware database. A determined attacker can use places it doesn't read (DLL hijacking,
  browser extensions, boot records) or paths that look normal.
- A signature check says who signed a file, not that the file is safe.
- Windows only, and some results need administrator rights.

## Roadmap

- [ ] Compare against a saved baseline and show only what is new since last time
- [ ] Other users' registry hives
- [ ] Startup items in the BootExecute and AppInit_DLLs keys
- [ ] HTML report

## License

MIT
