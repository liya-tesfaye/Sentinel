# Sentinel

**Sentinel** is a console-based cybersecurity tool that analyzes Linux authentication logs (`auth.log`) and flags suspicious activity such as brute-force attacks, risky logins, and privilege escalation.

Built by Liya Tesfaye for **CSC 260: Object Oriented Design**.

---

## What it does

1. Reads a Linux `auth.log` file.
2. Converts recognized log lines into security event objects (failed logins, successful logins, sudo activity).
3. Runs a set of detection rules over those events.
4. Shows the detected threats with their severity, source IP, username, and an explanation of why each one was flagged.
5. Exports the results to a text report.

## Detection rules

| Rule | What it looks for | Severity |
|---|---|---|
| **Brute Force Attack** | 5 or more failed logins from one IP within 10 minutes | High (Critical at 15 or more failures) |
| **Suspicious Login** | A successful login after 3 or more failures from the same IP | Critical |
| | A direct `root` login over the network | High |
| | A login between 00:00 and 05:00 | Medium |
| **Privilege Escalation** | `sudo`/`su` that opens a root shell (e.g. `/bin/bash`) | High |
| | Any other command run as root via `sudo` | Low |

The thresholds are constructor parameters, so they are easy to change.

### Run with Visual Studio

1. Open the solution file.
2. Make sure `auth.log` has **Copy to Output Directory** set to **Copy if newer** (select the file, then open the Properties panel).
3. Press **F5** (or **Ctrl+F5**).

### Run from a terminal

```
cd Sentinel
dotnet run
```

## Using the program

```
========== SENTINEL ==========
1. Load log file
2. View parsed events
3. Run threat analysis
4. View detected threats
5. Export report
6. Exit
```

Typical session: choose **1** to load a log, **3** to analyze, **4** to view threats, then **5** to export a report.

Options 2 through 5 will tell you if a previous step is missing. A missing or unreadable file shows an error message instead of crashing.

### Supported log format

Standard Linux `auth.log` lines, for example:

```
Nov 30 14:00:01 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 40001 ssh2
Nov 30 14:01:02 server sshd[1240]: Accepted password for root from 203.0.113.5 port 40010 ssh2
Nov 30 14:03:45 server sudo:    admin : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/bin/bash
```

Lines that are not security events, or that contain invalid data (such as a malformed IP address), are skipped and counted as "ignored". `auth.log` lines contain no year, so the program assumes the current year.

### Sample output

```
Displaying 5 detected threats:
[High] Brute Force Attack - 203.0.113.5/2 different users: 6 failed logins ...
[Critical] Suspicious Login - 203.0.113.5/root: Login succeeded after 6 failed attempts ...
[High] Privilege Escalation - local/admin: 'admin' opened a root shell using '/bin/bash'.
```

## Project structure

| File | Purpose |
|---|---|
| `SecurityEvent.cs` | Abstract base class for all events |
| `FailedLoginEvent.cs`, `SuccessfulLoginEvent.cs`, `PrivilegeEscalationEvent.cs` | Concrete event types |
| `Severity.cs` | Enum: Low, Medium, High, Critical |
| `Threat.cs` | A finding produced by a detection rule |
| `IDetectionRule.cs` | Interface that every rule implements |
| `BruteForceRule.cs`, `SuspiciousLoginRule.cs`, `PrivilegeEscalationRule.cs` | Detection rules |
| `LogParser.cs` | Reads `auth.log` and builds event objects |
| `ReportExporter.cs` | Writes the text report |
| `Program.cs` | Interactive menu |
| `auth.log` | Sample log for testing |

## Object-oriented design

- **Encapsulation:** `SecurityEvent` keeps its fields private and exposes validated properties. The timestamp must be a real date, the IP address must be valid, and the username cannot be empty. Setters are private, so values are checked once, when the object is created.
- **Inheritance:** `FailedLoginEvent`, `SuccessfulLoginEvent`, and `PrivilegeEscalationEvent` inherit shared data and behavior from the abstract `SecurityEvent` class.
- **Polymorphism:** Each event type overrides `GetDescription()`. The program handles all events through `SecurityEvent` references, but each one describes itself differently. Likewise, all detection rules are run through `IDetectionRule` references.
- **Abstraction:** `SecurityEvent` is an abstract class and `IDetectionRule` is an interface. The menu runs rules without knowing how any of them work, so adding a new rule means writing one class and adding it to the rules list.

## Author

Liya Tesfaye