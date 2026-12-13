# Windows Port Monitor

A read-only Windows tool that answers three questions about your PC's network activity. Which apps are listening? Where are active TCP connections going? Which endpoints deserve a closer look?

## Download and run

1. [Download the Windows ZIP](https://github.com/Monty966/windows-port-monitor/raw/refs/heads/main/Windows-Port-Monitor.zip).
2. Extract the ZIP on Windows.
3. Double-click **Open Windows Port Monitor.cmd**. The snapshot opens in a browser tab.
4. Run the launcher again to refresh the snapshot.

Windows PowerShell and the networking tools that ship with Windows are the requirements. There are no third-party dependencies to install. If the computer blocks downloaded scripts, follow its existing policy or ask its administrator.

## What you’ll see

- **TCP listeners** show the owning app and its local port and address.
- **Connected TCP** shows the app plus the local and remote endpoints.
- **UDP endpoints** show local sockets. The snapshot cannot report their remote peers.
- **Windows Firewall** shows active profile defaults when accessible. Individual rules and network equipment can affect whether a listener can be reached.

Use the search box to find apps, PIDs, ports, and addresses. The endpoint and security filters can narrow the list further.

| Security flag | What it means |
| --- | --- |
| **Defender alert** | An active Microsoft Defender record matched the executable path. |
| **Review** | The socket binds to a network interface, or Windows reported a signature problem. |
| **Signed** | Windows validated the executable's digital signature. |
| **Unverified** | A valid executable signature could not be confirmed. |

The tool reads existing Defender records. It does not run an antivirus scan, change firewall settings, test internet reachability, or detect traffic interception. The HTML snapshot stays on your PC and can contain private addresses and app names.

## Source files

- [WindowsPortMonitor.ps1](WindowsPortMonitor.ps1) collects the Windows snapshot and writes the HTML report.
- [Open Windows Port Monitor.cmd](Open%20Windows%20Port%20Monitor.cmd) starts the PowerShell script.

The collector falls back to Windows netstat when the main endpoint tables are restricted. Firewall and Defender results depend on the information Windows makes available to the current user.
