# Running Venatic as a local service

Venatic has no built-in OS service installer and does **not** daemonize itself.
`venatic serve` is the foreground process that hosts the dashboard, the job
worker and the schedule timer; stop it with Ctrl+C or SIGTERM (shutdown is
graceful). Keep it in the foreground under one of the supervisors below.

Requirements and notes:

- Replace `C:\Proj\Venatic`, `/opt/venatic`, `/Users/example`, and the database
  path with the real paths on your machine.
- Keep the database on a local disk; stop the service before running
  `venatic restore`.
- Use `--no-open` under a service so no browser is launched on boot.
- Schedules are at-least-once: after downtime the next tick enqueues all
  overdue schedules (one active job per schedule, up to 50 per tick).

## Windows Task Scheduler

Create a task that runs in the user session or at startup (run PowerShell as
the account that owns the database):

```powershell
$action = New-ScheduledTaskAction `
  -Execute "node.exe" `
  -Argument "C:\Proj\Venatic\dist\index.js serve --no-open --db C:\Proj\Venatic\data\venatic.db"
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask `
  -TaskName "Venatic" `
  -Action $action `
  -Trigger $trigger `
  -Settings $settings `
  -Description "Venatic local threat-hunting dashboard and scheduler"
```

For a per-user task without admin rights use `-AtLogOn` instead of
`-AtStartup`. Check status with `Get-ScheduledTask -TaskName Venatic`, and stop
it with `Stop-ScheduledTask -TaskName Venatic` before restoring a backup.

## systemd (Linux)

Save as `~/.config/systemd/user/venatic.service`:

```ini
[Unit]
Description=Venatic local dashboard and scheduler
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/venatic serve --no-open --db %h/.threathunt/threathunt.db
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

Enable and start it:

```sh
systemctl --user daemon-reload
systemctl --user enable --now venatic
journalctl --user -u venatic -f
```

Stop it with `systemctl --user stop venatic` before a restore. To run without
an active user session, enable lingering (`loginctl enable-linger "$USER"`).

## launchd (macOS)

Save as `~/Library/LaunchAgents/com.example.venatic.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.venatic</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/venatic</string>
    <string>serve</string>
    <string>--no-open</string>
    <string>--db</string>
    <string>/Users/example/.threathunt/threathunt.db</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

Load it with:

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.venatic.plist
```

Stop it with `launchctl bootout gui/$(id -u)/com.example.venatic` before a
restore.
