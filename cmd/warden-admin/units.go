package main

// The §4.7 units, byte-equal to packaging/systemd (a test checks it). They
// are constants, not embedded files: go:embed refuses the backslash in the
// mount unit's systemd-escaped name.

// Unit file names in /etc/systemd/system (§4.3).
const (
	unitNameAgent    = "warden-agent.service"
	unitNameExecutor = "warden-executor.service"
	unitNameMount    = `var-lib-warden\x2dagent-outbox.mount`
)

const unitAgentText = `# warden-agent: unprivileged; never root (decision 0003).
# Exactly agent-packaging.md §4.7.1 (R4). Do not edit one directive
# without changing the spec first: every line is a containment layer.
[Unit]
Description=Warden agent
# Start after the executor without depending on it (R9): the agent keeps
# running and reports EXECUTOR_UNAVAILABLE while the executor is down.
# No network-online.target: the agent retries its dial instead.
After=warden-executor.service
Wants=warden-executor.service
# [Unit], not [Service]: systemd ignores it there. Never start without the
# size-limited outbox filesystem (R29).
RequiresMountsFor=/var/lib/warden-agent/outbox

[Service]
Type=simple
ExecStart=/usr/local/libexec/warden/warden-agent
User=warden-agent
Group=warden-agent
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/warden-agent
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
LimitCORE=0
KeyringMode=private
# Per-boot instance ID: kept across restarts, cleared at boot (R7).
RuntimeDirectory=warden-agent
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
# Ceilings, not targets (R5, R6). The 250 ms redaction deadline (redaction
# R36) is derived from CPUQuota=10%. No GOMEMLIMIT: the agent derives its
# soft limit from the cgroup limit (agent-api R44a).
CPUQuota=10%
MemoryMax=128M
MemoryLimit=128M
TasksMax=64
# Longer than LATE_REPLY_LIMIT for EXECUTE (370 s, agent-api R28a) (R8).
TimeoutStopSec=400s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
`

const unitExecutorText = `# warden-executor: the only root process of Warden (decision 0003).
# Exactly agent-packaging.md §4.7.2 (R10). Do not edit one directive
# without changing the spec first: every line is a containment layer.
[Unit]
Description=Warden executor

[Service]
Type=simple
ExecStart=/usr/local/libexec/warden/warden-executor
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_CHOWN
AmbientCapabilities=
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
ProtectSystem=strict
ReadWritePaths=/etc/warden-executor /var/lib/warden-executor
StateDirectory=warden-executor
StateDirectoryMode=0700
RuntimeDirectory=warden-executor
RuntimeDirectoryMode=0750
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
LimitCORE=0
KeyringMode=private
CPUQuota=10%
MemoryMax=64M
MemoryLimit=64M
TasksMax=256
MemorySwapMax=0
KillMode=mixed
TimeoutStopSec=330s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
`

const unitMountText = `# The agent's outbox filesystem: 96 MiB, so a full outbox can never fill
# the server's disk (agent-api R33). agent-packaging.md §4.7.3, R28.
# Root creates, formats and first mounts the image (packaging/README.md);
# the installer writes this unit so it is mounted after every reboot.
[Unit]
Description=Warden agent outbox filesystem

[Mount]
What=/var/lib/warden-agent-outbox.img
Where=/var/lib/warden-agent/outbox
Type=ext4
# nofail (R30a): a corrupt or missing image never delays or fails the
# boot; only the agent does not start.
Options=loop,nodev,nosuid,noexec,nofail

[Install]
WantedBy=multi-user.target
`
