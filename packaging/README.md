# packaging/

The systemd units of warden-agent and warden-executor and the root steps
around the installer. Specified in `~/cloudvertex/warden/specs/agent-packaging.md`
(M2). Distribution packages and the Ansible role are M3 (§2).

| File | Spec |
| --- | --- |
| `systemd/warden-agent.service` | §4.7.1 (R4–R9) |
| `systemd/warden-executor.service` | §4.7.2 (R10, R34) |
| `systemd/var-lib-warden\x2dagent-outbox.mount` | §4.7.3 (R28, R30a) |

Each unit is exactly the spec's table, checked directive by directive by
`cmd/warden-agent/unit_test.go`. Change the spec first, then the
unit. There is no `warden-executor.socket`: the executor binds its own
sockets (R11). The installer (`warden-admin install`) writes these units to
`/etc/systemd/system/` (root, `0644`) as its last step; it never runs
`systemctl` (R18).

## Network path to the control plane

The agent's mutual TLS MUST terminate at the control plane itself. A
TLS-terminating proxy or load balancer in between would break mutual TLS
(the agent's client certificate would end at the proxy) and is not
supported; a TCP pass-through is fine. The agent offers only the hybrid
post-quantum key exchange `X25519MLKEM768` (Go reviewer round 6, item 26)
and refuses an endpoint that does not support it, so the control plane
must support it; Go 1.24 and later does by default, unless the control
plane sets `GODEBUG=tlsmlkem=0` or a classical-only curve list, which it
must not.

## Before the installer (root, §5.2 step 0)

The installer checks these steps and never performs them (R3, R30). Run
them as root.

1. Compare `sha256sum warden-admin-<arch>` with the installer SHA-256
   published beside the root key fingerprint in the offline ceremony log.
   Stop on a mismatch (R18a).
2. Accounts (R1, R2). The agent user is a system user with no home, no
   password, `nologin` and no sudo rule. Its only other group is
   `warden-ipc`, and nobody else is in that group:

   ```
   groupadd --system warden-ipc
   useradd --system --no-create-home --shell /usr/sbin/nologin \
     --user-group --groups warden-ipc warden-agent
   ```

   Do not add `warden-agent` to `adm`, `systemd-journal`, `docker`, `disk`,
   `sudo`, `wheel` or any database group (R1).
3. Check that a directory service does not hide a second account with the
   same numbers (R3; §6 residual). Each command must print exactly one line:

   ```
   getent passwd "$(id -u warden-agent)"
   getent group "$(getent group warden-ipc | cut -d: -f3)"
   ```

4. The agent state directory and the outbox filesystem (R28, R30): a
   separate ext4 image of 96 MiB, so a full outbox can never fill the
   server's disk:

   ```
   install -d -o warden-agent -g warden-agent -m 0700 /var/lib/warden-agent
   install -d -o root -g root -m 0755 /var/lib/warden-agent/outbox
   install -o root -g root -m 0600 /dev/null /var/lib/warden-agent-outbox.img
   truncate -s 96M /var/lib/warden-agent-outbox.img
   mkfs.ext4 -q /var/lib/warden-agent-outbox.img
   mount -o loop,nodev,nosuid,noexec /var/lib/warden-agent-outbox.img /var/lib/warden-agent/outbox
   ```

   The installer refuses unless this is a separate filesystem of at most
   96 MiB with no `queue` entry (R29). It then creates `queue/` and
   writes the mount unit, so the image is mounted after every reboot.
   `nofail` means a corrupt image never stops the boot; only the agent
   does not start (R30a). The mount unit is not enabled on its own: the
   agent unit's `RequiresMountsFor=` pulls it in at every start.

## After the installer (root, §5.2 step 1)

Start the executor first, then the agent (R36):

```
systemctl daemon-reload
systemctl enable --now warden-executor.service
systemctl enable --now warden-agent.service
```

## Stop and start (§5.3)

Stop the agent first (up to 400 s, so it can store every outstanding
executor reply, R8), then the executor (up to 330 s, so a running action
finishes and its result is sent, R34). Start the executor first, then the
agent. `After=` already gives this order when both stop or start together.

## Uninstall (§5.4, M2)

M2 has no in-place upgrade. To change a server's build, uninstall and
install again with a new enrollment bundle (R35, R27a). Uninstall removes
only Warden's own paths (R37):

1. `systemctl disable --now warden-agent.service`, then
   `systemctl disable --now warden-executor.service`.
2. `umount /var/lib/warden-agent/outbox`. Stop here if it fails (still
   busy); otherwise `rm /var/lib/warden-agent-outbox.img`.
3. Remove the three units from `/etc/systemd/system/`, then
   `systemctl daemon-reload`.
4. Remove `/run/warden-agent/` (kept across agent restarts, §4.3, R7),
   `/var/lib/warden-agent/`, `/etc/warden-agent/`,
   `/var/lib/warden-executor/`, `/etc/warden-executor/`,
   `/usr/local/libexec/warden/` and `/usr/local/sbin/warden-admin`.
5. Remove every ACL entry granted under R1, while the account still
   exists (so no later account with the same uid inherits log access).
   In M2 the only R1 directory is `/var/log/nginx`:

   ```
   set -eu
   d=/var/log/nginx
   uid=$(id -u warden-agent)
   [ -n "$uid" ] && [ "$uid" -gt 0 ]
   [ -d "$d" ] && [ ! -L "$d" ]
   find "$d" -xdev -type d -exec setfacl -d -x u:"$uid" {} +
   find "$d" -xdev \( -type d -o -type f \) -exec setfacl -x u:"$uid" {} +
   getfacl -R -P -n -p "$d" | grep "user:$uid:" || echo clean
   ```

   The guards stop on an empty or zero uid and on a symbolic link. Default
   entries go first, so a log rotation in between cannot create a file
   that inherits one; then the access entries. `find` never follows
   symbolic links. The last line must print only `clean`; otherwise remove
   each entry it lists before going on. If the account is already gone,
   take its uid from the `user:<uid>:` lines `getfacl -n` shows on `$d`
   and run the same commands with that value. Only then:
   `userdel warden-agent`; `groupdel warden-ipc` (accounts last).
6. In the control plane, mark the server retired.

## After a refused or interrupted install (§5.4a)

A refused installer writes nothing. One stopped during its writes leaves
inert files and no units (R33). Remove only what it wrote:

- any of the three unit files;
- `/etc/warden-agent/`;
- `/var/lib/warden-agent/identity/` and `/var/lib/warden-agent/outbox/queue/`;
- `/var/lib/warden-executor/` and `/etc/warden-executor/`;
- `/usr/local/libexec/warden/` and `/usr/local/sbin/warden-admin`;
- any `.tmp-<hex>` file a killed installer left in `/etc/systemd/system/`
  or `/usr/local/sbin/` (the directories above take theirs with them);
- `/usr/local/libexec/`, only if the installer created it and it is empty
  (`rmdir`);
- every ACL entry granted under agent-packaging R1: on `/var/log/nginx`
  (access and default entries) and on its `error.log` (the commands of
  uninstall step 5 above, without the account removal).

The accounts, `/var/lib/warden-agent/`, the mount point and the mounted
image stay. Run the installer again with a new enrollment bundle, because
the token may already be gone.
