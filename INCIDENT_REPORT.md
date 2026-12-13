To: Arul Selvam, Managing Director, Sembaruthi Pharmacy

## Summary

On 17-18 Nov 2026 (IST), `203.0.113.45` breached `pharm-web01` (`shop.sembaruthi.example`) by guessing the `backup` SSH password after 41 failures, adding a `support` user via `sudo`, and archiving shop configs. This Critical root compromise risks ~40,000 customer orders and prescriptions.

## Timeline

| first | last | source | ip | activity | count | detail |
|---|---|---|---|---|---|---|
| 2026-11-17 22:14:02 | 2026-11-17 22:14:54 | web | 203.0.113.77 | GET 404 | 14 | /.env |
| 2026-11-17 22:14:58 | 2026-11-17 22:15:06 | web | 203.0.113.77 | GET 500 | 3 | /product?id=1%27%20OR%20%271%27=%271 |
| 2026-11-17 22:15:10 | 2026-11-17 22:15:14 | web | 203.0.113.77 | GET 400 | 2 | /static/../../../../etc/passwd |
| 2026-11-17 22:15:18 | 2026-11-17 22:19:31 | web | 203.0.113.77 | GET 200 | 3 | /search?q=%3Cscript%3Ealert(1)%3C/script%3E |
| 2026-11-18 02:10:03 | 2026-11-18 02:17:23 | auth | 203.0.113.45 | failed | 41 | root |
| 2026-11-18 02:19:07 | 2026-11-18 02:19:07 | auth | 203.0.113.45 | accepted | 1 | backup |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | sudo | 1 | /usr/sbin/useradd -m -s /bin/bash support |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | new_user | 1 | support |
| 2026-11-18 02:22:05 | 2026-11-18 02:24:10 | auth | - | sudo | 2 | /usr/bin/passwd support |
| 2026-11-18 02:47:30 | 2026-11-18 02:47:30 | auth | 203.0.113.45 | accepted | 1 | support |
| 2026-11-18 10:05:12 | 2026-11-18 10:05:12 | auth | - | sudo | 1 | /usr/bin/systemctl restart nginx |

Row 11 (`2026-11-18 10:05:12`, `sudo /usr/bin/systemctl restart nginx` by `arul`) is NOT part of the attack; it was routine morning maintenance. Row 9 (`count=2`) combines `/usr/bin/passwd support` (`02:22:05`) and `/usr/bin/tar czf /tmp/.c.tgz /var/www/shop/config` (`02:24:10`) in `auth.log`.

## Impact

The intruder got `backup` SSH access, root control via `sudo`, and a persistent `support` account (`UID=1007`). Packing `/var/www/shop/config` into `/tmp/.c.tgz` likely exposes database credentials and ~40,000 customer records. Earlier, `203.0.113.77` probed SQL injection (`500`) and XSS (`200`) flaws.

## Containment

- Block `203.0.113.45` and `203.0.113.77` at the firewall.
- Lock `backup` and `support`, and kill open SSH sessions.
- Save logs and `/tmp/.c.tgz` as forensic evidence before cleanup.
- Rotate database passwords and shop app secrets.

## Eradication and recovery

- Delete the `support` user and `/tmp/.c.tgz`.
- Check `authorized_keys`, `sudoers`, cron jobs, and web files for hidden access.
- Turn off SSH password logins (`PasswordAuthentication no`, `PermitRootLogin no`, `AllowUsers`).
- Restore or verify shop files from clean backups before 17 Nov.

## Lessons learned

- Use SSH keys only and limit SSH to `10.20.0.0/16`.
- Enable log alerts for brute force and new accounts (our 6 Sigma rules).
- Fix SQL injection on `/product?id=` and add `limit_req` on `/api/login`.
