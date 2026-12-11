# writ

writ is a polkit agent for the terminal, and a way to get root for a touch of a hardware key.

It answers run0, systemctl and the other systemd tools in the terminal, not in a desktop popup, with one quiet line:

```
$ run0 true
password:
$ systemctl restart nginx
restart 'nginx.service'
password:
$
```

systemd tools start the first `pkttyagent` in `PATH` to answer their polkit queries. writ installs itself under that name, in place of polkit's own, and answers even when a desktop's agent is running.

polkit still remembers you between calls from the same terminal.

## Grant

By default root asks as it always has: the password here, or a desktop's popup. `grant` asks a touch of a hardware key instead, when you ask for one:

```
$ grant run0 nixos-rebuild switch    # one touch, for this command alone
$ grant 30m                          # one touch, for any of your commands, half an hour
$ grant --off
```

The touch signs a lease. A command's lease holds only for that command's process, for at most a minute; a timed one holds as long as you say, in s, m or h, at most 4h. Both end with the boot, and hold only for the user who wrote them. Your ssh agent, whatever `SSH_AUTH_SOCK` names, signs it, so when the agent is forwarded, the touch is asked of the machine you sit at.

The keys that may sign are listed in `/etc/writ/signers`, one `authorized_keys` line each. List only keys that require a touch; for a smart card, set its touch policy to always. Leases live in `/run/grant`, a directory you own, and polkit honors them with a rule:

```js
polkit.addRule(function(action, subject) {
  if (subject.user != "YOU") return polkit.Result.NOT_HANDLED;
  try {
    polkit.spawn(["/path/to/grant", "--check", String(subject.pid)]);
    return polkit.Result.YES;
  } catch (error) {
    return polkit.Result.NOT_HANDLED;
  }
});
```

Where sudo asks instead, as on macOS, a PAM module honors them. Put it first in sudo's stack, and make `/var/run/grant` at boot, owned by you:

```
auth       sufficient     /path/to/lib/pam/pam_writ.so
```

## Install

Put the package before polkit's `pkttyagent` in `PATH`:

```nix
inputs.writ = {
  url = "github:jackboykin/writ";
  inputs.nixpkgs.follows = "nixpkgs";
};

nixpkgs.overlays = [inputs.writ.overlays.default];
users.users.YOU.packages = [pkgs.writ];
```

`YOU` is your username. writ requires polkit 124 or later and systemd 260 or later.

## Behavior

- You get one try. A wrong password fails the command.
- Ctrl-C or Ctrl-D at the prompt cancels.
- The line above the prompt is polkit's reason for asking. run0 and systemd-run show none.
- polkit remembers you only in a terminal emulator, not on a virtual console.
