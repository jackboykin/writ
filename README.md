# writ

Authority on a touch. writ answers polkit on the terminal, and grants root for a few hours on a touch of a hardware key.

It is a terminal polkit agent for run0, systemctl and the other systemd tools. It asks in the terminal, not in a desktop popup, with one quiet line:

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

`grant` has your ssh agent sign a lease with a hardware key, which takes a touch. While the lease holds, polkit lets you act as root with no password. A lease lasts four hours and ends with the boot; `grant off` ends it sooner. The agent is whatever `SSH_AUTH_SOCK` names, so when the agent is forwarded, the touch is asked of the machine you sit at.

When no lease holds, the agent takes one before polkit asks, and falls back to the password without a key.

The keys that may grant are listed in `/etc/writ/signers`, one `authorized_keys` line each. Security keys must report a touch. The lease lives in `/run/grant`, a directory you own, and polkit honors it with a rule:

```js
polkit.addRule(function(action, subject) {
  if (subject.user != "YOU") return polkit.Result.NOT_HANDLED;
  try {
    polkit.spawn(["/path/to/grant", "check"]);
    return polkit.Result.YES;
  } catch (error) {
    return polkit.Result.NOT_HANDLED;
  }
});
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
