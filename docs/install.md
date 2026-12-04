# Install

## macOS app (download)

The app needs macOS 13 or later, and one build runs on both Apple silicon and
Intel.

### 1. Download

Download from Terminal rather than Safari. By default Safari unzips downloads
and moves the zip to the Trash, and you need the zip itself for the checks. Set
`v` to the version you want:

```
v=0.1.1
u=https://github.com/shyal/mullvad-relay-picker/releases/download/v$v
curl -fLO $u/MullvadRelayPicker-$v-macos.zip
curl -fLO $u/MullvadRelayPicker-$v-macos.zip.sha256
curl -fLO $u/MullvadRelayPicker-$v-macos.zip.sigstore.json
```

If you're logged in to `gh`, this one line gets all three files:

```
gh release download v$v -R shyal/mullvad-relay-picker -p 'MullvadRelayPicker-*-macos.zip*'
```

### 2. Check it

Do this before you unzip anything. The app's test program goes on Mullvad's
split tunnelling list, which means it bypasses the VPN, so a tampered copy
would bypass it too. From the folder with the three files:

```
shasum -a 256 -c MullvadRelayPicker-$v-macos.zip.sha256
gh attestation verify MullvadRelayPicker-$v-macos.zip \
  --bundle MullvadRelayPicker-$v-macos.zip.sigstore.json \
  -R shyal/mullvad-relay-picker \
  --cert-identity https://github.com/shyal/mullvad-relay-picker/.github/workflows/release.yml@refs/tags/v$v \
  --source-ref refs/tags/v$v --deny-self-hosted-runners
```

The `shasum` line compares the zip against the SHA-256 published with the
release (it's also in the release notes). Since that hash comes from the same
place as the zip, it only tells you the download isn't corrupted, not that
nobody swapped both.

The `gh attestation verify` line is the one that catches tampering. When the
release workflow builds the zip, GitHub Actions signs a statement saying "this
workflow, in this repo, at this tag, produced a file with this hash", using a
short-lived Sigstore certificate. The command checks that the statement
matches your zip, and that it was signed for exactly
`.github/workflows/release.yml` in this repo, at tag `v<version>`, on one of
GitHub's own runners. A swapped zip, or a statement signed by any other
workflow, repo or tag, fails. With `--bundle` it reads the statement from the
`.sigstore.json` file, so you don't need to be logged in. Without `--bundle`
it fetches it from GitHub, which needs `gh auth login`.

Releases up to v0.1.1 don't have these files.

### 3. Install

Unzip it and move `MullvadRelayPicker.app` to Applications. Keep it there,
since Mullvad recognises the test program by its location.

### 4. First launch

The first line of the release notes says how the app is signed.

If it's signed with a Developer ID and notarized by Apple, just open it.

If it's signed ad hoc and not notarized (v0.1.1 is, and the notes say so for
any later release that is), macOS will refuse to open it the first time if
you downloaded the zip with a browser. Once you've done the checks in step 2,
clear the quarantine flag and then open it:

```
/usr/bin/xattr -dr com.apple.quarantine /Applications/MullvadRelayPicker.app
```

This switches off macOS's own check for this app, which is why the checks in
step 2 matter. If you downloaded with `curl` or `gh`, you can skip it, as
neither marks the file as downloaded.

### 5. Optional: the hardened install

Any program running as you can write to `/Applications`, so it could swap
the app's test program for its own and get through Mullvad's split tunnelling
list in its place. To rule that out, copy the test program to a folder only
root can change, which takes two `sudo` commands (the program still runs as
you). [The hardened install](setup.md#the-hardened-install) has them, along
with what to do when you update the app.

## What happens on first launch

You need the Mullvad app installed and logged in.

When MullvadRelayPicker starts without a key it can use (always the case on
first launch), it asks before adding a device to your Mullvad account (see
[What setup does](setup.md)). Clicking "Add the Device" agrees to that one
setup. The same question has a "Start in watch only" box, ticked by default,
so that for a start it only shows which relay it would switch to and leaves
Mullvad's relay alone. Once you've said yes, macOS asks whether the app may
send notifications, which it only uses to tell you when Mullvad says it's
connected but nothing gets through (see
[When nothing gets through](usage.md#when-nothing-gets-through)), when it
works again once you've disconnected (see
[When Mullvad works again](usage.md#when-mullvad-works-again)), and, if you
turn on flaky mode, each time it disconnects or reconnects Mullvad (see
[Flaky mode](usage.md#flaky-mode)). If you say no, all of these still show in
the menu bar. If setup fails, the menu shows the error, and testing stays paused
until you click "Try again" (which asks again) or restart the app.

After that it tests relays in the background, the same way `watch` does, and
shows the results in the menu bar. Quitting the app stops the tests.

The menu also has:

- **Watch only**, which tests without switching (the `--dry-run` of the
  command line) and shows in the menu bar the relay it would switch to.
  The choice is kept when you quit, and changing it restarts the tests.
- **Start at login**
- **Show the log**, which opens `~/Library/Logs/MullvadRelayPicker.log`
- **Diagnostics…**, which shows the checks behind the warning that nothing
  gets through, those of "Tell me when Mullvad works again", and what flaky
  mode has done, with a button that copies them all
- **Tell me when Mullvad works again**, while Mullvad is off, which checks
  every 5 minutes and sends a notification with a Reconnect button once a
  tunnel through Mullvad carries traffic again
- **Flaky mode**, off until you turn it on and confirm its warning, which
  disconnects Mullvad by itself while nothing gets through and reconnects it
  once it works again, with a notification each time (see
  [Flaky mode](usage.md#flaky-mode))
- **Countries**, which sets where it's allowed to switch to. By default
  that's only the country you've picked in Mullvad. Tick more countries to
  add them, or choose "All countries". With a lot of relays to choose from
  (more than 50), it only tests the ones near you: see
  [How watch picks relays](how-it-works.md#how-watch-picks-relays).

## Building the macOS app yourself

```
sh install.sh
```

This builds the app, quits any MullvadRelayPicker that's running, replaces
the one in `/Applications` and opens the new one. You'll need Rust (`cargo`)
and the Xcode command line tools (`swiftc`). An app you've built on your own
Mac doesn't need the `xattr` step. `sh widget/build.sh` does the same, so
each rebuild replaces the app and an older copy can't start again later. If
you only want to build it, `sh widget/build.sh --no-install` leaves the app
in `widget/build/MullvadRelayPicker.app`.

## Linux, or the command line

```
cargo install --git https://github.com/shyal/mullvad-relay-picker
mullvad-relay-picker setup
mullvad-relay-picker run       # watch and the history page, in one process
```

On macOS, `setup` adds the program to Mullvad's split tunnelling list by its
file path, so anything you can write to at that path gets to bypass the VPN
as well. [The hardened install](setup.md#the-hardened-install) copies it to a
folder only root can change, and run from there, `setup` stops warning. On
Linux this doesn't apply.

## Uninstall

```
mullvad-relay-picker uninstall                  # take it off the split tunnelling list
mullvad-relay-picker uninstall --remove-device  # and remove its device from your account
```

`uninstall` first takes the program off Mullvad's split tunnelling list,
along with any old copies whose files no longer exist. If other copies are
still on the list, it names them, since they still bypass the VPN.

With `--remove-device`, it then removes the program's device from your
Mullvad account and deletes its key files. All copies on this computer share
that one device (the key lives in `~/.config/mullvad-relay-picker/key.json`).
By then the program is off the split tunnelling list, so if the VPN is on,
the calls to Mullvad go through the VPN like any other traffic. That also
means it works even if the device is already gone from your account. If
Mullvad still lets the running program bypass the VPN, the calls go through
one of its test tunnels instead, as in `setup`.

If removing the device fails, run `uninstall --remove-device` again. If the
key file exists but it can't read a key from it, it leaves the file alone and
removes nothing: remove the device in the Mullvad app, delete the file, and
run it again.

Without `--remove-device`, the device stays on your account. You can remove
it in the Mullvad app, or run `uninstall --remove-device` later.

Afterwards, delete the program yourself. On macOS, running `setup` again
would put it back on the list. On Linux, `setup` never adds a path to the
list, so `uninstall` only matters for removing the device. After the hardened
install, root owns the copy, so `uninstall` can't delete it and tells you the
command, `sudo rm -r "/Library/Application Support/MullvadRelayPicker"`.

In the macOS app, "Uninstall…" in the menu does the same thing, after asking
you (with a tick box for removing the device). Then move the app to the Trash,
and delete the hardened copy too if you made one.
If uninstalling fails, testing stays paused until you click "Try again" or
the app restarts (with "Start at login" on, that's your next login), and
restarting puts the app back on the list.
