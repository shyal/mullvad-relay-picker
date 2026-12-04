# Development

## Tests

```
cargo test                       # unit tests
tests/macos.sh PART [LIMIT]      # the program against this Mac's Mullvad app, with the VPN on
tests/container.sh               # the program against a real Mullvad, in a Linux container
```

### What `watch` and `scan` decide

`watch` and `scan` only reach Mullvad, the test tunnels and the history files
through the three traits in `src/world.rs` (`Vpn`, `Tester` and `History`), so
`cargo test` can run them against a fake Mullvad with made-up test results,
with no network and no Mullvad app. The tests in `src/watch.rs` that build
`Fakes` check what a step actually does: whether it switches relay, refuses
one, scans or leaves Mullvad alone, and what it writes to the history and the
log. If you change one of those decisions, add a case there, as
`tests/macos.sh` and `tests/container.sh` need a Mullvad account and only run
by hand.

### The output of `mullvad relay get`

`mullvad status -j` gives JSON, but `mullvad relay get` only has text for
people to read, so the program reads that text line by line and a new version
of Mullvad could change it. `tests/fixtures/mullvad-relay-get` keeps the output
of `mullvad relay get` for each Mullvad version the program has been checked
against, in a file named after the version that `mullvad --version` gives
(`2026.5.txt` for `mullvad-cli 2026.5`), and `cargo test` checks each one
against its row in the table of the test
`every_checked_version_of_relay_get_can_be_read`, which is in `src/mullvad.rs`.
When you check the program against a new version of Mullvad, add its output as
a new file with a row of its own in that table, even if nothing changed, and
keep the old ones, since anyone who hasn't updated Mullvad yet still has the
old format.

So that a new version doesn't slip by, `tests/container.sh` and the `scan` and
`watch` parts of `tests/macos.sh` fail when there is no fixture for the
installed version. The container test looks for it before its steps and, when
it's missing, prints the output of `mullvad relay get` there to start one from,
so that it's in the log even if the new format makes a step fail, and fails at
the end even when all the steps pass. The container has the stable release of
Mullvad that was current when the image was built, since `docker build` reuses
the cached image (build it again with
`docker build --no-cache -t vpn-test container` to get the latest), while the
Mullvad app on macOS updates itself, so the macOS check is the one most likely
to meet a new version first. Both checks only look for the file, not at what it
says, because the output depends on the relay settings it was taken with.

If the program can't read the output when it runs, `scan` stops with an error
that names the installed Mullvad version and says the format may have changed,
while `watch` logs that error once and then tests only the current relay until
it can read the output again, and if Mullvad is then neither connected to nor
set to a relay that the program knows, it tests nothing at all and doesn't
start a scan either.

### `tests/macos.sh`

The macOS test is split into short parts, each with a time limit (90 seconds
by default):

| PART | What it does | Time |
|---|---|---|
| `test` | `mullvad-relay-picker test` measures the current relay, from outside the VPN | 17 s* |
| `scan` | starting from a slow relay, `mullvad-relay-picker scan all` switches Mullvad to a faster one | 35 s* |
| `watch` | starting from a slow relay, `mullvad-relay-picker watch --countries all` switches Mullvad to a faster one | 38 s* |
| `outage` | a real outage: Wi-Fi is turned off, and the cleanup turns it back on | 30 s |
| `hang` | a real hang: the Mullvad daemon is stopped, and the cleanup restarts it | 38 s |
| `hung` | the cleanup, against a simulated daemon that ignores commands | 28 s |
| `drill` | the cleanup, with 8 simulated failed checks, turning Wi-Fi off and on | 53 s |

\* Add about 6 seconds for each relay whose download test is slow and gets
repeated (see [How a relay is tested](how-it-works.md#how-a-relay-is-tested)).
`test` tests one relay, `scan` and `watch` two.

The test assumes Mullvad might break, and is built to leave your Mac working:

- A separate watchdog process stops the test when it hits its time limit,
  or sooner if the test process dies.
- However the test ends, Mullvad goes back to how it was: connected or not,
  the same relay, and the same lockdown mode setting. Then it checks the
  internet works, with a request to an IP address and a DNS lookup, and keeps
  checking until it does.
- Every failed check disconnects Mullvad and turns lockdown mode off. Every
  eighth failed check also turns Wi-Fi off and on.
- Once the internet works, lockdown mode goes back on if it was on at the
  start (or if this or an earlier test turned it off). If it can't be turned
  back on, or the internet doesn't work with it on (meaning Mullvad's tunnel
  is broken), the test fails with a notification, and leaves lockdown mode as
  it is: on, or off with the command to turn it back on.
- If lockdown mode is on and Mullvad is disconnected at the start, there's
  no internet by design, so the test stops straight away without changing
  anything.
- A new run won't start while an earlier run's watchdog is still going,
  since it might still be cleaning up. The message gives its PID and how to
  stop it.
- If the Mullvad daemon doesn't answer within 5 seconds, it gets restarted,
  which needs root. Running `tests/allow-daemon-restart.sh` once, in a
  terminal with your password, installs a sudo rule for exactly three
  commands: restart, stop and continue the Mullvad daemon. Stop and continue
  are only for the `hang` part.
- Without that rule, the script can't fix a hung daemon, since there's no way
  to restart it as a normal user. It shows a notification with the command
  `~/bin/fix-vpn` and keeps checking.
- The cleanup has no limit on how many times it retries. The test before it
  always ends at its time limit.
- The log is in `tests/macos.log`.

### `tests/container.sh`

This installs Mullvad in a container, logs it in, and runs `scan`, `test`
and `watch` there with the container's VPN off and then on. It checks that
Mullvad switches to the faster relay, and that the container's traffic
actually goes out through that relay. Your own Mullvad app and network
aren't touched.

You'll need Docker and a free device slot on your Mullvad account. If all
five are taken, remove this program's device first. That kills its key, so
afterwards make a new one as described in
[When no relay answers your key](setup.md#when-no-relay-answers-your-key)
(take it off the split tunnelling list or disconnect Mullvad, then run
`setup --new-key`).

The program runs on macOS and Linux, and Mullvad's split tunnelling works
differently on each: macOS excludes a program by its path (which `setup`
adds), while Linux excludes a running process (the program adds itself each
time it starts). The container tests the Linux way.

## Pictures

`sh docs/screenshots.sh` regenerates the README pictures from
`docs/demo-data.py`, at a fixed time in Singapore's time zone, and only
replaces a picture if the new one is different. It needs macOS, python3, and
Chrome, Chromium, Brave or Edge.

## Releases

Set the version in `Cargo.toml`, update the download commands in the README
and [Install](install.md) to match, commit, then push a tag for that version:

```
sh docs/version.sh
git tag v0.1.1 && git push origin v0.1.1
```

CI fails if the version in the README doesn't match `Cargo.toml`.

The `Release` workflow builds the app for Apple silicon and Intel, and
publishes the zip as a GitHub release for that tag, along with a `.sha256`
file (the hash is also in the release notes). It also creates a build
provenance attestation for the zip (`actions/attest`). GitHub keeps a copy,
and the release includes it as the `.sigstore.json` file. The release notes
include the `gh attestation verify` command for that tag (see
[Install](install.md#2-check-it)).

### Why there are two jobs

The workflow runs two jobs, each on a fresh VM:

- `build` compiles the Rust program with no secrets and read-only access to
  the repo, then hands the two binaries (Apple silicon and Intel) to
  `release`.
- `release` gets the secrets of the `release` environment (see below). It
  doesn't run cargo at all, only `widget/build.sh --universal --prebuilt`,
  which compiles this repo's Swift app, signs it (and notarizes it, if the
  secrets are there) and zips it. The job then attests and publishes the zip.

That way, nothing that the dependencies' build scripts and proc macros run
during compilation ever runs on the machine holding the Developer ID and the
notarization key.

### Signing and notarizing

Without the secrets below, the app is signed ad hoc and not notarized. With
them, the workflow signs the app and its program with a Developer ID (with
the hardened runtime and a secure timestamp), sends it to Apple to be
notarized, staples the ticket to the app, and checks it with Gatekeeper
(`spctl`) before publishing. If Apple rejects it, the release fails and shows
Apple's log. A notarized app opens without the `xattr` step, and macOS
protects it in `/Applications` from being changed by other programs.

This needs an Apple Developer Program membership. Once you have one:

1. In Xcode or on developer.apple.com, create a "Developer ID Application"
   certificate. Export it with its private key from Keychain Access as a
   password-protected `.p12` file.
2. In App Store Connect, go to Users and Access, then Integrations, and create
   a team API key with the "Developer" role. The first time, the Account
   Holder has to click "Request Access" there to turn on the App Store
   Connect API. Download the `.p8` file (you only get one chance), and note
   its key ID and the issuer ID.
3. Create a `release` environment for the repo that only `v*` tags can
   deploy to. On GitHub, go to Settings, Environments, New environment, and
   name it `release` (or open it, if a release run already created it). Under
   "Deployment branches and tags", choose "Selected branches and tags" and
   add a Tag rule with the pattern `v*`. Or from the terminal:
   ```
   echo '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' \
     | gh api -X PUT repos/{owner}/{repo}/environments/release --input -
   gh api repos/{owner}/{repo}/environments/release/deployment-branch-policies -f name='v*' -f type=tag
   ```
   Do this before adding the secrets. If the environment doesn't exist, the
   first workflow run creates it with no rules, and then any branch could use
   it. Don't store the secrets at repo level either, as those are available
   to every workflow run on every branch.

   The rule restricts the tag, not the commit, so anyone with write access
   could push a `v*` tag on a commit with a modified workflow, and that run
   would get the secrets. If other people can write to the repo, also
   restrict who can create or move those tags. Go to Settings, Rules,
   Rulesets, New tag ruleset, set Enforcement status to "Active", target
   `v*`, and tick "Restrict creations", "Restrict updates" and "Restrict
   deletions", with the Repository admin role on the bypass list (force-pushing
   an existing `v*` tag also starts a release). Alternatively, add yourself as
   a required reviewer for the environment, so every release waits for your
   approval. Bypass lists take roles, teams and apps, not individual users,
   and on a personal repo only the owner has the admin role.
4. Add the secrets to the `release` environment:
   ```
   base64 -i DeveloperID.p12 | gh secret set MACOS_CERTIFICATE_P12 --env release
   gh secret set MACOS_CERTIFICATE_PASSWORD --env release   # the .p12 password
   gh secret set APPLE_API_KEY_P8 --env release < AuthKey_XXXXXXXXXX.p8
   gh secret set APPLE_API_KEY_ID --env release             # the key ID
   gh secret set APPLE_API_ISSUER_ID --env release          # the issuer ID
   ```
   Then delete your local `.p12` and `.p8`, or store them somewhere safe.

`sh widget/build.sh --notarize` does the same thing on your own Mac. The
comments at the top of the script explain how.
