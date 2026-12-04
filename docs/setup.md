# What setup does

`setup` makes two changes: it adds a device to your Mullvad account, and it
puts the program on Mullvad's split tunnelling list. The macOS app runs
`setup` every time it starts.

## The device

The tests run in WireGuard tunnels of their own, and those need a key. The
Mullvad app doesn't share its key, so `setup` adds a new device (a WireGuard
key) to your account and saves it in `~/.config/mullvad-relay-picker/key.json`.

A Mullvad account has five device slots. `setup --new-key` replaces the
device: it adds the new one, then removes the old one. If your account is
already full, it removes the old one first, and if adding the new one then
fails, it renames the old key file to `key.json.removed` so the next `setup`
knows to make a fresh key.

While a device is being added, its private key sits in `key.json.new`. If the
reply from Mullvad gets lost, that file stays behind, and the next `setup`
(with or without `--new-key`) looks for that key on your account. If it's
there, it becomes the program's device and the old one is removed. If it
isn't, the file is deleted. Either way, retrying never leaves you with an
extra device. Apart from that, a plain `setup` with a working key doesn't
touch your devices.

## The split tunnelling list

When Mullvad is connected, the test tunnels have to go around your current
relay's tunnel, not through it, so `setup` adds the program to Mullvad's
split tunnelling list.

On macOS, Mullvad identifies the program by its file path and lets whatever
is at that path bypass the VPN. So if you can write to the program file, or
to any folder above it, then any program running as you could swap in its own
and get the same pass. That's true of `target/release/` and `~/.cargo/bin/`,
and of the app in `/Applications` too, since admin users can write there and
macOS only shields an app in it from other apps when it's signed with a
Developer ID and notarized (see [Releases](development.md#releases)).

`setup` checks the folder permissions and warns you when this applies, with
the commands for the hardened install below. It can't tell whether an app is
notarized, so it warns for a notarized app too. The command-line version warns
every time you run `setup`, while the app, which only shows `setup`'s output
when something goes wrong, mentions it in the question it asks before adding
the device.

On Linux, Mullvad excludes the running process rather than a path (the
program adds itself each time it starts), so none of this applies.

### The hardened install

You don't need Apple to fix this. `/Library/Application Support` belongs to
root and admin users can't write to it, and the same goes for every folder
above it, so a copy of the program in
`/Library/Application Support/MullvadRelayPicker/` can only be replaced with
`sudo`. The hardened install puts a copy there, and it's optional: without it,
everything works as before, warning included.

Only the copying needs root. The program itself still runs as you, exactly as
it does from the app, and no part of it ever runs as root (the Mullvad app,
for comparison, runs a root daemon all the time).

For the app, copy the program out of it:

```
sudo install -d -o root -g wheel -m 755 "/Library/Application Support/MullvadRelayPicker"
sudo install -o root -g wheel -m 755 /Applications/MullvadRelayPicker.app/Contents/MacOS/mullvad-relay-picker "/Library/Application Support/MullvadRelayPicker/"
```

Then quit MullvadRelayPicker and open it again. From then on the app runs that
copy instead of its own, and the copy's `setup` puts its path on the split
tunnelling list and takes the app's path off it, so the only entry left is one
that root owns, and `setup` has nothing to warn about.

The app only runs the copy while it's identical to the program inside the
app, since an older program might not work with a newer app. So each time you
update the app, run the second line again. Until you do, the menu says the
relays aren't being tested and gives you that command, with a "Copy the
Command" item, and the tests start again within a minute of you running it.
The app never falls back to its own program while the copy is there, as that
would put a path you can write to back on the list. `sh install.sh` reminds
you too.

For the command-line version, copy it from wherever `cargo` put it and run
`setup` from the new path:

```
sudo install -d -o root -g wheel -m 755 "/Library/Application Support/MullvadRelayPicker"
sudo install -o root -g wheel -m 755 ~/.cargo/bin/mullvad-relay-picker "/Library/Application Support/MullvadRelayPicker/"
"/Library/Application Support/MullvadRelayPicker/mullvad-relay-picker" setup
```

Use that copy from then on. A symlink or alias to it from somewhere handier is
fine, as Mullvad sees the real path. If you use the app as well, both share
this one copy, so copy the app's program instead, as above.

Whichever you copied, `setup` run from the hardened copy takes any other copy
of the program that you could replace off the list. A copy elsewhere that only
root can change stays, so if you'd followed the old advice to use
`/usr/local/libexec`, run `uninstall` with that copy and delete it. `setup`
also clears out list entries for copies that no longer exist.

`uninstall` can't delete the hardened copy, as root owns it, so it tells you
to do it yourself:

```
sudo rm -r "/Library/Application Support/MullvadRelayPicker"
```

Once it's gone, the app goes back to running its own program the next time it
starts.

## Calls to the Mullvad API

Adding a device means sending your account number to Mullvad's API, so when
the VPN is on, `setup` sends those calls through it. Before the program is on
the split tunnelling list, they go through the VPN like normal traffic. Once
it's on the list, they go through one of the program's own test tunnels to
your current relay, using the old key. If the program is on the list but has
no key, it stops and tells you how to take it off the list.

When the VPN is off (and lockdown mode is off), the calls go out from your
own IP address, like everything else. While Mullvad is connecting,
disconnecting, blocking after an error, or off in lockdown mode, `setup`
makes no calls and tells you what to do instead. So do `scan` and `test`.

## What bypasses the VPN

Because the program is on the split tunnelling list, these go out from your
own IP address rather than through Mullvad:

- **The test tunnels themselves**: the WireGuard handshakes and packets to
  each relay being tested. What happens inside a tunnel (DNS lookups,
  connections to 1.1.1.1, 8.8.8.8 and 9.9.9.9, and the download test) leaves
  from that relay, just as with Mullvad.
- **The ping**: TCP connections to each relay on ports 443 and 5001, plus
  another two for any relay that answered neither. How many relays get pinged
  is explained in [How watch picks relays](how-it-works.md#how-watch-picks-relays).
  If fewer than half answer, `scan` tries again up to twice more, 10 seconds
  apart, and `watch` waits 10 minutes before pinging again (with fewer than 4
  relays, one answer is enough). `watch` pings whenever the set of countries
  changes or Mullvad's relay list adds a relay to the pool, removes one from
  it or gives one a new key or address, and otherwise once an hour, or every
  10 minutes while the network seems unstable. On top of that, `watch` runs a
  full `scan`, with its own ping and up to 10 test tunnels, when Mullvad has
  no relay selected, or when Mullvad's relay leaves its list and you didn't
  select that relay by hand.
- **A check of where traffic exits**: with Mullvad connected, a request to
  `https://1.1.1.1/cdn-cgi/trace`. It runs on every `scan` and `test`, in
  `setup` before calling the Mullvad API, and in `watch` at startup, whenever
  Mullvad's connection changes, and after every error.
- **The checks behind the menu bar app's warning**: a `HEAD` request to
  `https://api.mullvad.net/` and one to `https://1.1.1.1/cdn-cgi/trace`, which
  carry nothing about your account. They only run when the app's own check
  through the VPN has just failed, or when you open "Diagnostics…", and at
  most once every 50 seconds (see
  [When nothing gets through](usage.md#when-nothing-gets-through)).
- **The checks of "Tell me when Mullvad works again"**: while it waits, with
  Mullvad off, one test tunnel every 5 minutes, with one `HEAD` request to
  `speed.cloudflare.com` inside it, along with the same direct requests to
  `api.mullvad.net` and `1.1.1.1` as the warning (see
  [When Mullvad works again](usage.md#when-mullvad-works-again)). With the VPN
  off, all your traffic leaves from your own address anyway. Flaky mode runs
  the same checks while it has Mullvad off (see
  [Flaky mode](usage.md#flaky-mode)).

The relay list comes from the Mullvad app's cache on disk, so fetching it
sends nothing.

While the VPN is on, none of the calls to the Mullvad API leave from your own
IP address, so Mullvad's API never sees your account number come from it.
The one request to the API that does leave from your address is the bare
`HEAD` request of the warning check above, which has no account number in it,
and someone watching your line only sees that connection when the VPN has
just failed the check, when you open Diagnostics, or while the menu bar app
waits, with the VPN off, for Mullvad to work again. The test
handshakes are different: each one carries the public key of the program's
device, which is tied to your account, from your IP address to the relay
being tested. It's encrypted on the wire, but Mullvad's relays can see it.

## When no relay answers your key

Mullvad stops answering a key that sends handshakes to hundreds of relays
within a few minutes. The device stays on your account, but no relay will
answer it. That's why the ping doesn't use the key at all, why `scan` opens
only 10 tunnels, and why `watch` opens just one every two minutes, apart from
the scan it runs when Mullvad has no relay or loses its relay from the list.

If no relay answers a handshake (`watch`, `scan` and `test` tell you when
this happens), the key has probably been blocked, or its device was removed
from your account. To make a new key, either:

- **With the VPN on**: take the program off the split tunnelling list first,
  then run `setup --new-key`, which puts it back. You need to do this because
  with the VPN on, the API calls go through a tunnel using the old key, and a
  dead key can't open one. On macOS, run
  `mullvad split-tunnel app remove <path to mullvad-relay-picker>` (the error
  message gives you the exact command). On Linux, run `setup` from a shell
  that Mullvad doesn't exclude.
- **With the VPN off** (and lockdown mode off): just run `setup --new-key`.
  The API calls then go out from your own IP address.

A new key takes about two minutes to reach every relay, so some relays won't
answer until then.
