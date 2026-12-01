# pocketkey

A virtual FIDO2 USB security key for Linux whose "key" is your phone.

pocketkey creates a virtual USB HID security key via `/dev/uhid`. Browsers
and tools see an ordinary CTAP2 key. When one asks it to sign in or register,
pocketkey forwards the request to your phone over the WebAuthn **hybrid**
transport (the "use a passkey from a nearby device" flow: QR code, Bluetooth
LE proximity check, encrypted tunnel), and hands the phone's answer back.

The point: Firefox on Linux has no hybrid support
([Mozilla bug 1543674](https://bugzilla.mozilla.org/show_bug.cgi?id=1543674)),
so passkeys stored in Google Password Manager on an Android phone (or in
iCloud Keychain) cannot be used from Firefox. With pocketkey, Firefox's
"use your security key" path works with them. Anything else that talks to USB
security keys (`libfido2`, `ssh-sk`) works too.

**Chrome users do not need pocketkey.** Chrome on Linux has native hybrid
support ("Use your phone or tablet"), which reports the correct `hybrid`
transport and works on more sites. pocketkey is for browsers that lack it.

**Mental model:** wrap the transport Firefox lacks (hybrid) inside the
transport Firefox already supports (CTAPHID over USB HID).

## How it works

```
Firefox ──hidraw──▶ /dev/uhid ──▶ pocketkey-uhid-helper ──▶ pocketkey ──BLE + wss tunnel──▶ phone
            CTAPHID               (root, holds the fd,  socketpair  CTAP2 CBOR  hybrid/caBLE   (authenticator)
                                   relays reports only)
```

1. A tiny root helper (`pocketkey-uhid-helper`, socket-activated by systemd)
   creates the virtual HID device with the FIDO usage page, keeps the
   `/dev/uhid` descriptor, and relays HID reports to and from the user daemon
   over a socketpair. Only members of the `pocketkey` group can ask for one
   (see Security). Firefox finds the key like any security key and performs
   `CTAPHID_INIT` and `authenticatorGetInfo`. Both are answered locally.
2. When `getAssertion` or `makeCredential` arrives, a small window opens. If a
   phone was linked before, it gets a push notification ("check your phone");
   otherwise a QR code is shown. The phone scans it, advertises over BLE to
   prove it is nearby, and both sides connect through a tunnel server with
   end-to-end encryption (Noise). This is the `pxp` crate from the
   [libwebauthn](https://github.com/linux-credentials/libwebauthn) project.
3. The CTAP2 request is forwarded to the phone, which prompts for biometrics
   and returns the assertion / attestation. The response bytes go back to
   Firefox unchanged. Requests are forwarded with two small adjustments
   that strict phones need: the CBOR is re-encoded in canonical key order
   (Firefox writes some maps out of order and Android rejects those), and
   for registration the display labels Firefox leaves out are filled in
   (`rp.name` = `rp.id`, `user.displayName` = `user.name`; iPhones reject a
   request without them) while the legacy `hmac-secret: false` input is dropped.
   Other extension values, `clientDataHash`, ids, algorithms and options are
   preserved exactly. pocketkey never sees or stores a passkey private key.
4. If the phone sends linking data after a QR session, pocketkey stores it so
   the next request needs no QR. Several phones can be linked. (Current
   Android/Google Password Manager phones do not send it; see "Use".)

## Requirements

- Ubuntu 24.04 or newer, x86_64, a desktop session (Wayland or X11).
- A working **Bluetooth adapter** (BlueZ). The hybrid protocol requires a BLE
  proximity check; pocketkey refuses requests if no adapter is present.
- **Firefox from the `.deb` on packages.mozilla.org, not the snap.** The snap's
  `u2f-devices` interface only exposes security keys from an allow-list of
  vendor IDs, so a snap Firefox never sees pocketkey's device. See
  [Mozilla's instructions](https://support.mozilla.org/kb/install-firefox-linux#w_install-firefox-deb-package-for-debian-based-distributions)
  for switching.
- An Android phone with passkeys in Google Password Manager, or an iPhone
  with iCloud Keychain. Both are tested for registration and sign-in on
  webauthn.io (see Limitations for Apple's own sites).

## Install

From source:

```sh
sudo apt install build-essential pkg-config libdbus-1-dev     # build deps
sudo apt install fido2-tools                                   # optional, for testing
cargo build --release    # as your user
sudo make install        # binaries + root uhid helper (socket-activated); adds you to the pocketkey group
make install-user        # systemd user service, enabled and started
```

`make install` adds the invoking user (`$SUDO_USER`) to the `pocketkey` group.
Group membership takes effect at the next login, so log out and back in
before `make install-user` on a first install.

Or install the `.deb` from the [latest release](https://github.com/yousafsyed/pocketkey/releases/latest)
(built on Ubuntu 24.04, works on 24.04 and newer):

```sh
sudo apt install ./pocketkey_*_amd64.deb   # adds you to the pocketkey group
# log out and back in, then:
systemctl --user start pocketkey           # starts automatically at later logins
```

Like `make install`, the package adds the user who ran `sudo` to the
`pocketkey` group. If it was installed another way (unattended, or a software
centre), run `sudo usermod -aG pocketkey $USER` yourself. Either way the new
group only applies after logging in again; until then the user service fails
with a "permission denied … usermod" message.

To build the package yourself: `make deb` (needs `debhelper`, `dpkg-dev`,
`libdbus-1-dev` and a rustup toolchain ≥ 1.88); the result lands in the
parent directory. Releases are automated: every push to `main` bumps the
version from the commit messages (`feat:` → minor, otherwise patch; the
major is only changed by hand via `scripts/set-version.sh`), tags it, and
publishes the `.deb` on GitHub.

On a machine without `libdbus-1-dev`, `cargo build --features vendored-dbus`
compiles libdbus from source instead.

Check it is alive:

```sh
systemctl status pocketkey-uhid.socket   # root helper socket, listening
systemctl --user status pocketkey
fido2-token -L                     # should list "pocketkey virtual FIDO key"
fido2-token -I /dev/hidrawN        # getInfo: FIDO_2_0/2_1, rk/up/uv, no clientPin
```

If you use the snap-packaged Firefox, pocketkey logs a warning at startup:
the snap cannot see the virtual key (see Requirements).

## Use

In Firefox, on a site that offers passkeys, choose "security key" / "use a
different device" if asked. The pocketkey window appears:

- **First time:** scan the QR code with the phone's camera, approve on the
  phone. The phone is now linked.
- **Afterwards:** if the phone sent linking data, it gets a notification
  instead and the QR is only a fallback after 10 seconds. **Android with
  Google Password Manager currently does not send linking data** (Google
  retired phone linking in 2024 in favour of passkey sync), so expect a QR
  code every time with such phones.

Cancel from the window, from Firefox's dialog, or on the phone.

In Chrome you will see two QR codes: Chrome's own "Use your phone or tablet"
dialog and pocketkey's. Scan **Chrome's**; it reports the correct `hybrid`
transport and works on more sites. pocketkey's window closes on its own when
Chrome cancels the USB request. If that bothers you, `POCKETKEY_ASK=1` in the
service environment (`systemctl --user edit pocketkey`) makes pocketkey ask
"Use your phone for this sign-in?" before showing its QR; it adds a click to
every Firefox sign-in, so it is off by default.

## Security notes

- pocketkey is a **proxy**. Origin and RP ID checks, challenge binding and
  user verification happen in the browser and on the phone exactly as with a
  real security key plus a real hybrid session. pocketkey validates CTAP
  structure but does not alter credential IDs, `clientDataHash`, signatures or
  attestation values in forwarded operations.
- Passkey private keys stay on the phone. The **linking data**
  (`~/.local/share/pocketkey/linked_devices.cbor`, mode 0600) is sensitive in
  a different way: whoever holds it can make your phone pop up a passkey
  prompt without a QR scan. The phone still requires your biometrics. To
  reliably unlink all phones, **stop pocketkey, delete the file, then start
  pocketkey** (or unlink from the phone's passkey settings). Deletion is also
  noticed by a running daemon before subsequent lookups and old records are
  not rewritten. However, deletion cannot revoke an already-running connection
  or reliably prevent an in-flight callback from linking a phone again.
  Corrupt or unsafe stores fail startup rather than being overwritten; limits
  are 128 phones and 1 MiB. The store directory must be owned by your user and
  private (0700), with the file private (0600).
- Only the root helper (`pocketkey-uhid-helper`) opens `/dev/uhid`. It is
  socket-activated, hardened with systemd sandboxing, and creates one device
  per user with a fixed FIDO report descriptor. The helper keeps the
  `/dev/uhid` descriptor and gives the daemon one end of a socketpair; it
  relays kernel events to the daemon unchanged and forwards back only
  `UHID_INPUT2` and the two report replies, dropping the session on anything
  else. The daemon therefore cannot issue `UHID_DESTROY`/`UHID_CREATE2` to
  re-create the device as a keyboard or any other HID device, which the
  kernel would otherwise allow the holder of a `uhid` descriptor to do
  ([#4](https://github.com/yousafsyed/pocketkey/issues/4)). The helper
  inspects only the 4-byte event type, never report contents. The socket is
  `0660 root:pocketkey`, so only members of the `pocketkey` group can
  present a FIDO key at all; that is a policy choice, not what keeps
  `/dev/uhid` safe. v1.0.0 handed the daemon the raw descriptor and let any
  local account request one; before that a udev rule granted the whole
  desktop session `/dev/uhid`. Upgrading removes that rule.
- Pocketkey's own request/response diagnostics use allowlisted metadata rather
  than raw CBOR values. Detailed logging is scoped to Pocketkey; dependency
  logs stay at `info` or below even with `RUST_LOG=trace`. Treat logs as private
  and review diagnostic bundles before sharing them.
- Local programs with access to the virtual hidraw device can submit requests.
  HID channel IDs multiplex clients; they are not an authorization boundary.
  Resource limits prevent unbounded channel allocation, but a malicious local
  client can still compete with legitimate requests.

## Limitations

- **Firefox pre-flight is answered locally.** When a site supplies an
  allowList (or excludeList), Firefox first sends a *silent* `getAssertion`
  (`up: false`) to learn which of those credentials the key holds, and gives
  up if none are confirmed. A phone cannot answer silent requests, so
  pocketkey confirms every credential the site listed (placeholder authData,
  empty signature, nothing signed or invented) and the phone then decides on
  the real request. Consequence: if none of the listed credentials is on your
  phone, you find out on the phone instead of Firefox saying so up front.
  The workaround recognizes Firefox's specific dummy-challenge probe, prevents
  count-based list splitting for requests within the 2048-byte limit, and
  rejects observed incomplete/failed exclusion sequences. The advertised
  credential-ID bound prevents Chromium from switching to singleton probes;
  the actual request-byte limit remains 2048. Oversized/incomplete CBOR
  received by the proxy blocks credential operations until channel
  reinitialization. This compatibility behavior is tested against Firefox and
  Chromium; other clients may behave differently.
- **The browser sees a USB security key, not a phone.** Transport and
  attachment in the WebAuthn result are set by the browser from the physical
  path (`usb`, `cross-platform`); nothing in the CTAP response can change
  that. Most sites do not care. **Apple's own sites (icloud.com,
  appleid.apple.com) do:** they only accept platform/hybrid authenticators
  for Apple Account passkeys and show *"Your browser needs to be updated to
  support signing in with a passkey"* when a security key answers. That is
  Apple's relying-party policy, not a pocketkey failure. On those pages use
  the **"Sign in with iPhone"** button (Apple's own QR flow), or Chrome's
  native hybrid option. iCloud Keychain passkeys work through pocketkey on
  other sites.
- No U2F/CTAP1, no PIN, no credential management, no NFC. `getNextAssertion`
  is only served for the local pre-flight answer above; phones return a
  single assertion.
- Only the cloud-assisted tunnel (caBLE v2) is advertised in the QR for
  compatibility with current Android builds.

## Troubleshooting

```sh
journalctl --user -u pocketkey -f        # daemon log; RUST_LOG=debug for more
journalctl -u pocketkey-uhid -f          # root helper log
fido2-token -L                           # is the virtual key visible?
bluetoothctl show                        # is an adapter present and Powered: yes?
systemctl status pocketkey-uhid.socket   # helper socket must be listening
cargo run --example hidclient            # INIT + getInfo + PING through hidraw
```

- *"creating the virtual FIDO device" fails*: check that
  `pocketkey-uhid.socket` is enabled and the `uhid` kernel module is loaded
  (`lsmod | grep uhid`; `sudo modprobe uhid`). The helper logs to
  `journalctl -u pocketkey-uhid`. If the helper reports the device "already
  exists for this user", another pocketkey instance is running for you.
  *Permission denied* on `/run/pocketkey/uhid.sock` means your user is not in
  the `pocketkey` group yet (`id -nG`); add it with
  `sudo usermod -aG pocketkey $USER` and log in again. "unknown request
  code" in the helper log means the daemon and helper are different
  versions; `systemctl restart pocketkey-uhid.socket` after upgrading the
  helper binary, then restart the user service.
- *Firefox shows nothing*: confirm Firefox is not the snap (`snap list firefox`
  must be empty) and that `fido2-token -L` lists the device.
- *Firefox says "touch your security key" but no pocketkey window appears, or
  the key is gone after the desktop was logged out and back in without a
  reboot*: `journalctl --user -u pocketkey` shows either
  `no WAYLAND_DISPLAY/DISPLAY: running without a window` (the service
  started before the desktop exported its display) or a `Stopped` with no
  later `Started`. Both come from the pre-2.0.1 unit, which was wanted by
  `default.target`. Re-run `make install-user` (or upgrade the `.deb`) so the
  unit is wanted by `graphical-session.target` instead, then
  `systemctl --user restart pocketkey`. If the warning persists, look for a
  leftover link from an older install (`systemctl --user show pocketkey -p
  WantedBy` must not mention `default.target`; a system-wide one lives at
  `/etc/systemd/user/default.target.wants/pocketkey.service`).
- *QR never completes*: both devices need internet access (tunnel server) and
  the PC needs Bluetooth on. Check `bluetoothctl show` for `Powered: yes`.
- *Phone says "something went wrong" after success*: pocketkey sends a tunnel
  shutdown after each request; if you see this, please file an issue with
  `RUST_LOG=debug` logs.

## Development

```sh
cargo test --locked                         # application and security regressions
cargo test --locked --release               # optimized-build regressions
cargo clippy --locked --all-targets -- -D warnings
cargo run --example ui_demo                 # exercise the window without a phone
```

Dependencies come from upstream Git/crates.io sources and are resolved in
`Cargo.lock`. CI runs Pocketkey's application tests, including optimized-build
regressions. Dependency updates should be reviewed and tested with both phone
platforms before release.

Layout: `src/uhid.rs` (uhid event layout, helper handshake and event relay),
`src/bin/pocketkey-uhid-helper.rs` (root helper), `src/ctaphid.rs` (pure transport
state machine), `src/ctap2/` (command dispatch and getInfo),
`src/hybrid/` (phone transport over `pxp`, linked-device store), `src/ui.rs`
(egui window), `src/main.rs` (wiring). See `PLAN.md` for design decisions and
`TESTING.md` for the manual test plan.

## License

pocketkey is open source under the [MIT License](LICENSE.md).
Copyright (c) 2026 S. Yousaf Ali.

pocketkey builds on the LGPL-2.1 `pxp` crate from
[libwebauthn](https://github.com/linux-credentials/libwebauthn); its terms
continue to apply to that component (see the notes at the end of
[LICENSE.md](LICENSE.md)).
