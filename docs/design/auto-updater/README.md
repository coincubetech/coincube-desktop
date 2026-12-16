# Desktop auto-updater: placement and states

Design reference for [CDSK-70](https://linear.app/tirith-technology/issue/CDSK-70/design-the-desktop-auto-updater-placement-and-state-behaviors).
It fixes where the update control lives in COINCUBE Desktop and what it says and
does in every state, so the build tickets (CDSK-71 to CDSK-74) share one source.

Status: proposed, for Robert's review on the design PR. The build tickets stay
gated on that review. Nothing here changes Rust code, installers, release
tooling or signing.

| File | What it is |
| --- | --- |
| `README.md` | This spec. |
| [`mock.html`](mock.html) | Self-contained interactive mock. Open it from disk; it loads nothing from the network. |
| [`verify.js`](verify.js) | Terminal check that the spec and the mock agree and that the mock's transitions behave as written here. |
| [`verify-output.txt`](verify-output.txt) | Output of the last `verify.js` run, kept current by the check itself. |

Sources: the [design pass](https://claude.ai/artifact/QkrVq4zJrMniQQmM92cvEc) for
this issue, and the approved [Unified Settings design](../unified-settings/README.md)
for the top bar, the Settings sheet and the colour and type tokens.

## Verify

```sh
node docs/design/auto-updater/verify.js
```

Run it from the repository root. It needs Node 18 or later and nothing else: no
browser, no packages, no network, no release server, no device. It loads the
model script out of `mock.html` into a bare VM context, presses the buttons the
mock draws and checks the results. It exits non-zero on any failure.

After changing copy or behaviour in `mock.html`, run
`node docs/design/auto-updater/verify.js --update`. That regenerates the state
matrix below and `verify-output.txt` from the mock, then runs the check.

## Placement

The update control has three homes. The first two are the same control in the
same slot.

### Launcher / Home

One update chip in the shared top bar, at the left end of the right cluster:
`[chip] [Connect] [Settings]`. The chip is present only while there is
something to do. When COINCUBE is up to date, checking, or a background check
has failed, the bar shows nothing: no greyed chip, no dot on Settings.

### Inside an open Cube

The same chip in the same slot: `[chip] [eye] [Connect] [Settings]`. The top
bar is already shared between the Launcher and every Cube, so the chip is one
component drawn once. The eye, Connect and Settings never move when the chip
appears or goes. The chip does not move into the Cube sidebar, the Settings
button or a toast.

In both contexts the chip opens a panel:

- 340px wide, anchored under the chip, built like the Connect panel. It is not
  a dialog and does not block the window.
- Esc or a click outside closes it and returns focus to the chip. In the mock,
  "outside" is anywhere in the three app boards other than the panel and its
  chip; the review controls around the boards leave the panel open.
- Every action and link in the panel also exists in Settings › This device ›
  About, with the same guidance beside it. The panel is a shortcut. The two
  exceptions are "Not now" and "Later", which dismiss the chip or its panel and
  have nothing to dismiss in About.

Chip styles:

| Chip | Style |
| --- | --- |
| Update available | Default border, download icon in accent |
| Updating 42% | Default border, plus a 2px accent progress line along the bottom edge |
| Verifying update | Default border, spinner |
| Restart to update | Accent border and selected fill, weight 600 |
| Update paused | Warn icon |
| Update didn't install | Warn icon |
| Update blocked | Security (red) border, text and icon |

### Settings › This device › About

Two new rows go in above **Build provenance**, in this order:

1. **COINCUBE Desktop version** (existing)
2. **Software update** (new). A status line with the last-check time, one main
   action, and a detail block under the row when the state has more to say
   (highlights, progress, the reason restart is held, the security warning,
   platform guidance, and after an install that didn't complete the
   explanation, the Windows permission-prompt sentence and the "Get the
   installer from coincube.io" fallback).
3. **Automatically check for updates** (new). A switch. Its description reads:
   "Asks the COINCUBE update server once a day while COINCUBE is open. The
   server sees this computer's IP address and the version it runs. Turn off to
   check only when you choose."
4. **Build provenance**, **Component versions**, **Open-source licenses**
   (existing)

The **About** item in the left menu shows an accent dot while an update is
waiting. Both rows are scoped "This device". The sheet is the same whether
Settings was opened from the Launcher or from a Cube.

### Window widths

| Layout | Behaviour |
| --- | --- |
| Desktop width (960px and wider) | Chip shows icon and words. |
| Narrow window (below 960px) | Chip keeps its icon, tooltip and accessible name ("Update available: COINCUBE 1.1.0") and drops its words. Progress keeps the 2px line. The panel stays 340px and shifts left to stay inside the window. |

The mock's **Window** control switches the two chrome boards between the two.
The About board keeps the Unified Settings frame in both; a narrow Settings
sheet belongs to that design.

## State matrix

One row per fixture in the mock. The fixture ID is stable: it is the value in
the mock's selector, the URL fragment (`mock.html#blocked:send`) and the key
`verify.js` compares. "—" means nothing is shown there. Fixture data is
synthetic: installed 1.0.0, offered 1.1.0.

The table is generated from `mock.html` by `verify.js --update`, and
`verify.js` fails if the two differ.

<!-- state-matrix:start (generated by verify.js --update; do not edit by hand) -->
| Fixture ID | State | CDSK-70 term | Top bar chip | Panel title | About status line | Primary action | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `idle` | Up to date | Idle / up to date | — | — | COINCUBE is up to date. Checked today at 09:41. | Check for updates | Starts a manual check. About shows “Checking for updates…” until it answers. |
| `manual` | Checking, by hand | Manual check | — | — | Checking for updates… | — | Finds an update: Update available. Finds none: Up to date. No answer in 20 seconds: Offline, check failed. |
| `background` | Checking, automatically | Silent background check | — | — | Checking for updates… | — | Finds an update: the chip appears. Finds none or fails: nothing is shown; after a failure About keeps the older last-check date. |
| `autooff` | Automatic checks off | Automatic check preference off | — | — | Automatic checks are off. Last checked 2 December 2026. | Check for updates | COINCUBE never contacts the update server by itself. A manual check still runs. |
| `available` | Update available | Update available, with release highlights and notes | Update available | COINCUBE 1.1.0 is available | COINCUBE 1.1.0 is available. You have 1.0.0. | Download update | Download starts in the background; nothing installs. “Not now” hides the chip (see available:not-now). |
| `available:not-now` | Update available: After “Not now” | Remind later (“Not now”) | — | COINCUBE 1.1.0 is available | COINCUBE 1.1.0 is available. You have 1.0.0. | Download update | The chip stays hidden until the next launch or 24 hours, whichever comes first. About keeps showing the update and its Download button. |
| `downloading` | Downloading | Downloading and cancel | Updating 42% | Downloading COINCUBE 1.1.0 | Downloading COINCUBE 1.1.0… | Cancel download | Cancel deletes the partial file without asking and returns to Update available. When the download finishes it goes to Verifying. |
| `verifying` | Verifying | Verifying | Verifying update | Checking the download | Verifying the download… | — | Pass: Ready to restart. Fail: Security check failed, with the file already deleted. |
| `ready` | Ready to restart | Staged / restart | Restart to update | COINCUBE 1.1.0 is ready to install | COINCUBE 1.1.0 is downloaded and verified. | Restart to update | Checks again for sensitive work, then locks the Cubes, quits, installs and reopens. “Later” closes the panel and keeps the chip. Quitting installs nothing. |
| `restarting` | Restarting | Staged / restart (in progress) | Restart to update | Restarting to update | COINCUBE 1.1.0 is downloaded and verified. | — | Install succeeds: Updated. Install is stopped: Install didn’t complete, still on 1.0.0. |
| `blocked:psbt` | Restart refused: PSBT signing | Active-operation restart refusal | Restart to update | Finish signing first | Waiting for signing in “Family Vault” to finish. | Restart to update (disabled) | Restart is refused and nothing installs. “Go to transaction” opens the running flow. The button enables in place when it ends; there is no automatic restart. |
| `blocked:send` | Restart refused: Send / broadcast | Active-operation restart refusal | Restart to update | Wait for the payment to send | Waiting for a payment from “Spending” to finish broadcasting. | Restart to update (disabled) | Restart is refused and nothing installs. “Go to Send” opens the running flow. The button enables in place when it ends; there is no automatic restart. |
| `blocked:kit` | Restart refused: Recovery Kit change | Active-operation restart refusal | Restart to update | Finish the Recovery Kit first | Waiting for your Recovery Kit change to finish. | Restart to update (disabled) | Restart is refused and nothing installs. “Go to Recovery Kit” opens the running flow. The button enables in place when it ends; there is no automatic restart. |
| `updated` | Updated | Idle / up to date (after an update) | — | COINCUBE updated to 1.1.0 | Updated to 1.1.0 today at 10:16. COINCUBE is up to date. | Check for updates | One toast on the first launch of 1.1.0. It hides after 10 seconds or on close, then this is Up to date. |
| `offline` | Offline: check failed | Offline / retry (check) | — | — | Couldn’t reach the update server. Last checked 9 December 2026. | Try again | Runs the manual check again. A failed background check never reaches this state; it stays silent. |
| `paused` | Offline: download stopped | Offline / retry (download) | Update paused | Download stopped | Download stopped at 42%. Waiting for a connection. | Resume download | Resumes from where it stopped, and also resumes by itself when the connection returns. Cancel deletes the partial file. |
| `verifyfail:signature` | Security check failed: Signature (Ed25519) | Verification failure | Update blocked | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | — | The file is deleted and nothing installs. No retry and no bypass; “Copy details” and “What this means” only. The next daily check fetches a fresh manifest. |
| `verifyfail:checksum` | Security check failed: Checksum (SHA-256) | Verification failure | Update blocked | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | Download again | The file is deleted and nothing installs. One fresh download is allowed and is verified the same way. No bypass. |
| `verifyfail:checksum-repeat` | Security check failed: Checksum, second time | Verification failure | Update blocked | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | — | The file is deleted again and “Download again” is removed. No bypass; the next daily check starts over. |
| `readonly:mac-dmg` | Can’t update in place: macOS: run from disk image | Read-only or package-managed install | Update available | Move COINCUBE to Applications to update | COINCUBE 1.1.0 is available. Move COINCUBE to Applications to update. | Get 1.1.0 from coincube.io (opens browser) | Opens coincube.io in the system browser; nothing downloads in the app. “Not now” hides the chip until a newer version appears. |
| `readonly:mac-perm` | Can’t update in place: macOS: /Applications not writable | Read-only or package-managed install | Update available | COINCUBE can’t replace itself on this Mac | COINCUBE 1.1.0 is available. COINCUBE can’t replace itself on this Mac. | Get 1.1.0 from coincube.io (opens browser) | Opens coincube.io in the system browser; nothing downloads in the app. “Not now” hides the chip until a newer version appears. |
| `readonly:linux-nix` | Can’t update in place: Linux: Nix | Read-only or package-managed install | Update available | Update COINCUBE with Nix | COINCUBE 1.1.0 is available. Update COINCUBE with Nix. | coincube.io downloads (opens browser) | Opens coincube.io in the system browser; nothing downloads in the app. “Not now” hides the chip until a newer version appears. |
| `readonly:linux-pkg` | Can’t update in place: Linux: package manager | Read-only or package-managed install | Update available | Update COINCUBE with your package manager | COINCUBE 1.1.0 is available. Update COINCUBE with your package manager. | coincube.io downloads (opens browser) | Opens coincube.io in the system browser; nothing downloads in the app. “Not now” hides the chip until a newer version appears. |
| `rolledback` | Install didn’t complete | Staged / restart (install stopped) | Update didn’t install | 1.1.0 didn’t install | 1.1.0 didn’t install. You’re still on 1.0.0. | Try again | Verifies the staged file again and returns to Ready to restart. |
<!-- state-matrix:end -->

Body copy for each panel and detail block is in the mock. The strings there
are the proposed product copy.

### Transitions

Events in *italics* come from outside the app. In the mock they are the buttons
in the dashed "Simulate" strip.

| From | Action or event | To |
| --- | --- | --- |
| Up to date, Automatic checks off, Updated, Offline: check failed | Check for updates / Try again | Checking, by hand |
| Up to date, Updated, Security check failed | *Background check starts* (only with automatic checks on) | Checking, automatically |
| Checking (either) | *Finds a release* | Update available, or Can't update in place on a read-only or package-managed install |
| Checking (either) | *Finds nothing* | Up to date (or Automatic checks off) |
| Checking, by hand | *Server unreachable* | Offline: check failed |
| Checking, automatically | *Server unreachable* | Up to date, silently; About keeps the older last-check date |
| Update available | Download update | Downloading |
| Update available, Can't update in place | Not now | Same state, chip hidden |
| Downloading, Offline: download stopped | Cancel download | Update available; partial file deleted |
| Downloading | *Connection drops* | Offline: download stopped |
| Offline: download stopped | Resume download, or *connection returns* | Downloading |
| Downloading | *Download finishes* | Verifying |
| Verifying | *Both checks pass* | Ready to restart (or Restart refused if sensitive work is running) |
| Verifying | *Signature or checksum fails* | Security check failed; file deleted |
| Security check failed (first checksum failure only) | Download again | Downloading |
| Ready to restart | Restart to update, nothing sensitive running | Restarting |
| Ready to restart | Restart to update, sensitive work running | Restart refused |
| Ready to restart | *Sensitive work starts* | Restart refused |
| Restart refused | *Sensitive work ends* | Ready to restart |
| Restarting | *Install succeeds* | Updated, on 1.1.0 |
| Restarting | *Install is stopped* | Install didn't complete, on 1.0.0 |
| Install didn't complete | Try again | Ready to restart |
| Downloading, Offline: download stopped | *Quit and reopen* | Update available; download discarded |
| Ready to restart | *Quit and reopen* | Ready to restart; nothing installed |

## Rules that hold in every state

- **Installing needs the Restart to update button.** Downloading needs one
  click; installing needs a second, on **Restart to update**. Quitting does not
  install a staged update. It waits, and the chip is back on the next launch.
- **The wallet stays usable** while an update downloads and verifies.
- **Cancel asks nothing.** It deletes the partial file at once and returns to
  Update available.
- **A failed background check is silent.** A failed check shows only where
  someone asked for it (About, after a manual check).
- **Lockstep binaries.** `coincube`, `coincube-spark-bridge` and `coincube-mcp`
  update together. The update UI names only the app version; About › Component
  versions shows the new numbers after the restart.
- **Links leave the app.** Release notes, "What this means" and coincube.io
  links open in the system browser and carry the external-link icon. The app
  never opens a downloaded installer from a link.
- **Screen readers.** The chip is a button with `aria-haspopup="dialog"` and
  `aria-expanded`. A polite live region says "Update available", "Update ready
  to install", "Download stopped" and "You can restart to update now." During a
  restart hold it names what the restart is waiting for instead of "ready" (see
  Restart holds). A security failure is announced assertively. Percentages are not announced; the
  progress bar carries `aria-valuenow`.
- **Motion.** Only the checking and verifying spinner moves. With reduced
  motion it is a still icon.

## Restart holds

Restart to update is refused while any of these is in progress:

| Hold | Fixture | Panel title | Button to the flow |
| --- | --- | --- | --- |
| A PSBT is being signed | `blocked:psbt` | Finish signing first | Go to transaction |
| A payment is being sent or broadcast | `blocked:send` | Wait for the payment to send | Go to Send |
| A Recovery Kit is being changed | `blocked:kit` | Finish the Recovery Kit first | Go to Recovery Kit |

- The button is disabled, never hidden. One sentence says what is running and
  where, and one button goes there.
- The hold is checked twice: when the button is drawn, and again at the moment
  of restart. Work that starts after the button was drawn still refuses the
  restart, and the app then shows the refusal.
- If verification finishes while a hold is active, the state goes straight to
  `blocked:*` and the polite announcement is "Update downloaded and verified."
  followed by the hold's status line (for example "Waiting for signing in
  “Family Vault” to finish."). "Update ready to install" is not announced while
  the button is disabled.
- When the work ends the button enables in place and a polite announcement says
  "You can restart to update now." The app does not restart by itself.

## Verification failures

A downloaded file is checked against the Ed25519 signature on the release
manifest and then against its SHA-256. If either fails:

- The file is deleted before the warning shows. Nothing is installed.
- There is no bypass: no "Install anyway", no "Continue", no details-then-
  install, and no setting that skips verification.
- The chip reads **Update blocked** in the security style, and the failure is
  announced assertively.
- The warning says to install COINCUBE only from coincube.io and not to open
  files or links sent to "fix" it.

| Failure | Fixture | Offered |
| --- | --- | --- |
| Signature | `verifyfail:signature` | Copy details, What this means. No retry; the next daily check fetches a fresh manifest. |
| Checksum, first time | `verifyfail:checksum` | Download again (once), Copy details, What this means. The new file is verified the same way. |
| Checksum, second time | `verifyfail:checksum-repeat` | Copy details, What this means. Download again is removed. |

"Copy details" gives the version, platform, which check failed, the manifest key
ID and the UTC time. It never includes file paths or wallet data.

## Platform guidance

| Situation | Fixture | What the person sees |
| --- | --- | --- |
| macOS, running from the mounted disk image | `readonly:mac-dmg` | "Move COINCUBE to Applications to update". Quit, drag it into Applications, open it from there. Link to coincube.io. |
| macOS, `/Applications/COINCUBE.app` not writable by this account | `readonly:mac-perm` | "COINCUBE can't replace itself on this Mac". Get the signed installer from coincube.io or ask the Mac's administrator. |
| Linux, installed by the system package manager | `readonly:linux-pkg` | "Update COINCUBE with your package manager". Update it there, or get the signed tarball from coincube.io. No command is shown. |
| Linux, installed by Nix | `readonly:linux-nix` | "Update COINCUBE with Nix". Update it with Nix, the same way it was installed, or get the signed tarball from coincube.io. No command is shown. |
| Windows, any install | `ready`, `restarting`, `rolledback` on Windows | Windows always updates through the signed installer. Before and during restart: "Windows will ask once for permission to run the COINCUBE installer." If the prompt was declined: "If you said No to the Windows permission prompt, try again and choose Yes." |

- A read-only or package-managed install is detected before any download.
  Nothing is downloaded in the app.
- The chip still says **Update available**. The panel explains instead of
  offering Download. **Not now** hides the chip until a newer version appears,
  because the person can't act inside COINCUBE.
- Windows has no read-only variant.
- **No package commands.** No variant names a package-manager command, and
  there is no command box or Copy button. The design pass drew a command box
  with a placeholder command in the Nix variant; this spec leaves it out
  because CDSK-70 rules out guessing at package commands and no Nix command
  or channel is confirmed. The Nix variant uses the same shape as the
  package-manager variant: a sentence and a link to coincube.io. A build
  ticket may add a command only after the open question below is answered.

## Proposed defaults

These come from the design pass and are proposals for review, not decisions.

| Default | Proposed value |
| --- | --- |
| Automatic checks | On for new installs |
| First background check | 60 seconds after startup |
| Later background checks | Once a day while COINCUBE is open |
| Manual check timeout | 20 seconds, then Offline: check failed |
| "Not now" | Hides the chip until the next launch or 24 hours, whichever comes first |
| "Not now" on a read-only or package-managed install | Hides the chip until a newer version appears |
| Updated toast | Shown once, on the first launch of the new version; hides after 10 seconds or on close |
| Checksum retry | One "Download again" per release |
| Interrupted download | Resumes by itself when the connection returns; quitting discards it |

## Open questions

For asynchronous review on the design PR.

1. **Tor and proxy routing.** Should update checks and downloads go through Tor
   or the configured proxy when the user has one on? The switch's description
   avoids promising either way.
2. **The automatic-check default.** This design turns automatic checks on for
   new installs and says what the server sees. Should the default be off, or
   asked once at first launch?
3. **Additional restart holds.** This design holds restart for PSBT signing,
   send or broadcast, and Recovery Kit changes. Should recovery-phrase display,
   descriptor export, Cube creation or restore, and Spark payments in flight
   hold it too?
4. **Install on quit.** Staged updates wait for the Restart button and never
   install on quit. Is that too strict for people who never click it?
5. **Critical updates.** Should the signed manifest be able to mark a release
   critical so the chip can't be dismissed? This design has no such flag.
6. **Skip this version.** Left out on purpose; only "Not now" exists. Add it?
7. **Package-manager commands.** Which commands or channels are supported for
   Nix and other Linux packages, and should the app ever show one? Until this
   is answered the design shows no command for any of them.
8. **Long-failing background checks.** A failed background check is silent.
   Should About or the chip say something after, say, 14 days without a
   successful check?
9. **Checking again after a security failure.** About shows no "Check for
   updates" button while an update is blocked. With automatic checks off there
   is then no way to look for a fixed release until the next launch. Add the
   button there? (Found while writing the mock's state machine.)

## What the mock adds to the design pass

The mock follows the design pass. These parts are new and should be reviewed
with it:

- No web fonts. The design pass loaded IBM Plex and Space Grotesk from Google
  Fonts; the mock must work offline, so it names the same families and falls
  back to system fonts.
- A **Window** control for the narrow-window layout the design pass described
  in words.
- A "Simulate" strip for events from outside the app, so each transition can be
  walked instead of jumped to.
- A "Simulated:" line under that strip for actions that leave the app. Release
  notes, "What's new", "What this means" and the coincube.io buttons open
  nothing in the mock; pressing one states which page the system browser would
  open. The "Go to …" button on a restart hold reports the same way.
- No command box in the Nix variant (see Platform guidance).
- A detail block in About for "Install didn't complete". The design pass drew
  only the status line and "Try again" there; the mock repeats the panel's
  explanation, Windows permission-prompt sentence and installer link so About
  covers everything the panel does.
- A `verifyfail:checksum-repeat` fixture for the second checksum failure, which
  the design pass described but did not draw. Its footer line ("It failed
  twice. Send the copied details to support. COINCUBE will check again
  tomorrow.") is new copy.
- The status line after a silent background failure ("COINCUBE is up to date.
  Checked 9 December 2026.") reuses the Up to date sentence with the older date.

## Out of scope

Installer behaviour, release tooling, the signing implementation, Rust changes
and live update-service integration belong to CDSK-71 to CDSK-74.
