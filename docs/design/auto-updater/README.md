# Desktop auto-updater: placement and state behaviour

Design spec for [CDSK-70](https://linear.app/tirith-technology/issue/CDSK-70/design-the-desktop-auto-updater-placement-and-state-behaviors).
It records where the update control lives in COINCUBE Desktop and what it says
and does in every state, so the build tickets (CDSK-71 to CDSK-74) share one
reference. Those tickets stay gated until Robert accepts this design.

- Design pass this spec implements: https://claude.ai/artifact/QkrVq4zJrMniQQmM92cvEc
- Interactive mock: [`mock.html`](mock.html). Open the file in any browser. It
  makes no network requests.
- Terminal check: [`verify.js`](verify.js), with its last output in
  [`verify-output.txt`](verify-output.txt).
- Layout and tokens come from [Unified Settings](../unified-settings/README.md)
  (`feature/unified-settings`). The Settings sheet, its header, left menu and
  row style are that design's; this one adds two rows to About.

This is a design. Installer behaviour, release tooling, signing, Rust changes
and the live update service belong to the build tickets. Version numbers,
dates, sizes, names and the 42% progress figure are fixtures.

## Placement

The top bar is already shared between the Launcher and every Cube, so the
update control is drawn once, in one slot, and appears in both.

### Launcher / Home

`[update chip] [Connect] [Settings]`

The chip takes the left end of the top bar's right-hand cluster. Connect and
Settings never move when it appears or goes.

### Inside an open Cube

`[update chip] [eye] [Connect] [Settings]`

Same slot, same chip, same panel. The chip does not move into the Cube
sidebar, the Settings button or a toast.

### The chip and its panel

- The chip appears only while there is something to do. When COINCUBE is up
  to date, checking, or a background check has failed, the top bar shows
  nothing: no chip, no dot on Settings.
- Chip labels: "Update available", "Updating 42%" (with a 2px progress line
  along its bottom edge), "Verifying update", "Restart to update" (accent
  style), "Update paused" (warn), "Update blocked" (security) and
  "Update didn't install" (warn). The exact strings are in the state matrix.
- Pressing the chip opens a 340px panel under it, built like the Connect
  panel. It is not modal. Esc or a click outside closes it and returns focus
  to the chip.
- Every action in the panel also exists in Settings. The panel is a shortcut.

### Settings › This device › About

About gets two rows, above "Build provenance":

1. **Software update.** A status line with the last-check time, one main
   action, and a detail block under it when there is more to say.
2. **Automatically check for updates.** A switch. Its description reads:
   "Asks the COINCUBE update server once a day while COINCUBE is open. The
   server sees this computer's IP address and the version it runs. Turn off to
   check only when you choose."

The About item in the left menu shows an accent dot while an update is
waiting. About keeps showing a waiting update after "Not now" hides the chip.
The sheet is the same whether Settings was opened from the Launcher or from
a Cube.

### Narrow window

Below 960px of window width the chip drops its words and keeps its icon,
tooltip and accessible name (for example "Update available: COINCUBE 1.1.0").
Progress keeps the 2px line and drops the percentage. The panel stays 340px
wide and shifts left to stay inside the window. The Settings sheet follows
Unified Settings at every width; this design adds no narrow rule to it.

The mock's **Window width** control switches both chrome boards between the
two layouts.

## States

Each state has a stable identifier. The mock declares the same identifiers in
its fixtures block, and `verify.js` fails if the two lists differ.

<!-- state-ids:begin -->
| ID | Group | What it covers |
| --- | --- | --- |
| `idle` | Nothing pending | Idle, up to date |
| `manual` | Nothing pending | Manual check running |
| `background` | Nothing pending | Silent background check running |
| `autooff` | Nothing pending | Automatic checks switched off |
| `available` | Update | Update available with release highlights and notes; "Not now" (remind later) |
| `downloading` | Update | Downloading, with cancel |
| `verifying` | Update | Verifying signature and checksum |
| `ready` | Update | Staged, waiting for Restart to update |
| `restarting` | Restart | Restart in progress |
| `blocked` | Restart | Restart refused while a sensitive operation runs |
| `updated` | Restart | First launch on the new version |
| `offline` | Problems | Manual check could not reach the server; retry |
| `paused` | Problems | Download stopped by a dropped connection; resume |
| `verifyfail` | Problems | Signature or checksum failure |
| `readonly` | Problems | Read-only or package-managed install |
| `rolledback` | Problems | Install did not complete; old version kept |
<!-- state-ids:end -->

Four states have variants, written `state.variant`:

- `available`: `shown`, `dismissed` (after "Not now")
- `blocked`: `psbt`, `send`, `kit`
- `verifyfail`: `signature`, `checksum`
- `readonly`: `mac-dmg`, `mac-perm`, `linux-nix`, `linux-pkg`

## State matrix

One row per fixture. "—" means nothing is shown there. The primary action is
the one main action on the Software update row in About; when a chip panel is
open it offers the same action. "Result" starts with the state that follows
the primary action, or, where there is no action to take, the state that
follows by itself. `verify.js` compares every cell except the prose after the
first state id with what the mock renders.

<!-- state-matrix:begin -->
| ID | State | Top bar chip | Panel title | Settings status line | Primary action | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `idle` | Up to date | — | — | COINCUBE is up to date. Checked today at 09:41. | Check for updates | `manual`: the status line shows a spinner and the button reads “Checking…”. |
| `manual` | Checking, by hand | — | — | Checking for updates… | Checking… (disabled) | `available` when a newer signed release is found (the chip appears, polite “Update available”); `idle` when there is none; `offline` when the server can’t be reached within 20 seconds. |
| `background` | Checking, automatically | — | — | Checking for updates… | Checking… (disabled) | `available` when a release is found (the chip appears, its panel stays closed); `idle` (or `updated` if started from `updated`) when there is none; on failure, returns quietly to the prior status (`idle`, `offline`, or `updated`). |
| `autooff` | Automatic checks off | — | — | Automatic checks are off. Last checked 2 December 2026. | Check for updates | `manual`: one check on request. With nothing newer it returns to `autooff`. |
| `available.shown` | Update available | Update available | COINCUBE 1.1.0 is available | COINCUBE 1.1.0 is available. You have 1.0.0. | Download update | `downloading`: the download starts in the background. “Not now” gives `available.dismissed`. |
| `available.dismissed` | Update available | — | — | COINCUBE 1.1.0 is available. You have 1.0.0. | Download update | `downloading`: the chip comes back with progress. Left alone, the chip returns on the next launch, after 24 hours, or when the daily check finds a newer version. |
| `downloading` | Downloading | Updating 42% | Downloading COINCUBE 1.1.0 | Downloading COINCUBE 1.1.0… | Cancel download | `available`: the partial file is deleted at once, with no confirmation. Left alone: `verifying` when the download finishes, `paused` if the connection drops. |
| `verifying` | Verifying | Verifying update | Checking the download | Verifying the download… | None | `ready` when the signature and checksum pass; `verifyfail` when either fails. |
| `ready` | Ready to restart | Restart to update | COINCUBE 1.1.0 is ready to install | COINCUBE 1.1.0 is downloaded and verified. | Restart to update | `restarting` when nothing sensitive is running and the staged file verifies again; `blocked` when something is running, checked at the moment of the click; `verifyfail` when the staged file fails, and it is deleted. |
| `restarting` | Restarting | — | Restarting to update | — | None | `updated` on the next launch; `rolledback` if the install does not complete. |
| `blocked.psbt` | Restart refused | Restart to update | Finish signing first | Waiting for signing in “Family Vault” to finish. | Restart to update (disabled) | `ready` when the operation finishes or is cancelled: the button enables in place and nothing restarts by itself. Pressing it before then does nothing. |
| `blocked.send` | Restart refused | Restart to update | Wait for the payment to send | Waiting for a payment from “Spending” to finish broadcasting. | Restart to update (disabled) | `ready` when the operation finishes or is cancelled: the button enables in place and nothing restarts by itself. Pressing it before then does nothing. |
| `blocked.kit` | Restart refused | Restart to update | Finish the Recovery Kit first | Waiting for your Recovery Kit change to finish. | Restart to update (disabled) | `ready` when the operation finishes or is cancelled: the button enables in place and nothing restarts by itself. Pressing it before then does nothing. |
| `updated` | Updated | — | COINCUBE updated to 1.1.0 | Updated to 1.1.0 today at 10:16. COINCUBE is up to date. | Check for updates | `manual`: checks again. The toast closes. |
| `offline` | Offline: check failed | — | — | Couldn’t reach the update server. Last checked 9 December 2026. | Try again | `manual`: checks again. |
| `paused` | Offline: download stopped | Update paused | Download stopped | Download stopped at 42%. Waiting for a connection. | Resume download | `downloading`: carries on from the part already downloaded. It also resumes by itself when the connection returns. “Cancel download” gives `available`. |
| `verifyfail.signature` | Security check failed | Update blocked | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | None | `verifyfail`: there is no retry and nothing to install. The next daily check fetches a fresh manifest: `available` if it offers a release, which must be downloaded and verified from the start; `idle` if it offers none. |
| `verifyfail.checksum` | Security check failed | Update blocked | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | Download again | `downloading`: one new download, verified the same way. A second failure returns to `verifyfail` without the button; from there the next daily check fetches a fresh manifest, as after a signature failure. |
| `readonly.mac-dmg` | Can’t update in place | Update available | Move COINCUBE to Applications to update | COINCUBE 1.1.0 is available. Move COINCUBE to Applications to update. | Get 1.1.0 from coincube.io (opens browser) | `readonly`: the system browser opens the coincube.io downloads page. COINCUBE downloads nothing itself. |
| `readonly.mac-perm` | Can’t update in place | Update available | COINCUBE can’t replace itself on this Mac | COINCUBE 1.1.0 is available. COINCUBE can’t replace itself on this Mac. | Get 1.1.0 from coincube.io (opens browser) | `readonly`: the system browser opens the coincube.io downloads page. COINCUBE downloads nothing itself. |
| `readonly.linux-nix` | Can’t update in place | Update available | Update COINCUBE with Nix | COINCUBE 1.1.0 is available. Update COINCUBE with Nix. | None | `readonly`: there is nothing to do inside COINCUBE. The person updates it with Nix; the panel names no command. |
| `readonly.linux-pkg` | Can’t update in place | Update available | Update COINCUBE with your package manager | COINCUBE 1.1.0 is available. Update COINCUBE with your package manager. | coincube.io downloads (opens browser) | `readonly`: the system browser opens the coincube.io downloads page. COINCUBE downloads nothing itself. |
| `rolledback` | Install didn’t complete | Update didn’t install | 1.1.0 didn’t install | 1.1.0 didn’t install. You’re still on 1.0.0. | Try again | `ready` when the staged file verifies again; it then waits for Restart to update. `verifyfail` when it fails: the file is deleted and nothing can be installed. |
<!-- state-matrix:end -->

## Body copy and actions

The text under each panel title and under the About status line, and every
action offered. Quoted lines are checked against the mock. Download sizes and
the time left are fixtures and are not listed.

<!-- state-copy:begin -->
#### `idle`

Top bar: nothing.

About, under the status line: nothing.

About actions: Check for updates

#### `manual`

Top bar: nothing.

About, under the status line: nothing.

About actions: Checking… (disabled)

#### `background`

Top bar: nothing.

About, under the status line: nothing.

About actions: Checking… (disabled)

#### `autooff`

Top bar: nothing.

About, under the status line: nothing.

About actions: Check for updates

#### `available.shown`

Panel:

> You have 1.0.0 · Released 9 December 2026 · 91.4 MB
>
> Vault sync is faster on wallets with many addresses
>
> Connect live updates reconnect after the computer wakes
>
> Fixes a crash when exporting a descriptor with a long label
>
> Nothing installs until you restart. Every download is checked against COINCUBE’s release signing key first.

Panel actions: Release notes (opens browser) · Download update · Not now

About, under the status line:

> What’s in 1.1.0
>
> Vault sync is faster on wallets with many addresses
>
> Connect live updates reconnect after the computer wakes
>
> Fixes a crash when exporting a descriptor with a long label

About actions: Download update · Release notes (opens browser)

#### `available.dismissed`

Top bar: nothing.

About, under the status line:

> What’s in 1.1.0
>
> Vault sync is faster on wallets with many addresses
>
> Connect live updates reconnect after the computer wakes
>
> Fixes a crash when exporting a descriptor with a long label

About actions: Download update · Release notes (opens browser)

#### `downloading`

Panel:

> Keep using your wallet. Nothing is installed until you choose to restart.
>
> Cancelling deletes the part already downloaded.

Panel actions: Cancel download

About, under the status line:

> Keep using your wallet. Nothing is installed until you choose to restart.

About actions: Cancel download

#### `verifying`

Panel:

> COINCUBE is confirming the signature and checksum before it can install 1.1.0. This takes a few seconds.

Panel actions: none

About, under the status line: nothing.

About actions: none

#### `ready`

Panel:

> Downloaded and verified. Restarting takes about a minute: your Cubes lock, COINCUBE closes, installs 1.1.0 and opens again.
>
> If you quit instead, the update waits. It only installs when you press Restart to update.

Panel actions: Restart to update · Later

About, under the status line:

> Restarting takes about a minute: your Cubes lock, COINCUBE closes, installs 1.1.0 and opens again. You’ll unlock your Cubes as usual.

About actions: Restart to update

#### `restarting`

Window-wide screen, titled “Restarting to update”:

> COINCUBE will open again on 1.1.0 in about a minute.
>
> Checked that nothing sensitive is running
>
> Locking your Cubes
>
> Closing and installing 1.1.0
>
> Opening COINCUBE 1.1.0

#### `blocked.psbt`

Panel:

> A transaction in “Family Vault” is being signed. Restarting now would cut off your signing device, so COINCUBE waits until signing is finished or cancelled.
>
> Restart to update comes back by itself when this is done.

Panel actions: Restart to update (disabled) · Go to transaction

About, under the status line:

> Finish signing first
>
> A transaction in “Family Vault” is being signed. Restarting now would cut off your signing device, so COINCUBE waits until signing is finished or cancelled.

About actions: Restart to update (disabled) · Go to transaction

#### `blocked.send`

Panel:

> A payment from “Spending” is being broadcast. COINCUBE can restart as soon as the network has it.
>
> Restart to update comes back by itself when this is done.

Panel actions: Restart to update (disabled) · Go to Send

About, under the status line:

> Wait for the payment to send
>
> A payment from “Spending” is being broadcast. COINCUBE can restart as soon as the network has it.

About actions: Restart to update (disabled) · Go to Send

#### `blocked.kit`

Panel:

> Your Passkey Recovery Kit is being changed. Restarting now could leave it half-saved, so COINCUBE waits until the change is finished or cancelled.
>
> Restart to update comes back by itself when this is done.

Panel actions: Restart to update (disabled) · Go to Recovery Kit

About, under the status line:

> Finish the Recovery Kit first
>
> Your Passkey Recovery Kit is being changed. Restarting now could leave it half-saved, so COINCUBE waits until the change is finished or cancelled.

About actions: Restart to update (disabled) · Go to Recovery Kit

#### `updated`

Top bar: nothing. Toast: “COINCUBE updated to 1.1.0” with “What’s new” (opens browser) and a close button.

About, under the status line: nothing.

About actions: Check for updates

#### `offline`

Top bar: nothing.

About, under the status line:

> Check that this computer is online, then try again. If you use a VPN or proxy, check that it’s connected.

About actions: Try again

#### `paused`

Panel:

> The connection dropped. COINCUBE will carry on by itself when it’s back, or you can resume now.

Panel actions: Resume download · Cancel download

About, under the status line:

> 38.4 MB of 91.4 MB downloaded. COINCUBE will carry on by itself when the connection is back.

About actions: Resume download · Cancel download

#### `verifyfail.signature`

Panel:

> The update’s signature doesn’t match COINCUBE’s release key. COINCUBE deleted it and installed nothing. Your Cubes, wallets and keys are not affected.
>
> Install COINCUBE only from coincube.io. Don’t open files or links anyone sends you to “fix” this.
>
> COINCUBE will check again tomorrow.

Panel actions: Copy details · What this means (opens browser)

About, under the status line:

> Nothing was installed
>
> The update’s signature doesn’t match COINCUBE’s release key. Your Cubes, wallets and keys are not affected. Install COINCUBE only from coincube.io.

About actions: Copy details · What this means (opens browser)

#### `verifyfail.checksum`

Panel:

> The downloaded file doesn’t match the checksum in COINCUBE’s signed release list, so it may be damaged or altered. COINCUBE deleted it and installed nothing. Your Cubes, wallets and keys are not affected.
>
> Install COINCUBE only from coincube.io. Don’t open files or links anyone sends you to “fix” this.
>
> If it fails again, stop and send the copied details to support.

Panel actions: Download again · Copy details · What this means (opens browser)

About, under the status line:

> Nothing was installed
>
> The downloaded file doesn’t match the checksum in COINCUBE’s signed release list. Your Cubes, wallets and keys are not affected. Install COINCUBE only from coincube.io.

About actions: Download again · Copy details · What this means (opens browser)

#### `readonly.mac-dmg`

Panel:

> COINCUBE 1.1.0 is available. You have 1.0.0.
>
> COINCUBE is running from its disk image, which can’t be changed. Quit COINCUBE, drag it into Applications and open it from there. After that it can update itself.

Panel actions: Get 1.1.0 from coincube.io (opens browser) · Release notes (opens browser) · Not now

About, under the status line:

> COINCUBE is running from its disk image, which can’t be changed. Quit COINCUBE, drag it into Applications and open it from there. After that it can update itself.

About actions: Get 1.1.0 from coincube.io (opens browser) · Release notes (opens browser)

#### `readonly.mac-perm`

Panel:

> COINCUBE 1.1.0 is available. You have 1.0.0.
>
> Your macOS account isn’t allowed to change /Applications/COINCUBE.app. Get the signed 1.1.0 installer from coincube.io, or ask the Mac’s administrator to update it.

Panel actions: Get 1.1.0 from coincube.io (opens browser) · Release notes (opens browser) · Not now

About, under the status line:

> Your macOS account isn’t allowed to change /Applications/COINCUBE.app. Get the signed 1.1.0 installer from coincube.io, or ask the Mac’s administrator to update it.

About actions: Get 1.1.0 from coincube.io (opens browser) · Release notes (opens browser)

#### `readonly.linux-nix`

Panel:

> COINCUBE 1.1.0 is available. You have 1.0.0.
>
> Nix installed COINCUBE, and COINCUBE can’t change its own files. Update it with Nix to get 1.1.0.

Panel actions: Release notes (opens browser) · Not now

About, under the status line:

> Nix installed COINCUBE, and COINCUBE can’t change its own files. Update it with Nix to get 1.1.0.

About actions: Release notes (opens browser)

#### `readonly.linux-pkg`

Panel:

> COINCUBE 1.1.0 is available. You have 1.0.0.
>
> Your system’s package manager installed COINCUBE, and COINCUBE can’t change its own files. Update it there to get 1.1.0, or get the signed tarball from coincube.io.

Panel actions: coincube.io downloads (opens browser) · Release notes (opens browser) · Not now

About, under the status line:

> Your system’s package manager installed COINCUBE, and COINCUBE can’t change its own files. Update it there to get 1.1.0, or get the signed tarball from coincube.io.

About actions: coincube.io downloads (opens browser) · Release notes (opens browser)

#### `rolledback`

Panel:

> Something stopped the install, so COINCUBE kept 1.0.0. Nothing in your Cubes changed.

Panel actions: Try again · Get the installer from coincube.io (opens browser)

About, under the status line: nothing.

About actions: Try again
<!-- state-copy:end -->

## Rules

### Nothing installs without Restart to update

- Downloading needs a click. Installing needs a second click, on
  **Restart to update**. No other path installs.
- Quitting does not install a staged update. It waits, and the chip is back on
  the next launch. The staged file is verified again before it is installed:
  at **Restart to update**, and at **Try again** after an install that did
  not complete. A staged file that fails is treated like a failed download
  (see Verification failures).
- "Later" on the ready panel closes the panel. The chip stays.
- There is no automatic restart, including when a blocked restart becomes
  possible again.

### Downloading

- The wallet stays fully usable while a download or verification runs.
- **Cancel download** acts at once, without a confirmation, and deletes the
  partial file. The state returns to `available`.
- If the connection drops, the partial file is kept (`paused`). The download
  resumes by itself when the connection returns, or on **Resume download**.
  A resumed file is verified exactly like a fresh one.
- Quitting during a download discards it. The next launch starts from
  `available`.

### Restart holds

Restart is refused while any of these is running:

| Operation | Variant | Button that goes to it |
| --- | --- | --- |
| A PSBT is being signed | `blocked.psbt` | Go to transaction |
| A payment is being sent or broadcast | `blocked.send` | Go to Send |
| A Recovery Kit is being changed | `blocked.kit` | Go to Recovery Kit |

- **Restart to update** is disabled, never hidden. One sentence says what is
  running and where, and one button goes there.
- The check runs again at the moment the button is pressed. An operation that
  started after the button was drawn still stops the restart, and the person
  sees the `blocked` state for that operation.
- When the operation finishes or is cancelled, the button enables in place and
  a polite announcement says "You can restart to update now."
- **Try again** after a failed install goes through the same check.

### Verification failures

- A signature or checksum (SHA-256) failure deletes the file before
  anything is shown. Nothing is installed. The UI treats signature
  verification as algorithm-agnostic; the manifest signature scheme is owned
  by CDSK-71 and CDSK-73 (see the open question below).
- The same rule covers a staged file. It is verified again at **Restart to
  update** and at **Try again** after an install that did not complete. If it
  fails either check, it is deleted, the state becomes `verifyfail`, and
  nothing restarts or installs. **Try again** never returns to `ready`
  without that verification passing. The retry rules below apply as for a
  download: one **Download again** after a checksum failure, none after a
  signature failure.
- There is no bypass: no "Install anyway", no "Continue", no details screen
  that leads to an install, and no setting that skips verification.
- A checksum failure allows **Download again** once, because a damaged
  download is plausible. A second failure removes the button. Cancelling or
  quitting during **Download again** discards the partial file and returns to
  `available`, so a later fresh download still gets its own **Download again**.
- A signature failure allows no retry.
- When no retry is left (a signature failure, or a second checksum failure),
  the panel says "COINCUBE will check again tomorrow." The next background
  check, daily or the one after startup, fetches a fresh manifest. The
  warning stays in the chip and in About while that check runs, and stays if
  the check cannot reach the server.
- If the fresh manifest offers a release, the state becomes `available` (or
  `readonly` on an install that cannot replace itself) with nothing on disk.
  The rejected file is never brought back. A new download goes through the
  same signature and checksum verification, and a download that fails again
  returns to `verifyfail`. A checksum failure on that new download gets its
  one **Download again**. If the fresh manifest offers nothing newer, the
  warning clears to `idle`.
- With automatic checks off there is no daily check, so the panel says
  "Automatic checks are off, so COINCUBE won’t check again by itself." and
  the panel and About offer **Check for updates** once no retry is left. It
  runs in place: the button reads "Checking…", the warning stays, and the
  result follows the same rules. While **Download again** is offered, it is
  the only action.
- The warning says to install COINCUBE only from coincube.io and not to open
  files or links sent to "fix" it. It is announced assertively.
- **Copy details** gives the version, platform, which check failed, the
  manifest key ID and the UTC time. It never includes file paths or wallet
  data.

### Checks

- A manual check shows its progress and result in About, where the button was
  pressed. It gives up after 20 seconds and shows `offline` with "Try again".
- A background check draws nothing while it runs. If it finds a release, the
  chip appears with its panel closed. If it fails, nothing is shown: an
  existing `offline` or `updated` status (and any visible Updated toast) stays
  in place, and from `idle` only the last-check date in About tells.
- With automatic checks off, COINCUBE never contacts the update server on its
  own. Manual checks still work.
- A check never downloads anything.
- The daily check keeps running while an update is on offer and nothing is
  downloaded (`available` and `readonly`). It is silent. If it finds the same
  version, nothing changes. If it finds a newer version, that version
  replaces the offer in the chip, the panel and About, with a polite "Update
  available" and the panel closed.
- The mock starts no background check while an update is downloading, staged
  or installing. What a newer release should do then is an open question.

### Remind later

- "Not now" hides the chip until the next launch or 24 hours, whichever comes
  first. When the 24 hours pass, the chip returns with its panel closed and a
  polite "Update available".
- A newer version found by the daily check also brings the chip back, for
  that version. The same version leaves the chip hidden.
- For a read-only or package-managed install "Not now" hides the chip until a
  newer version appears, because the person cannot act inside COINCUBE. A
  relaunch, 24 hours, or a daily check that finds the same version leaves it
  hidden. When a newer version appears the chip returns for it, and it can be
  dismissed in turn.
- About keeps showing the update, its dot and its action either way.
- There is no "Skip this version".

## Platform guidance

<!-- platform-guidance:begin -->
COINCUBE works out whether it can replace itself before it downloads anything:
it looks for a mounted volume, tests whether the install directory is
writable, and looks for a package-manager or Nix store path. When it cannot
replace itself, the chip still says "Update available", and the panel gives
guidance instead of a download.

| Situation | Variant | What the panel says to do |
| --- | --- | --- |
| macOS, running from a mounted disk image (DMG) | `readonly.mac-dmg` | Quit, drag COINCUBE into Applications and open it from there. After that it can update itself. |
| macOS, `/Applications/COINCUBE.app` not writable by this account | `readonly.mac-perm` | Get the signed installer from coincube.io, or ask the Mac's administrator to update it. |
| Linux, installed by Nix | `readonly.linux-nix` | Update it with Nix. |
| Linux, installed by the system's package manager | `readonly.linux-pkg` | Update it with the package manager, or get the signed tarball from coincube.io. |
| Windows | none | Does not occur. Windows always updates through the signed installer. |

Package commands. Neither Linux variant names a command, and neither has a
command box or a Copy button. The panel says which tool installed COINCUBE
and that the person updates it there. Nobody has confirmed which Nix command
or channel, or which other Linux packages, COINCUBE supports, so the design
does not guess; see the open question below.

Windows installer prompt. On Windows the install is handed to the signed
installer, and Windows asks once for permission to run it. The copy says so
before the click ("Windows will ask once for permission to run the COINCUBE
installer." on the ready panel, and a shorter form in About) and again on the
restarting screen. If the person answers No, COINCUBE reopens on the old
version in `rolledback`, which adds: "If you said No to the Windows permission
prompt, try again and choose Yes."

After a restart, macOS and Linux keep the old app until the new one has
launched, and the Windows installer rolls back on failure. In each case a
failed install leaves the person on the old version with their Cubes
unchanged (`rolledback`). How each platform does this is for CDSK-74.
<!-- platform-guidance:end -->

## Behaviour that applies everywhere

- **Screen readers.** The chip is a button with `aria-haspopup="dialog"` and
  `aria-expanded`. A polite live region says "Update available", "Update ready
  to install" (or "Update staged." followed by the waiting status if
  verification finishes while a sensitive operation is running), "Download
  stopped" and "You can restart to update now." A security failure is announced
  assertively. Percentages are not announced; the progress bar carries
  `aria-valuenow`.
- **Motion.** The only motion is the checking and verifying spinner. With
  reduced motion it is a still icon and the words carry the state.
- **Tone.** Offline and paused states are not red: being offline is normal for
  some wallets, and nothing is wrong with the update. A failed install is
  warn, not red, because the wallet is exactly as it was. Only a failed
  security check uses the security colour.
- **Lockstep binaries.** `coincube`, `coincube-spark-bridge` and
  `coincube-mcp` update together. About › Component versions shows the new
  numbers after the restart. The update UI only ever names the app version.
- **Links leave the app.** Release notes, "What this means" and coincube.io
  links open in the system browser and show the external-link icon. The app
  never opens a downloaded installer from a link.
- **Updated toast.** On the first launch of the new version one toast says
  "COINCUBE updated to 1.1.0" with a "What's new" link. It hides after 10
  seconds or on close and does not show again.

## Proposed defaults

These numbers come from the design pass. They are proposals for review, not
settled values.

| Default | Proposal |
| --- | --- |
| Automatic checks | On for new installs |
| First background check | 60 seconds after startup |
| Repeat background check | Once a day while COINCUBE is open |
| Manual check timeout | 20 seconds, then `offline` |
| "Not now" | Chip hidden until the next launch or 24 hours, whichever comes first, or until a newer version appears |
| "Not now" on a read-only install | Chip hidden until a newer version appears |
| Staged file | Verified again at Restart to update and at Try again; a failure deletes it |
| Checksum failure | One "Download again" |
| Signature failure | No retry |
| No retry left | A fresh manifest at the next background check; with automatic checks off, "Check for updates" instead |
| Updated toast | 10 seconds, first launch only |
| Chip collapses to an icon | Below 960px of window width |

## Open questions

For Robert, in the PR review.

<!-- open-questions:begin -->
1. **Tor and proxy routing.** Should update checks and downloads go through
   Tor or the configured proxy when the user has one on? The toggle copy
   avoids promising either. The offline help text mentions a VPN or proxy only
   as something to check.
2. **Automatic-check default.** The proposal is on for new installs, with the
   description naming what the server sees. Should it be off by default, or
   asked once at first launch?
3. **Additional restart holds.** Restart is refused during PSBT signing, send
   or broadcast, and Recovery Kit changes. Should recovery-phrase display,
   descriptor export, Cube creation or restore, and Spark payments in flight
   hold it too?
4. **Install on quit.** A staged update waits for Restart to update and never
   installs on quit. Is that too strict for people who never press it?
5. **Critical updates.** Should the signed manifest be able to mark a release
   critical so the chip cannot be dismissed? This design has no such flag.
6. **Skip this version.** Left out on purpose; only "Not now". Add it?
7. **Package-manager commands.** Which Nix command or channel, and which
   other Linux packages, are supported? Until this is answered the design
   names no command. Should a confirmed command be shown with a Copy button,
   as the design pass drew for Nix?
8. **Long-failing background checks.** A failed background check is silent.
   Should About or the chip say something after, say, 14 days without a
   successful check?
9. **A newer release during a download or with one staged.** The daily check
   replaces an offer that has not been downloaded. Should it also run while
   an update is downloading or staged, and if it finds a newer release,
   should that replace the file already on disk?
10. **Manifest signing scheme.** This UI spec treats signature verification as
    algorithm-agnostic ("COINCUBE's release signing key"). Today
    [`docs/security/VERIFY.md`](../../security/VERIFY.md) verifies
    `SHA256SUMS-*.txt.asc` with the RSA-4096 OpenPGP release key
    (`B847C6267DD910B90B0DBDB448A152377E8FB081`), while CDSK-71 and CDSK-73
    propose a separate detached Ed25519 signature over `latest.json`.
    Confirming the signing scheme and key custody belongs to CDSK-71, CDSK-73
    and specialist cryptography review.
<!-- open-questions:end -->

## Verification

Everything here is checked from the terminal. No browser, release server,
device or npm package is needed.

```sh
node docs/design/auto-updater/verify.js
```

The script reads this file and `mock.html`, runs the mock's own model and
fixtures in a Node VM, and checks that:

- the state ids here match the fixtures the mock declares;
- every matrix row matches the mock: chip, panel title, status line, primary
  action and the state that follows;
- the quoted body copy is on the boards;
- the mock has the state selector, both chrome contexts and the About
  surface, with the chip in the same slot in both contexts;
- simulated manual and background checks, "Not now" and what ends it (the
  next launch, 24 hours, a newer version), download and cancel, offline
  retry, verification, staging, restart, restart refusal (including the
  check at action time), both verification failures on a download and on a
  staged file, the fresh check that follows them and every read-only variant
  behave as written above;
- no fixture, board or line of this file names a package command;
- the page's click, key and control handlers reach that model and repaint
  every board, using stand-in DOM objects.

It does not draw anything, so it cannot check spacing, colour or how the page
looks. Open `mock.html` to review those.

Its output is committed as [`verify-output.txt`](verify-output.txt). The
script compares that file with each run and fails if they differ. After an
intended change, refresh it:

```sh
node docs/design/auto-updater/verify.js --update-output
```

### Using the mock

- **State selector** (left rail, or a select on a narrow page): jumps to any
  fixture state. The three boards change together.
- **Window width, Platform, Theme** (top right): desktop or narrow chrome;
  macOS, Windows or Linux copy; light or dark.
- **Buttons on the boards** work: Check for updates, Download update, Not
  now, Cancel download, Restart to update and the rest move between states.
- **Simulation strip** (dashed box, mock only): sets what the next step will
  find, such as no network, a failing signature, a running PSBT signing or a
  read-only install. "Next event" plays the next thing that would happen by
  itself (a check answers, a download finishes, verification completes, the
  app reopens, the Updated toast hides after 10 seconds). "Background check"
  and "Quit and reopen" do what they say.
  After a failed security check, "Background check" then "Next event" plays
  the next daily check and its fresh manifest.
  After "Not now", "Next event" plays the 24 hours passing, and "Background
  check" then "Next event" plays the daily check. Set "A check finds" to "A
  release after that one" first to have it find 1.2.0, a version newer than
  the 1.1.0 on offer.
  With a staged update (Ready to restart, or Install didn't complete), set
  "Verification" to a failure before pressing Restart to update or Try again
  to see the staged file rejected.
  The strip shows the last event in words.

### Differences from the design pass page

- Fonts are not loaded from the network. The mock uses IBM Plex if it is
  installed and the system font otherwise.
- The page adds the Window width control and the simulation strip, and its
  buttons drive a small state model instead of jumping between pictures.
- "Not now" also hides the chip in the read-only state, as the design pass's
  notes say it should.
- A newer version found by the daily check brings a dismissed chip back on a
  writable install too. The design pass says this only for package-managed
  installs; without it the chip and About would name different versions.
- The mock has a second synthetic release, 1.2.0, so that "a newer version
  appears" can be played. The design pass page has 1.1.0 only.
- "Try again" after a failed install can end in the security warning. The
  design pass notes say the file is "re-verified first" and draw only the
  passing result.
- The Nix variant has no command box and no Copy button. The design pass
  drew a command there and called it a placeholder; the issue asks for no
  speculative package commands, so the variant gives guidance only.
- After a failed security check with automatic checks off, the footer says
  so instead of "COINCUBE will check again tomorrow.", and "Check for
  updates" is offered. The design pass did not draw that combination.
- The decisions and open questions live in this file instead of at the foot
  of the page.
