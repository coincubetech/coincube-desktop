# Desktop auto-updater: placement and state behaviours (CDSK-70)

The design reference for the Desktop updater build tickets
([CDSK-71](https://linear.app/tirith-technology/issue/CDSK-71) to
[CDSK-74](https://linear.app/tirith-technology/issue/CDSK-74/implement-os-specific-atomic-update-apply-and-relaunch-macos-windows)).
It says where the update control lives, what it says in every state, and what
each action does. Robert owns design acceptance; the build tickets stay gated
on that review.

- Design pass: https://claude.ai/artifact/QkrVq4zJrMniQQmM92cvEc
- Builds on Unified Settings: [`docs/design/unified-settings/`](../unified-settings/README.md)
  (shared top bar, one Settings sheet, **This device** area, one frame for
  every area).
- [`mock.html`](mock.html): self-contained interactive mock. Open it in any
  browser from disk; it loads nothing from the network. It has the fixture
  state selector, a Launcher board, an open-Cube board, the Settings ›
  This device › About board, a desktop-width / narrow-window switch, a
  platform switch and a list of simulated actions with an event log.
- [`verify.js`](verify.js): offline check of this spec against the mock.

```sh
node docs/design/auto-updater/verify.js            # every check; exit 1 on failure
node docs/design/auto-updater/verify.js --matrix   # print the tables below from the fixtures
```

`verify.js` loads the mock's static fixtures (`#updater-fixtures`) and its
DOM-free model (`#updater-model`) into an empty `node:vm` context, then:
compares the state IDs and copy in the tables below with the fixtures; replays
each fixture's path and renders the Launcher, Cube and About surfaces; and
drives the check, remind-later, download/cancel, staging, restart-refusal and
failure/fallback scenarios. No browser, release server or device is involved.
When copy changes, edit the fixtures in `mock.html`, run `--matrix`, and paste
the output between the markers here.

Fixture data is synthetic: installed **1.0.0**, offered **1.1.0**, released
9 December 2026, 91.4 MB on macOS (84.7 MB Windows, 96.2 MB Linux).

## Decisions

1. **One update chip, only when there is something to do.** Up to date,
   checking (manual or background) and a failed check add nothing to the
   chrome. The chip is removed, not greyed.
2. **Same slot in the Launcher and inside every Cube.** The top bar is shared
   (Unified Settings), so the chip is drawn once. It never moves into the Cube
   sidebar, the Settings button or a toast.
3. **The chip opens a small non-modal panel**, built like the Connect panel.
   Every action in it also exists in About, so the panel is a shortcut, not
   the only route.
4. **Settings › This device › About owns the full story**: status, last
   check, the one main action and the automatic-check preference.
5. **Nothing installs without Restart to update.** Downloading takes one
   click; installing takes a second click on **Restart to update**. Quitting
   never installs a staged update.
6. **The wallet stays usable while downloading and verifying.** Cancel deletes
   the partial file without asking.
7. **Restart refuses during sensitive work.** PSBT signing, send/broadcast and
   Recovery Kit changes disable **Restart to update** (disabled, not hidden).
   The holds are checked again at the click and again at the moment of
   restart.
8. **A failed security check is final for that file.** Signature or SHA-256
   failure deletes the file and offers no install, continue or override path.
   A checksum mismatch may be downloaded again once; a signature failure may
   not.
9. **Read-only and package-managed installs get guidance, not a download.**
10. **Background checks are silent, and the toggle says what the server
    sees** (IP address and version).

## Chrome placement

The chip sits at the **left end of the top bar's right cluster**. The items to
its right never move, whether the chip is present or not:

```
Launcher:       [COINCUBE]  ……………………  [update chip] [Connect · Sign in] [Settings]
Inside a Cube:  [COINCUBE]  ……………………  [update chip] [eye] [Connect · account ▾] [Settings]
```

### Launcher

Top bar signed out of Connect (`Connect · Sign in`). The chip and its panel
are identical to the Cube's.

### Inside an open Cube

Top bar signed in (`eye`, `Connect · alex@example.test ▾`). The chip is the
same element in the same slot; opening a Cube, switching Cubes or returning to
the Launcher does not change its state or close an open panel's state.

### The chip

| Chip state | Look |
| --- | --- |
| Update available | Download icon in accent ink, default border |
| Updating 42% | Download icon, percentage in muted tabular figures in a fixed-width slot, 2px accent line along the bottom edge at the progress width |
| Verifying update | Spinner icon (still icon with reduced motion) |
| Restart to update | Selected style: accent border, warm fill, weight 600. The one moment the chrome asks for attention |
| Update paused | Pause icon in warn tone; keeps the progress line |
| Update blocked | Shield icon, security (bad) border and text |
| Update didn't install | Alert icon in warn tone |

The chip is a `button` with `aria-haspopup="dialog"`, `aria-expanded` and an
`aria-label` that names the version (for example "Update available: COINCUBE
1.1.0"); the same text is its tooltip.

### The panel

340px wide, 16px padding, radius 12, anchored under the chip and shifted left
to stay inside the window. Non-modal: Esc or a click outside closes it and
returns focus to the chip. It holds a title, a meta line, body copy, at most
one primary action plus secondary actions, and an optional footnote.

### Narrow windows

Below **960px** of window width the chip drops its words and keeps its icon,
tooltip and accessible name; progress keeps the 2px line. The panel stays
340px (capped at window width minus 24px) and shifts left. In the About sheet
the left menu collapses to icons (the accent dot stays on About) and each
row's control wraps under its text. The mock's **Narrow** switch renders the
boards at 720px.

## Settings › This device › About

Two rows are added to the About section of the This device area, **above
Build provenance**:

| Row | Content |
| --- | --- |
| COINCUBE Desktop version | Unchanged. Reads the new version after an update |
| **Software update** | Status line (icon, tone and text from the state matrix, always including the last-check time when idle), the state's one main action on the right, and a detail block under the row when the state has one (highlights, progress, guidance, hold or failure details) |
| **Automatically check for updates** | Switch. Description: "Asks the COINCUBE update server once a day while COINCUBE is open. The server sees this computer's IP address and the version it runs. Turn off to check only when you choose." |
| Build provenance | Unchanged |
| Component versions | Unchanged. Shows the new daemon and bridge numbers after the restart |
| Open-source licenses | Unchanged |

The **About** item in the This device left menu shows the accent dot while an
update is waiting (every state with `navDot` in the fixtures: available
through install-rolled-back, including remind-later and read-only-install).
The sheet is the same from the Launcher and from a Cube.

## State matrix

Stable state IDs are the contract between this spec, the mock and the build
tickets. "Top bar chip" is what both chrome contexts show (— means nothing);
"Panel title" is the chip panel's title, or the restart screen or toast title
where those replace it; "Primary action" is the one main action; "Result"
is what the action or the next event leads to.

<!-- state-matrix:start -->
| ID | Group | Top bar chip | Panel title | About status line | Primary action | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `up-to-date` | Nothing pending | — | — | COINCUBE is up to date. Checked today at 09:41. | Check for updates | Starts a manual check (checking-manual). |
| `checking-manual` | Nothing pending | — | — | Checking for updates… | — | Newer release: available (or read-only-install). Same version: up-to-date. Offline, or no answer in 20 seconds: check-offline. |
| `checking-background` | Nothing pending | — | — | Checking for updates… | — | Newer release: available. Same version: up-to-date. Failure, or no answer in 20 seconds: back to the previous state with no message; Last checked does not change. |
| `auto-check-off` | Nothing pending | — | — | Automatic checks are off. Last checked 2 December 2026. | Check for updates | Manual checks still work. No background check is ever started. |
| `available` | Update | Update available | COINCUBE 1.1.0 is available | COINCUBE 1.1.0 is available. You have 1.0.0. | Download update | Starts the download (downloading). Not now: remind-later. |
| `remind-later` | Update | — | — | COINCUBE 1.1.0 is available. You have 1.0.0. | Download update | Next launch or 24 hours later: available. Download update in About: downloading. |
| `downloading` | Update | Updating 42% | Downloading COINCUBE 1.1.0 | Downloading COINCUBE 1.1.0… | Cancel download | Complete: verifying. Cancel: deletes the partial file without asking, back to available. Connection lost: download-paused. Quit: partial file discarded. |
| `verifying` | Update | Verifying update | Checking the download | Verifying the download… | — | Pass: staged, announced “Update ready to install”. Fail: the file is deleted, then verify-failed. |
| `staged` | Restart | Restart to update | COINCUBE 1.1.0 is ready to install | COINCUBE 1.1.0 is downloaded and verified. | Restart to update | Checks restart holds at the click: none, restarting; any, restart-blocked. Quitting installs nothing; the chip is back on the next launch and the file is re-verified before install. |
| `restarting` | Restart | Restart to update | Restarting to update | COINCUBE 1.1.0 is downloaded and verified. | — | At the moment of restart the holds are checked again: a hold started since the click gives restart-blocked. After a relaunch or Try again the staged file is verified again first: a failure deletes it and gives verify-failed. Otherwise Cubes lock, the app quits and installs: success, updated; declined or failed, install-rolled-back. |
| `restart-blocked` | Restart | Restart to update | Finish signing first | Waiting for signing in “Family Vault” to finish. | Go to transaction / Go to Send / Go to Recovery Kit | When the last hold ends, Restart to update enables in place (staged) with “You can restart to update now.” No automatic restart. |
| `updated` | Restart | — | COINCUBE updated to 1.1.0 | Updated to 1.1.0 today at 10:16. COINCUBE is up to date. | Check for updates | The toast closes on its own after 10 seconds or on close, and shows on the first launch only. Next launch: up-to-date. |
| `check-offline` | Problems | — | — | Couldn’t reach the update server. Last checked 9 December 2026. | Try again | Starts a new manual check (checking-manual). No toast, no chip, no red. |
| `download-paused` | Problems | Update paused | Download stopped | Download stopped at 42%. Waiting for a connection. | Resume download | Resume or connection back: downloading from the same byte. Cancel: partial file deleted, available. A resumed file is verified exactly like a fresh one. |
| `verify-failed` | Problems | Update blocked | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | Download again (checksum, once) / none (signature) | No install, continue or override path. Checksum: one Download again, then none. Signature: no retry. The next daily check, or reopening COINCUBE, fetches a fresh manifest and replaces this state. |
| `read-only-install` | Problems | Update available | Move COINCUBE to Applications to update | COINCUBE 1.1.0 is available. Move COINCUBE to Applications to update. | Get 1.1.0 from coincube.io (macOS) / coincube.io downloads (package manager) / none (Nix) | No download is offered or started. Not now hides the chip until a newer version appears; About keeps the guidance. |
| `install-rolled-back` | Problems | Update didn’t install | 1.1.0 didn’t install | 1.1.0 didn’t install. You’re still on 1.0.0. | Try again | Back to staged using the file already downloaded, re-verified before install. |
<!-- state-matrix:end -->

### Variants

Three states change their copy by cause. The variant ID is
`<state>:<variant>`.

<!-- variant-matrix:start -->
| ID | Panel title | About status line | Primary action |
| --- | --- | --- | --- |
| `restart-blocked:psbt` | Finish signing first | Waiting for signing in “Family Vault” to finish. | Go to transaction |
| `restart-blocked:send` | Wait for the payment to send | Waiting for a payment from “Spending” to finish broadcasting. | Go to Send |
| `restart-blocked:kit` | Finish the Recovery Kit first | Waiting for your Recovery Kit change to finish. | Go to Recovery Kit |
| `verify-failed:signature` | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | — |
| `verify-failed:checksum` | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | Download again |
| `verify-failed:checksum-final` | This update failed a security check | Update 1.1.0 failed a security check and was deleted. | — |
| `read-only-install:mac-dmg` | Move COINCUBE to Applications to update | COINCUBE 1.1.0 is available. Move COINCUBE to Applications to update. | Get 1.1.0 from coincube.io |
| `read-only-install:mac-perm` | COINCUBE can’t replace itself on this Mac | COINCUBE 1.1.0 is available. COINCUBE can’t replace itself on this Mac. | Get 1.1.0 from coincube.io |
| `read-only-install:linux-nix` | Update COINCUBE with Nix | COINCUBE 1.1.0 is available. Update COINCUBE with Nix. | — |
| `read-only-install:linux-pkg` | Update COINCUBE with your package manager | COINCUBE 1.1.0 is available. Update COINCUBE with your package manager. | coincube.io downloads |
<!-- variant-matrix:end -->

Body copy, highlights, footnotes and secondary actions for every state and
variant are in the fixtures in `mock.html` and on its boards. Key body copy:

- **available**: three release highlights, a **Release notes** link (system
  browser), **Download update**, **Not now**. Footnote: "Nothing installs
  until you restart. Every download is checked against COINCUBE's release
  signing key first."
- **downloading**: "38.4 MB of 91.4 MB · About 1 minute left". "Keep using
  your wallet. Nothing is installed until you choose to restart." Footnote:
  "Cancelling deletes the part already downloaded."
- **staged**: "Downloaded and verified. Restarting takes about a minute: your
  Cubes lock, COINCUBE closes, installs 1.1.0 and opens again." **Later**
  closes the panel and keeps the chip. Footnote: "If you quit instead, the
  update waits. It only installs when you press Restart to update."
- **restarting**: window-wide scrim and one card: "Checked that nothing
  sensitive is running", "Locking your Cubes", "Closing and installing 1.1.0",
  "Opening COINCUBE 1.1.0". No cancel once Cubes start locking.
- **restart-blocked**: body per variant (for PSBT: "A transaction in "Family
  Vault" is being signed. Restarting now would cut off your signing device, so
  COINCUBE waits until signing is finished or cancelled."). Footnote: "Restart
  to update comes back by itself when this is done."
- **verify-failed**: the cause sentence, then "COINCUBE deleted it and
  installed nothing. Your Cubes, wallets and keys are not affected." Caution
  box: "Install COINCUBE only from coincube.io. Don't open files or links
  anyone sends you to "fix" this." Actions: **Download again** (checksum,
  once), **Copy details**, **What this means**. Copy details gives version,
  platform, which check failed, manifest key ID and UTC time; never file paths
  or wallet data.

## Events and transitions

The model in `mock.html` (`#updater-model`) is the reference state machine.
Events and the states they apply in:

| Event | From | To |
| --- | --- | --- |
| `checkNow` | up-to-date, auto-check-off, check-offline, updated, read-only-install, checking-background / available, remind-later | checking-manual / a check in place: the state, chip and reminder stay as they are |
| `tick` (time passes) | checking-manual ≥ 20 s / checking-background ≥ 20 s / an in-place check ≥ 20 s / remind-later ≥ 24 h / up-to-date, check-offline, verify-failed, read-only-install or updated with automatic checks on and the background check due / available or remind-later with automatic checks on and the background check due | check-offline, next background check a day later and none started in the same tick / the previous state, silently, next check a day later / the same state with the offer kept, next check a day later / available / checking-background / a background check in place |
| `serverReply` newer · same · offline | checking-*, or available / remind-later while an in-place check runs | available or read-only-install · up-to-date or auto-check-off · check-offline (manual) or the previous state, silently (background). From a pending offer: a newer release than the one offered replaces it and returns to available (a reminder for the older one ends); the same release keeps the state and reminder · the offer is withdrawn: up-to-date or auto-check-off · the offer stays (a manual check announces that the server couldn't be reached). "newer" is refused when the server's latest release is the installed version |
| `publishRelease` (simulated server side) | any | no state change; the next check offers that version, so a chip dismissed for an older version comes back |
| `setAutoCheck` | any | toggles up-to-date ↔ auto-check-off; cancels a running background check |
| `remindLater` (Not now) | available / read-only-install | remind-later / chip hidden until a newer version |
| `download` | available, remind-later (writable installs only) | downloading |
| `connectionLost`, `resume` | downloading, download-paused | download-paused, downloading (HTTP range from the same byte) |
| `cancel` | downloading, download-paused | available; partial file deleted, no confirm |
| `downloadComplete` | downloading | verifying |
| `verifyResult` pass · signature · checksum | verifying, or restarting while the staged file is re-checked | staged (or restart-blocked if a hold is running); during the restart re-check, holds checked again, then lock Cubes, quit and install · verify-failed, file deleted first, nothing installed |
| `downloadAgain` | verify-failed, checksum only, once | downloading |
| `startOp`, `endOp` (psbt, send, kit) | any | staged ↔ restart-blocked; ending the last hold re-enables Restart in place |
| `restart` (Restart to update) | staged | restarting, or restart-blocked if any hold is running at the click |
| `commitRestart` (moment of restart) | restarting | holds checked again: restart-blocked, or lock Cubes, quit and install; after a relaunch or Try again it first re-verifies the staged file and waits for `verifyResult` |
| `installResult` ok · failed · declined (Windows) | restarting | updated · install-rolled-back |
| `retryInstall` | install-rolled-back | staged; file re-verified before install |
| `launch` (quit and reopen) | any | downloads discarded; staged stays staged and is re-verified; remind-later returns to available; updated becomes up-to-date; verify-failed becomes up-to-date (or auto-check-off) with the failed file already gone. Never installs |

There is no event that installs a file which failed verification, skips
verification, or installs without `restart` then `commitRestart`, and a staged file that needs
re-verification installs only after `verifyResult` pass.
`verify.js` dispatches `installAnyway`, `skipVerification`, `forceInstall` and
`continueAnyway` and expects each to be refused as unknown.

## Restart holds

**Restart to update** is refused while any of these runs:

| Hold | ID | Copy owner |
| --- | --- | --- |
| A PSBT is being signed | `psbt` | `restart-blocked:psbt` |
| A payment is being sent or broadcast | `send` | `restart-blocked:send` |
| A Recovery Kit is being changed | `kit` | `restart-blocked:kit` |

The button stays visible and disabled (`aria-disabled`, described by the
footnote). One sentence says what is running and where; one button goes
there. The check runs three times: when the hold starts (the staged state
turns into restart-blocked at once), when **Restart to update** is pressed
(so a screen that has not refreshed cannot slip through), and at the moment
of restart before Cubes lock (so a hold started after the click still stops
it). When the last hold ends the button enables in place and a polite
announcement says "You can restart to update now." The app never restarts on
its own. Further holds are an open question.

## Verification failures

- Verification is the Ed25519 signature on the release manifest, then the
  SHA-256 of the downloaded file against the signed manifest. Signing and the
  verifier belong to CDSK-71.
- On failure the file is deleted **before** the warning shows, and the
  failure is announced assertively.
- No **Install anyway**, **Continue**, details-then-install, or setting to
  skip verification exists anywhere.
- Checksum mismatch: **Download again** once (a damaged download is
  plausible). A second mismatch is `verify-failed:checksum-final`, with no
  retry.
- Signature mismatch: no retry. The next daily check fetches a fresh manifest.
- The warning is not permanent. The daily background check also runs from
  `verify-failed` (24 hours after the failure) and its reply replaces the
  state; a silent failure of that check keeps the warning. Reopening COINCUBE
  clears it too, since the file is already gone. With automatic checks off the
  footnote says so instead of promising a check tomorrow.
- A staged file is checked again before install after a relaunch or **Try
  again**. If that re-check fails at restart the file is deleted, nothing
  installs and the state is `verify-failed`.

## Platform guidance

Detection runs before any download: a mounted volume, a write test on the
install directory, or a package-manager or Nix store path. When the install
can't be replaced in place the chip still says **Update available**; the panel
and About explain instead of offering a download.

- **macOS, running from the mounted DMG** (`read-only-install:mac-dmg`):
  "COINCUBE is running from its disk image, which can't be changed. Quit
  COINCUBE, drag it into Applications and open it from there. After that it
  can update itself." Link: **Get 1.1.0 from coincube.io**.
- **macOS, /Applications not writable** (`read-only-install:mac-perm`):
  "Your macOS account isn't allowed to change /Applications/COINCUBE.app. Get
  the signed 1.1.0 installer from coincube.io, or ask the Mac's administrator
  to update it."
- **Linux, package-managed** (`read-only-install:linux-nix`,
  `read-only-install:linux-pkg`): COINCUBE says which tool installed it and
  that the update has to come from there. **It does not show a package
  command**; which commands or channels are supported is an open question.
  The non-Nix case also links **coincube.io downloads** for the signed
  tarball.
- **Windows installer prompt**: Windows always updates through the signed
  installer, so it has no read-only case. Before restarting, the staged panel
  and About say "Windows will ask once for permission to run the COINCUBE
  installer." The restarting card's third step reads "Handing over to the
  Windows installer" and repeats the permission line. Declining the prompt
  leads to `install-rolled-back`, whose panel adds "If you said No to the
  Windows permission prompt, try again and choose Yes."
- **Not now** on a read-only install hides the chip until a newer version
  appears, because the person can't act inside COINCUBE. About keeps the
  guidance.

## Behaviour that applies everywhere

- **Screen readers**: a polite live region says "Update available", "Update
  ready to install" and "You can restart to update now". A security failure
  is announced assertively. Percentages are not announced; progress bars
  carry `aria-valuenow`.
- **Motion**: the only motion is the checking and verifying spinner; with
  reduced motion it is a still icon and the words carry the state.
- **Dismissing**: Not now hides the chip until the next launch or 24 hours,
  whichever comes first. About keeps showing the update.
- **Lockstep binaries**: coincube, coincube-spark-bridge and coincube-mcp
  update together. The update UI only names the app version; About ›
  Component versions shows the new numbers after the restart.
- **Links leave the app**: Release notes, What this means, What's new and
  coincube.io links open in the system browser with the external-link icon.
  The app never opens a downloaded installer from a link.
- **Updated toast**: "COINCUBE updated to 1.1.0" with a What's new link, in
  the usual toast spot, once, for 10 seconds or until closed.

## Proposed defaults

These come from the design pass and are proposals for review, not decisions.
They are the `defaults` in the mock's fixtures.

<!-- defaults:start -->
| Fixture key | Proposed value |
| --- | --- |
| `autoCheck` | `true` |
| `startupDelaySec` | `60` |
| `intervalHours` | `24` |
| `remindLaterHours` | `24` |
| `manualTimeoutSec` | `20` |
| `backgroundTimeoutSec` | `20` |
| `checksumRetries` | `1` |
| `narrowBelowPx` | `960` |
| `toastSeconds` | `10` |
<!-- defaults:end -->

Background schedule: one check 60 seconds after launch, then once every 24
hours while the app is open. A background check with no answer in 20 seconds
gives up silently, like any other background failure. A manual check that
times out counts as that round's check: About shows Try again and the next
background check moves a day out. The schedule keeps running in the
read-only or package-managed state (so a dismissed chip returns when a newer
release appears) and after a successful update (the new version checks 60
seconds after it opens, then daily). It also keeps running while an offer
waits in `available` or `remind-later`: that check runs in place, so the chip
and any reminder stay as they are, and a newer release replaces the older
offer (ending a reminder for it) without the person having to install the
older one first. Starting the download ends an in-place check. Remind later:
24 hours or the next launch.

## Open questions

For asynchronous review on the design PR.

1. **Tor and proxy routing.** Should update checks and downloads go through
   Tor or the configured proxy when the user has one on? The toggle copy
   avoids promising either.
2. **Automatic-check default.** On for new installs (proposed) or off, given
   that each check shows the server the IP address and version?
3. **Additional restart holds.** This design holds restart for PSBT signing,
   send/broadcast and Recovery Kit changes. Should recovery-phrase display,
   descriptor export, Cube creation or restore, and Spark payments in flight
   hold it too?
4. **Install on quit.** Staged updates never install on quit. Strict enough,
   or too strict for people who never press Restart?
5. **Critical updates.** Should the signed manifest be able to mark a release
   critical so the chip can't be dismissed? This design has no such flag.
6. **Skip this version.** Left out on purpose; only Not now exists.
7. **Package-manager commands.** Which commands or channels are supported for
   Nix and other Linux packages, if the guidance should name any?
8. **Long-failing background checks.** Should About or the chip say something
   after, for example, 14 days without a successful check?

## Out of scope

Installer behaviour, release tooling, manifest signing and the verifier
implementation, Rust changes and live update-server integration belong to the
build tickets CDSK-71 to CDSK-74.

## Differences from the design pass

- **No package command for Nix.** The design pass showed
  `nix profile upgrade coincube` and flagged it as a placeholder. The issue
  asks for platform guidance without speculating about package commands, so
  the Nix guidance has no command box and the question stays open (7).
- **Remind later has its own state ID** (`remind-later`) so the build tickets
  and `verify.js` can name it; the design pass showed it as a variant of
  Update available.
- **Second checksum failure** has its own copy (`verify-failed:checksum-final`)
  where the design pass only said "a second failure removes it".
- **Narrow About sheet**: the design pass specified the narrow chip only; this
  spec adds the collapsed left menu and wrapped row controls below 960px.
- **Self-contained mock**: the mock uses system fonts instead of loading
  IBM Plex and Space Grotesk, so it makes no network request.
