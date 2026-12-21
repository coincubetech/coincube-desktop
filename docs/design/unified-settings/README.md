# Unified Settings (Coin Cube Desktop)

Approved design for moving every desktop setting into one Settings sheet.
Robert approved this design and its plan together on 2026-12-10.

- Clickable design: https://claude.ai/artifact/4AEanyXa387MFpRPqsnShn#play-U-Cube
  (first page of the canvas, "Unified Settings · for review").
- Plan: https://claude.ai/artifact/GeACvQVvtKThWtYJuriKKi
- Branch: `feature/unified-settings`. Every piece's PR targets this branch.
  Robert merges it into `master`.

`canvas/` holds the board sources from the design canvas (`*.dc.html`). They
run inside the Claude Design canvas, not in a browser on their own. Read them
for layout, copy and behaviour; open the link above to click through.

## Boards

| Board | What it shows |
| --- | --- |
| `U-Cube` | Settings inside a Cube, on Cube › Display & appearance |
| `U-Spark` | Same sheet on Spark |
| `U-Vault` | Same sheet on Vault |
| `U-Connect` / `U-Connect-InCube` | Connect area, from the launcher / inside a Cube |
| `U-Connect-SignedOut` | Connect area when signed out (sign-in prompt) |
| `U-Device` / `U-Device-InCube` | This device area, from the launcher / inside a Cube |
| `P-Overview` | The Cube overview drawn behind the sheet; also shows the top bar |

## What the design fixes

- One **Settings** button (gear and the word Settings) at the top right, in
  the launcher and inside every Cube. It replaces App preferences. The
  Settings row at the foot of the Cube sidebar goes away. ⌘, (Ctrl+, on
  Windows and Linux) opens it.
- One large sheet, drawn like today's App preferences sheet. No dialogs inside
  it: confirms open under their row; long flows (Passkey Recovery Kit,
  Password Recovery Kit, recovery phrase, descriptor export, register wallet,
  choosing a plan) close Settings, run on their own screen and come back.
- A toggle at the top. Inside a Cube: Cube, Spark, Vault, a divider, Connect,
  This device. In the launcher: Connect, This device. The toggle never shows a
  Cube name.
- A section menu down the left side of every area (today's Cube, Spark and
  Vault section tabs become this menu).
- The Cube top bar's Connect menu keeps only **Connect account**, which opens
  Settings at Connect. "Connections settings" goes away. No sign-out link in
  that menu: Sign out stays at the bottom of Connect › Account.
- Live updates show once, as Connect › Account › This computer › Live updates.
  The Cube's Connections section and This device › Diagnostics › Stream status
  go. Spark and Vault keep their own Connections sections.
- Duress mode is not changed; its Connect section moves as it is.

## One frame for every area

Switching areas must not move anything. Every area uses these values (from
the shared CSS block "one frame for every area" in each board):

| Part | Value |
| --- | --- |
| Sheet | 1040px wide, 28px from the top and bottom of the content area, radius 12, no border |
| Header | 88px tall, padding 0 24px 0 28px, bottom rule |
| Title | "Settings", 26px, weight 600, line height 1.25 |
| Line under the title | 13px, muted, 2px above |
| Toggle | 2px inset group, items 30px tall, 13px; current item selected fill, weight 600 |
| Close | 36px tall, 14px, icon 16px |
| Left menu | 232px wide, padding 16px 12px, items 40px tall, 6px apart, 14px |
| Content | padding 28px 40px 40px, max width 700px |
| Section title | 20px, weight 600, line height 1.3, at the top of the content |

In the app this is one view shared by every area, so the values hold by
construction rather than by matching styles.
