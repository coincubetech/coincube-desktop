# Start using Coincube

This documents how to install and start using Coincube. If you just want to quickly try Coincube on
Bitcoin Signet, check out [this guide](TRY.md) instead.

### Installing the software

The recommended installation method for regular users is to download an executable software release
from the [Github release page](https://github.com/coincubetech/coincube-desktop/releases). If you prefer to
build the project from source, see [`BUILD.md`](BUILD.md) instead.

Release artifacts are named `coincube-desktop-<version>-<target>.<ext>`, where `<target>` is the Rust target
triple — for instance `coincube-desktop-1.5.0-aarch64-apple-darwin.dmg` for macOS on Apple Silicon, or
`coincube-desktop-1.5.0-x86_64-pc-windows-msvc.msi` for Windows.

We recommend you verify what you downloaded before installing it. Every release ships a
`SHA256SUMS-<version>.txt` covering all of its artifacts, plus a `SHA256SUMS-<version>.txt.asc` GPG
signature made with the COINCUBE release signing key (fingerprint
`B847C6267DD910B90B0DBDB448A152377E8FB081`, `releases@coincube.io`). The key itself is in this
repository at
[`docs/security/coincube-release-public.asc`](security/coincube-release-public.asc), and the
step-by-step procedure is in [`docs/security/VERIFY.md`](security/VERIFY.md). Releases from the
original `coincube` repository were signed with an older key, which VERIFY.md also lists.

For Arch users, a `coincube-bin` is also available at the [AUR](https://aur.archlinux.org/). You can
install it using your favourite wrapper (eg `paru -S coincube-bin` or `yay -S coincube-bin`), or manually:

```bash
git clone https://aur.archlinux.org/coincube-bin.git
cd coincube-bin
cat PKGBUILD # Review the PKGBUILD script
makepkg -si
```

#### A note on Linux binaries and glibc version

_Skip this section if you are not running Linux or don't plan on using a released binary._

The Linux release binaries are built on GitHub's `ubuntu-latest` runner and link against that
runner's `glibc`, so the oldest `glibc` they run on can move whenever GitHub moves `ubuntu-latest`
to a newer Ubuntu. v1.1.2 was built on Ubuntu 26.04. Its minimum `glibc` has not been measured,
and it may not run on older distributions. Check yours with `ldd --version`.

If the binary does not run on your system (a `GLIBC_x.y not found` error), build the project
yourself. Instructions are [here](BUILD.md).

#### Apple, Windows, codesigned and notarized binaries

COINCUBE Desktop requires macOS 15 (Sequoia) or newer on Apple Silicon Macs, and
macOS 14 (Sonoma) or newer on Intel Macs. Passkeys require macOS 15 (where the
native PRF API is available); on macOS 14 the Intel build runs PIN-only, and
whenever passkey creation is unavailable, create the Cube with a PIN.

The macOS application is a codesigned and notarized `COINCUBE.app`, distributed in a disk image
(`coincube-desktop-<version>-<target>.dmg`, one for Apple Silicon and one for Intel). Open the DMG and drag
`COINCUBE.app` into your Applications folder; because it is notarized, no Gatekeeper override is
needed.

The app's bundle identifier is `io.coincube.desktop`. Earlier builds used `Tenshu.app` with
`io.coincube.tenshu` (and, before that, `io.coincube.coincube`), so macOS treats COINCUBE as a
**separate** application and will not replace the old one: delete `Tenshu.app` after installing
to avoid running two copies.

Your Cubes, wallets and settings carry over, because the data directory does not depend on the
bundle. Each Cube's device secret, which lives in the macOS keychain, carries over too: on first
unlock COINCUBE reads it from the Tenshu entry and copies it to its own. If unlock reports a
missing device secret, restore that Cube from its Recovery Kit or mnemonic.

Local MCP: the adapter binary is now `coincube-mcp` (it was `tenshu-mcp`), and its environment
variables are now `COINCUBE_MCP_*` instead of `TENSHU_MCP_*`. AI clients paired with an earlier
build point at the old path and variable names, so remove that entry and pair them again from
**Settings → AI access** once AI access is enabled for your account (it is off by default;
see `docs/mcp/README.md`).
On Windows the install folder also moved, from `Program Files\Tenshu` to
`Program Files\COINCUBE`, so pair local MCP clients again after upgrading there too.

Windows installers produced by the signing-enabled release workflow must carry
an Authenticode signature from **COINCUBE TECHNOLOGY LLC**, as must the installed
`coincube.exe`, `coincube-spark-bridge.exe` and `coincube-mcp.exe` executables.
Historical downloads may predate signing. Check the specific MSI's Digital
Signatures details as well as the checksums above; do not treat an unknown
publisher or an invalid signature as acceptable. SmartScreen may still show an
"unrecognized app" warning while reputation builds, even for a valid signature.
See the [Windows signing runbook](WINDOWS_CODE_SIGNING.md) for activation checks.

### Starting the software

You will most likely want to use the graphical user interface. Start the software you just installed
in the previous section. This will start the "installer": a configuration wizard for your Coincube
wallet.

The installer will guide you through a few steps:

- Configuring the policy for your wallet:
  - Set the key(s) which should be able to spend immediately
  - Set how many recovery path(s) you want, and set the lockup period
- Making sure your backup your descriptor and register it on your signing device
- Configuring the connection to the Bitcoin network

Once you've been through these steps, your Coincube wallet will open.

You might have to wait for Bitcoin Core to perform its initial block download. When using Coincube, the
connection to the Bitcoin network is established by using a full node. This means you are fully
sovereign: you are not trusting a third party to get your onchain data. This does come with a
drawback: you have to wait for Bitcoin Core to download and validate the historical block chain. But
fear not! This is just a one time cost. Also, the full node is pruned so it will not use more than
20GB of disk space.

#### Using the daemon

Coincube can be run as a headless server using the `coincubed` program.

As a Bitcoin wallet, Coincube needs to be able to connect to the Bitcoin network,
which is currently possible through the Bitcoin Core daemon (`bitcoind`) or an Electrum server.

The chosen Bitcoin backend must be available while Coincube is running.

If using `bitcoind`, it must be running on your machine for the desired network (mainnet, signet, testnet, testnet4 or
regtest). Note that testnet4 will only be available if Bitcoin Core version 28.0 or later is used. It may be pruned
(this may affect block chain rescans) up to the maximum (around 550MB of blocks).

The minimum supported version of Bitcoin Core is `24.0.1` (if you want to use Taproot it's `26.0`).
If you don't have Bitcoin Core installed on your machine yet, you can download it
[here](https://bitcoincore.org/en/download/).

You can use the `coincube-cli` program to send commands to it. It will need the path to the same
configuration as the daemon. You can find a full documentation of the JSONRPC API exposed by
`coincubed` at [`API.md`](API.md). For instance:

```
$ coincube-cli --conf ./signet_config.toml getinfo
{
  "result": {
    "block_height": 3083,
    "descriptors": {
      "main": {
        "change_desc": "wsh(or_i(and_v(v:thresh(1,pkh([b883f127/48'/1'/2'/2']tpubDEP7MLK6TGe1EWhKGpMWdQQCvMmS6pRjCyN7PW24afniPJYdfeMMUb2fau3xTku6EPgA68oGuR4hSCTUpu2bqaoYrLn2UmhkytXXSzxcaqt/1/*),a:pkh([636adf3f/48'/1'/2'/2']tpubDFnPUtXZhnftEFD5vg4LfVoApf5ZVB8Nkrf8CNe9pT9j1EEPXssJnMgAjmvbTChHugnkfVfsmGafFnE6gwoifJNybSasAJ316dRpsP86EFb/1/*),a:pkh([b883f127/48'/1'/3'/2']tpubDFPMBua4idthySDayX1GxgXgPbpaEVfU7GwMc1HAfneknhqov5syrNuq4NVdSVWa2mPVP3BD6f2pGB98pMsbnVvWqrxcLgwv9PbEWyLJ6cW/1/*)),older(20)),or_i(and_v(v:pkh([636adf3f/48'/1'/1'/2']tpubDDvF2khuoBBj8vcSjQfa7iKaxsQZE7YjJ7cJL8A8eaneadMPKbHSpoSr4JD1F5LUvWD82HCxdtSppGfrMUmiNbFxrA2EHEVLnrdCFNFe75D/1/*),older(19)),or_d(multi(2,[636adf3f/48'/1'/0'/2']tpubDEE9FvWbG4kg4gxDNrALgrWLiHwNMXNs8hk6nXNPw4VHKot16xd2251vwi2M6nsyQTkak5FJNHVHkCcuzmvpSbWHdumX3DxpDm89iTfSBaL/1/*,[b883f127/48'/1'/0'/2']tpubDET11c81MZjJvsqBikGXfn1YUzXofoYQ4HkueCrH7kE94MYkdyBvGzyikBd2KrcBAFZWDB6nLmTa8sJ381rWSQj8qFvqiidxqn6aQv1wrJw/1/*),and_v(v:pkh([b883f127/48'/1'/1'/2']tpubDEA6SKh5epTZXebgZtcNxpLj6CeZ9UhgHGoGArACFE7QHCgx76vwkzJMP5wQ9yYEc6g9qSGW8EVzn4PhRxiFz1RUvAXBg7txFnvZFv62uFL/1/*),older(18))))))#056xvvp3",
        "multi_desc": "wsh(or_i(and_v(v:thresh(1,pkh([b883f127/48'/1'/2'/2']tpubDEP7MLK6TGe1EWhKGpMWdQQCvMmS6pRjCyN7PW24afniPJYdfeMMUb2fau3xTku6EPgA68oGuR4hSCTUpu2bqaoYrLn2UmhkytXXSzxcaqt/<0;1>/*),a:pkh([636adf3f/48'/1'/2'/2']tpubDFnPUtXZhnftEFD5vg4LfVoApf5ZVB8Nkrf8CNe9pT9j1EEPXssJnMgAjmvbTChHugnkfVfsmGafFnE6gwoifJNybSasAJ316dRpsP86EFb/<0;1>/*),a:pkh([b883f127/48'/1'/3'/2']tpubDFPMBua4idthySDayX1GxgXgPbpaEVfU7GwMc1HAfneknhqov5syrNuq4NVdSVWa2mPVP3BD6f2pGB98pMsbnVvWqrxcLgwv9PbEWyLJ6cW/<0;1>/*)),older(20)),or_i(and_v(v:pkh([636adf3f/48'/1'/1'/2']tpubDDvF2khuoBBj8vcSjQfa7iKaxsQZE7YjJ7cJL8A8eaneadMPKbHSpoSr4JD1F5LUvWD82HCxdtSppGfrMUmiNbFxrA2EHEVLnrdCFNFe75D/<0;1>/*),older(19)),or_d(multi(2,[636adf3f/48'/1'/0'/2']tpubDEE9FvWbG4kg4gxDNrALgrWLiHwNMXNs8hk6nXNPw4VHKot16xd2251vwi2M6nsyQTkak5FJNHVHkCcuzmvpSbWHdumX3DxpDm89iTfSBaL/<0;1>/*,[b883f127/48'/1'/0'/2']tpubDET11c81MZjJvsqBikGXfn1YUzXofoYQ4HkueCrH7kE94MYkdyBvGzyikBd2KrcBAFZWDB6nLmTa8sJ381rWSQj8qFvqiidxqn6aQv1wrJw/<0;1>/*),and_v(v:pkh([b883f127/48'/1'/1'/2']tpubDEA6SKh5epTZXebgZtcNxpLj6CeZ9UhgHGoGArACFE7QHCgx76vwkzJMP5wQ9yYEc6g9qSGW8EVzn4PhRxiFz1RUvAXBg7txFnvZFv62uFL/<0;1>/*),older(18))))))#yl5jehy9",
        "receive_desc": "wsh(or_i(and_v(v:thresh(1,pkh([b883f127/48'/1'/2'/2']tpubDEP7MLK6TGe1EWhKGpMWdQQCvMmS6pRjCyN7PW24afniPJYdfeMMUb2fau3xTku6EPgA68oGuR4hSCTUpu2bqaoYrLn2UmhkytXXSzxcaqt/0/*),a:pkh([636adf3f/48'/1'/2'/2']tpubDFnPUtXZhnftEFD5vg4LfVoApf5ZVB8Nkrf8CNe9pT9j1EEPXssJnMgAjmvbTChHugnkfVfsmGafFnE6gwoifJNybSasAJ316dRpsP86EFb/0/*),a:pkh([b883f127/48'/1'/3'/2']tpubDFPMBua4idthySDayX1GxgXgPbpaEVfU7GwMc1HAfneknhqov5syrNuq4NVdSVWa2mPVP3BD6f2pGB98pMsbnVvWqrxcLgwv9PbEWyLJ6cW/0/*)),older(20)),or_i(and_v(v:pkh([636adf3f/48'/1'/1'/2']tpubDDvF2khuoBBj8vcSjQfa7iKaxsQZE7YjJ7cJL8A8eaneadMPKbHSpoSr4JD1F5LUvWD82HCxdtSppGfrMUmiNbFxrA2EHEVLnrdCFNFe75D/0/*),older(19)),or_d(multi(2,[636adf3f/48'/1'/0'/2']tpubDEE9FvWbG4kg4gxDNrALgrWLiHwNMXNs8hk6nXNPw4VHKot16xd2251vwi2M6nsyQTkak5FJNHVHkCcuzmvpSbWHdumX3DxpDm89iTfSBaL/0/*,[b883f127/48'/1'/0'/2']tpubDET11c81MZjJvsqBikGXfn1YUzXofoYQ4HkueCrH7kE94MYkdyBvGzyikBd2KrcBAFZWDB6nLmTa8sJ381rWSQj8qFvqiidxqn6aQv1wrJw/0/*),and_v(v:pkh([b883f127/48'/1'/1'/2']tpubDEA6SKh5epTZXebgZtcNxpLj6CeZ9UhgHGoGArACFE7QHCgx76vwkzJMP5wQ9yYEc6g9qSGW8EVzn4PhRxiFz1RUvAXBg7txFnvZFv62uFL/0/*),older(18))))))#v3g9rzum"
      }
    },
    "network": "regtest",
    "rescan_progress": null,
    "sync": 1.0,
    "version": "1.0.0"
  }
}
```

A sample configuration file is available [here](../contrib/coincubed_config_example.toml). Notably you
will need to generate an output descriptor. The easiest way to achieve it is to use the Coincube GUI's
installer (see above).

Note also that you might connect the GUI to a running `coincubed`. If the GUI detects a daemon is
already running, it will plug to it and communicate through the JSONRPC API.

### Wallet usage tips and tricks

#### Script descriptor backup

In Bitcoin, the conditions for spending a certain amount of coins are expressed using
[Script](https://en.bitcoin.it/wiki/Script). In order to be able to recover your coins, you need to
back up both:

- The Script template, in the form of a standard [Output Script
  Descriptor](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)
- The private key(s) corresponding to the public key(s) used in the Script

By so doing, any software that understands the Output Script Descriptor standard will be able to
retrieve your coins. By using your private key(s) you would then be able to sign a transaction spending
them.

But **without the descriptor you won't be able to recover from your backup**. Note however it is
simpler to have redundancy for your descriptor backup. A thief getting access to it would be able to
learn your balance (and transaction history), but **would not be able to steal your funds**.
Therefore you may afford a greater number of backups of your descriptor(s) and using less secure
mediums than for storing your private key(s).

#### On refreshing coins

You can use Coincube just like a regular wallet. Simply be aware that if you are using a relative
timelock (the only type of timelocks supported for now), time starts ticking when you receive a
payment. That is if you want the recovery path to never be available, each coin must be spent
at least once every `N` blocks. (With `N` the configured value of the timelock.)

The GUI provide simple shortcuts to refresh one or more coin(s) if the recovery path is close to
become available. This is achieved by making a transaction to yourself (if you don't need to make a
payment.)

#### Signing devices and "hot" keys

Coincube can be used as a hot wallet. Note that mnemonics would be stored in clear on your drive. We
strongly recommend using a hardware signing device for any non-trivial amount.

The list of supported devices can be found [here](./SIGNING_DEVICES.md).

#### Using the recovery path

You can sweep the coins whose timelocked recovery path is available. You will need to sign the
transaction using the recovery key(s), hence make sure to connect the appropriate signing device(s).

In the GUI, this option is available in the "Settings" menu at the "Recovery" section. Click on the
"Recover funds" button, enter the destination for the sweep and the feerate you want to use for the
sweep transaction. Then sign it with the recovery key and broadcast it.

For the daemon, see the [`createrecovery`](API.md#createrecovery) command. It will create a
sweep PSBT to the requested address with the specified feerate, filled with all available coins.

#### Recovering a Coincube wallet backup on another wallet

You can always restore a Coincube wallet backup using the Coincube software. In the extremely unlikely
scenario that you lose access to a Coincube software (all copies of the binaries and source code are
entirely wiped from the surface of the planet) or are otherwise unable to use it, we've got [a guide
on how to recover a Coincube wallet backup with Bitcoin Core 25.0 and above](RECOVER.md).

### Verifying a release, and reproducible builds

Every release carries a `SHA256SUMS-<version>.txt` file and its GPG signature, made with the
COINCUBE release signing key. Checking them proves that the files you downloaded are the ones
signed with that key (held as a secret of COINCUBE's release workflow) and were not altered on the
way; the procedure is in
[`docs/security/VERIFY.md`](security/VERIFY.md).

It does not prove that those files were built from the source code in this repository. **Releases
are not yet reproducible**: nobody has shown that building a release tag yourself gives the same
bytes as the published binary, so today you have to trust that COINCUBE built it from that tag. We
are working on making releases reproducible, Linux first. This section will link to the
instructions for checking a release once a published release actually matches a rebuild.

The macOS app and the Windows MSI are codesigned, and a rebuild cannot recreate COINCUBE's
signature.
Once those builds are reproducible, the comparison will be made after removing the signature.

Most changes reach `master` through GitHub pull requests, whose merge commits GitHub signs with its
own key, not with COINCUBE maintainer keys. Nothing requires this: some commits were pushed to
`master` directly and are unsigned, and there is no maintainer-key trust root to check the branch
against.

## Recover an interrupted legacy full wipe

An older desktop build could stop after recording a pending cleanup but before saving its type. The same journal format was used for full wipes and selective Decoy scrubs. If Desktop cannot distinguish them, it keeps the device locked and preserves the files.

Use this recovery **only if you want to erase all Cubes in that data directory**. Quit every instance of COINCUBE Desktop using that folder. Identify the data folder and the ID of a remaining PIN-protected Real Cube that was armed for a full wipe. With Python 3 and the desktop executable on your path, run the command below, substituting your folder and Cube ID. The PIN prompt hides your input and passes it through standard input. Keep the PIN out of command-line arguments.

```sh
python3 -c 'import getpass,sys; sys.stdout.write(getpass.getpass("Full-wipe duress PIN: ")+"\n")' | coincube --resume-legacy-full-wipe "/path/to/data" "cube-id"
```

Only the Cube's full-wipe duress PIN authorizes this operation. Regular unlock and Decoy PINs leave the journal untouched. Desktop checks the selected Cube, encrypted slot, enrollment and journal before and after the throttled PIN trial. An incomplete, revoked or superseded enrollment keeps recovery locked. Keep other Desktop instances closed throughout recovery because their settings and slot writers do not share the maintenance command’s journal lock. A successful command writes a typed full-wipe journal. Start Desktop on that same folder to complete deletion. Connect still controls release of the account lock.

If no intact Cube can verify the original full-wipe PIN, or the installation had a Decoy configured, leave its data folder intact. Restore from your Recovery Kit into a separate, empty data folder on a trusted device. Contact support for help identifying the data folder or Cube ID.
