# GidsApplet

<!--
GidsApplet: A Java Card implementation of the GIDS (Generic Identity
Device Specification) specification
https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
Copyright (C) 2016  Vincent Le Toux(vincent.letoux@mysmartlogon.com)

SPDX-License-Identifier: GPL-3.0-or-later
-->

GidsApplet turns a Java Card into a GIDS smart card.

Generic Identity Device Specification (GIDS) is the only PKI smart card whose driver is included in every Windows since Windows 7 SP1 and which can be both read and written. No driver to install: plug the card and use it for smart card logon, signature or encryption.

[My Smart Logon](https://www.mysmartlogon.com/generic-identity-device-specification-gids-smart-card/) provides this applet free of charge, and its integration in OpenSC for the other operating systems (Linux, macOS, …).

3 years of use without any bug reported!

## Quick start

1. Get a Java Card 2.2.1 or above (see the list of [tested cards](https://www.mysmartlogon.com/generic-identity-device-specification-gids-smart-card/tested-cards/))
2. Download [GidsApplet.cap](https://github.com/vletoux/GidsApplet/releases)
3. Install it on the card with [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro):

   ```sh
   gp --install GidsApplet.cap --default
   ```

4. Plug the card on Windows: it is recognized as an "Identity Device (Microsoft Generic Profile)" and is ready to be initialized and to receive keys and certificates.

Some cards require an additional switch, like `-emv` for G&D or `-visa2 -key` for Gemalto. See this [page](https://github.com/martinpaljak/GlobalPlatformPro/tree/master/docs/TestedCards) for more details.

**Many unsuccessful gp commands (approximately 10) can brick your card.** Contact your manufacturer for more information.

## Requirements

* Card
  * Java Card version 2.2.1 or above
  * The "requestObjectDeletion()" mechanism of the Java Card API is recommended to be able to properly delete files
* To use the card
  * Windows 7 SP1 / 2008 R2 or later for the "minidriver"
  * OpenSC (any platform) for pkcs11

## Building from the source code

You need the JDK 11. The applet is built with [ant-javacard](https://github.com/martinpaljak/ant-javacard) and the build script downloads what it needs:

```sh
git clone --recursive https://github.com/vletoux/GidsApplet
cd GidsApplet
ant dist
```

`ant test` runs the unit tests in a simulator ([jCardSim](https://jcardsim.org/)), without any card.
The continuous integration script ([.travis.yml](.travis.yml)) does the same.

### With VSCode

The repository is ready for VSCode: the build is one click in the Ant Target Runner and the tests run from the Testing view.

| Build | Unit tests |
|---|---|
| ![Run the dist target](docs/images/vscode-ant-dist.png) | ![Unit tests](docs/images/vscode-tests-passed.png) |

The whole setup on a clean Windows 11, from the installation of the JDK to the tests, is shown in this [video](docs/vscode-setup.mp4) (6 minutes).

The step by step procedure, with screenshots and the solutions to the known problems (SDK mismatch, `The import javax.smartcardio cannot be resolved`, …), is in [Building GidsApplet with VSCode](docs/building-with-vscode.md).

## Reference

* [GIDS specification](http://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx)
* [minidriver specification](http://msdn.microsoft.com/en-us/library/windows/hardware/dn631754%28v=vs.85%29.aspx) (for card initialization)
