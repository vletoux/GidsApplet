# Clean room rewrite

<!--
SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
SPDX-License-Identifier: MIT
-->

GidsApplet started in 2016 from IsoApplet (Philip Wendland, GPL-3.0-or-later). Most of the applet has been
written since, but a part of the file tree and of the TLV helpers was still the original code.
This directory documents how this part is replaced by code written independently.

## Method

Two parties which do not share anything but a written specification:

1. The *analyst* reads the existing code and writes a functional specification: what each class and method
   must do, its inputs, outputs and errors. The specification contains no source code, no pseudo code copied
   from the implementation, no comment of the original and no name of a local variable.
   Class and method names are kept when the rest of the applet calls them: they are the interface.
2. The *implementer* receives the specification only. It has never been given the existing code nor IsoApplet,
   it works in an empty directory, and it is told not to look for them.
3. The analyst does not edit the delivered code. If something is wrong, the specification is corrected
   and the implementer writes again.
4. The result is checked by the unit tests, the tests on a real card, and a comparison with IsoApplet
   (identical runs of at least 30 tokens, identical comments). The figures are recorded below.

Known limit: analyst and implementer are both an AI model (Claude). The implementer was started without any
context, but IsoApplet is public and the model may have seen it during its training. The comparison of step 4
is the safeguard against a reproduction from memory.

## Log

| Date | Specification | Files | Result |
|---|---|---|---|
| 2026-12-24 | [spec-01-file-tree.md](spec-01-file-tree.md) | DedicatedFile, ElementaryFile, Record, NotFoundException, InvalidArgumentsException, NotEnoughSpaceException, UtilTLV (simple TLV helpers) | 35 unit tests pass. Tokens in identical runs of 30: 31 of 2928 in these files (was about 1550), identical comments 0 (was 25). Whole applet: 20.4 % to 13.2 %. Not yet run on a real card. |
| 2026-12-24 | [spec-02-file-system.md](spec-02-file-system.md) and its addendum A | GidsFileSystem (selection, searches, getSafeFile, SELECT, DELETE FILE, CREATE FILE), BerTlvFile (array management only, the rest is kept) | 35 unit tests pass. BerTlvFile: 196 tokens in identical runs to 0. GidsFileSystem: 1175 to 150, identical comments 9 to 0. Whole applet: 13.2 % to 7.5 %, identical comments 31 to 21. The complete BerTlvFile class of the first delivery was not used. Not yet run on a real card. |
| 2026-12-24 | [spec-03-applet.md](spec-03-applet.md) and its addendum A | GidsApplet (whole class except importPrivateKey, which is kept) | 35 unit tests pass. GidsApplet: 1036 tokens in identical runs to 39, identical comments 9 to 0. Whole applet: 7.5 % to 3.1 %, identical comments 21 to 12. |
| 2026-12-24 | [spec-04-file-and-transmit.md](spec-04-file-and-transmit.md) | File, TransmitManager (whole classes) | 35 unit tests pass. File: 78 tokens in identical runs to 0, identical comments 6 to 0. TransmitManager: 113 to 0, identical comments 3 to 0. Whole applet: 3.0 % to 2.1 %, identical comments 12 to 0 (3 comments of GidsPINManager were replaced by hand). |

## What is left

464 tokens of 21684 (2.1 %) are still in runs of 30 tokens identical to IsoApplet, and no comment:

* 190 are in code delivered by the implementers (DedicatedFile, GidsApplet, the rewritten part of
  GidsFileSystem). They were written without the original: two implementations of the same thing meet on
  such lines.
* 274 are in code which was not rewritten: GidsPINManager (166), CRTKeyFile (78) and the ACTIVATE FILE
  command of GidsFileSystem. They are the first lines of five commands, which read the buffer and the two
  parameters of the command, the test of the security conditions "always" and "never", and two blocks which
  turn an exception of the platform into a status word.

The longest of these passages is seven lines. They are the usual way to write these things in a Java Card
applet and nothing else of IsoApplet remains, so the applet is distributed under the MIT license.
