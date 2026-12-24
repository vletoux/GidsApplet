/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 * Copyright (C) 2026  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * Written from the specification docs/cleanroom/spec-01-file-tree.md
 *
 * SPDX-License-Identifier: MIT
 */
/*
 * A box around one byte array. It lets the applet keep a list of byte arrays,
 * which Java Card does not offer directly.
 */
package com.mysmartlogon.gidsApplet;

import javacard.framework.Util;

public class Record {

    private final byte[] content;

    // Takes the caller's array as is, no copy is made.
    Record(byte[] data) {
        content = data;
    }

    Record(short size) {
        content = new byte[size];
    }

    byte[] GetData() {
        return content;
    }

    // Overwrite everything with zeros. A power cut may leave it half done.
    public void clearContents() {
        Util.arrayFillNonAtomic(content, (short) 0, (short) content.length, (byte) 0);
    }
}
