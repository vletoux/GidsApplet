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
 * Parent of every file which stores data. It adds nothing to File: it only
 * exists so that "instanceof" can tell a data file from a directory.
 */
package com.mysmartlogon.gidsApplet;

public abstract class ElementaryFile extends File {

    public ElementaryFile(short fileID, byte[] fileControlInformation) {
        super(fileID, fileControlInformation);
    }
}
