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
 * Thrown when the data handed to a method is malformed.
 * One shared object is reused for every throw, because the card cannot afford
 * a new allocation each time something goes wrong.
 */
package com.mysmartlogon.gidsApplet;

public class InvalidArgumentsException extends Exception {

    // the only object of this class, built when first asked for
    private static InvalidArgumentsException shared;

    private InvalidArgumentsException() {
    }

    public static InvalidArgumentsException getInstance() {
        if (shared == null) {
            shared = new InvalidArgumentsException();
        }
        return shared;
    }
}
