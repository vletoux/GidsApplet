/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 * Copyright (C) 2016  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * SPDX-License-Identifier: MIT
 */

package com.mysmartlogon.gidsApplet;

public interface Config {
    // This is the primary limitation on the size of imported keys.
    // 2372 is enough for RSA/4096 but might be larger than needed. (2364 was not enough)
    public static final short FLASH_BUF_SIZE = (short) 2372;
}
