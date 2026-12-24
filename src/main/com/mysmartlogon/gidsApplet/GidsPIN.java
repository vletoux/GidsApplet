/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 * Copyright (C) 2016  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * SPDX-License-Identifier: MIT
 */

package com.mysmartlogon.gidsApplet;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.framework.PIN;

/**
 * \brief The GidsPIN class.
 *
 */

public class GidsPIN extends OwnerPIN implements PIN {


    private byte currentPINLen = 0;
    private byte minPINSize = 0;
    private byte maxPINSize = 0;
    private byte tryLimit = 0;

    public GidsPIN(byte tryLimit, byte maxPINSize, byte minPINSize) {
        super(tryLimit, maxPINSize);
        this.maxPINSize = maxPINSize;
        this.tryLimit = tryLimit;
        this.minPINSize = minPINSize;
    }

    public byte GetCurrentPINLen() {
        return currentPINLen;
    }

    public byte GetMinPINSize() {
        return minPINSize;
    }

    public byte GetMaxPINSize() {
        return maxPINSize;
    }

    public void CheckLength(byte len) {
        if (len < minPINSize || len > maxPINSize) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
    }

    public void setAsAuthenticated() {
        this.setValidatedFlag(true);
    }

    public void update(byte[] pin,
                       short offset,
                       byte length) {
        super.update(pin, offset, length);
        currentPINLen = length;
    }

    public byte getTryLimit() {
        return tryLimit;
    }

}
