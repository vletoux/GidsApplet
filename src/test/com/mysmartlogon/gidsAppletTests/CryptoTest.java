/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 *
 * Test Classes
 *
 * Copyright (C) 2016  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * It has been based on the IsoApplet
 * Copyright (C) 2014  Philip Wendland (wendlandphilip@gmail.com)
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301  USA
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.mysmartlogon.gidsAppletTests;

import org.junit.Before;
import org.junit.Test;

public class CryptoTest extends GidsBaseTestClass {

    @Before
    public void setUp() throws Exception {
        super.setUp();
        createcard();
    }

    @Test
    public void generateKeyAndReadItThenDeleteIt() {
        // authenticate
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        execute("00 A4 00 0C 02 3F FF");
        // generate new key
        execute("00 E0 00 00 49 62 47 82 01 18 83 02 B0 81 8C 05 8F 10 10 10 00 A5 37 B8 09 80 01 06 83 01 81 95 01 40 B8 09 80 01 86 83 01 81 95 01 40 B8 09 80 01 46 83 01 81 95 01 40 B6 09 80 01 16 83 01 81 95 01 40 B6 09 80 01 56 83 01 81 95 01 40");
        //execute("00 A4 00 0C 02 B0 81");
        execute("00 44 00 00 00");
        // generate asymmetric key (RSA 1024)
        execute("00 47 00 00 08 AC 06 80 01 06 83 01 81 8c");
        execute("00 A4 00 0C 02 B0 81");
        // read the public key
        execute("00 CB 3F FF 0A 70 08 84 01 81 A5 03 7F 49 80 00");
        // keymap file
        execute("00 DB A0 00 10 DF 20 0D 01 01 00 00 00 06 9A 81 B0 FF FF 00 00");
        // cmapfile
        execute("00 DB A0 10 59 DF 23 56 37 00 64 00 39 00 64 00 34 00 35 00 66 00 38 00 2D 00 66 00 36 00 64 00 66 00 2D 00 34 00 30 00 35 00 38 00 2D 00 39 00 65 00 61 00 39 00 2D 00 36 00 37 00 35 00 33 00 31 00 65 00 65 00 38 00 32 00 36 00 61 00 35 00 00 00 00 00 00 00 00 00 03 00 00 00 00 04");
        // deauthenticate
        execute("00 20 00 82");

        // authenticate
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        execute("00 A4 00 0C 02 3F FF");
        // select key
        execute("00 A4 00 0C 02 B0 81");
        // delete it
        execute("00 E4 00 00");
        // delete cmapfile
        execute("00 DB A0 00 03 DF 20 00");
        // update cardcf file
        execute("00 DB A0 10 09 DF 22 06 00 00 02 00 06 00");
        // clean cmapfile
        execute("00 DB A0 10 59 DF 23 56 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00");
        // deauthenticate
        execute("00 20 00 82");
    }

    @Test
    public void selectKeyWithoutAlgorithm() {
        authenticatePin();
        // the first template of this key has no algorithm (tag 80)
        execute("00 E0 00 00 25 62 23 82 01 18 83 02 B0 81 8C 05 8F 10 10 10 00 A5 13 B6 06 83 01 81 95 01 40 B6 09 80 01 56 83 01 81 95 01 40");
        execute("00 44 00 00 00");
        // the search goes on with the second one
        execute("00 22 41 B6 06 80 01 56 84 01 81");
        // and stops if nothing matches
        execute("00 22 41 B6 06 80 01 16 84 01 81", 0x6984);
        deauthenticate();
    }

    @Test
    public void signAfterDeauthentication() {
        // authenticate
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        execute("00 A4 00 0C 02 3F FF");
        // generate new key
        execute("00 E0 00 00 49 62 47 82 01 18 83 02 B0 81 8C 05 8F 10 10 10 00 A5 37 B8 09 80 01 06 83 01 81 95 01 40 B8 09 80 01 86 83 01 81 95 01 40 B8 09 80 01 46 83 01 81 95 01 40 B6 09 80 01 16 83 01 81 95 01 40 B6 09 80 01 56 83 01 81 95 01 40");
        execute("00 44 00 00 00");
        execute("00 47 00 00 08 AC 06 80 01 06 83 01 81 8c");
        // select the key for a signature and sign
        execute("00 22 41 B6 06 80 01 56 84 01 81");
        execute("00 2A 9E 9A 14 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 00");
        // deauthenticate
        execute("00 20 00 82");
        // the key is still selected but the PIN is not verified anymore
        execute("00 2A 9E 9A 14 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 00", 0x6982);
        // same for a decryption
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        execute("00 22 41 B8 06 80 01 46 84 01 81");
        execute("00 20 00 82");
        execute("00 2A 80 86 04 01 02 03 04 00", 0x6982);
        // and nothing can be done without a key selected
        execute("00 A4 04 00 09 A0 00 00 03 97 42 54 46 59 00");
        execute("00 2A 9E 9A 14 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 00", 0x6985);
    }

}
