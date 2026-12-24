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

import static org.junit.Assert.*;

import java.util.Arrays;

import javax.smartcardio.ResponseAPDU;
import javax.xml.bind.DatatypeConverter;

import org.junit.Before;
import org.junit.Test;

import javacard.security.DESKey;
import javacard.security.KeyBuilder;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;


public class PinTests extends GidsBaseTestClass {

    @Before
    public void setUp() throws Exception {
        super.setUp();
        createcard();
    }

    @Test
    public void testVerifyPin() {
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        // pin status
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
    }

    @Test
    public void testTooLongPin() {
        execute("00 20 00 80 20 30 31 32 33 34 35 36 37 38 39 30 31 32 33 34 35 36 37 38 39 30 31 32 33 34 35 36 37 38 39 30 31", 0x63C3);
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
        execute("00 20 00 80 20 30 31 32 33 34 35 36 37 38 39 30 31 32 33 34 35 36 37 38 39 30 31 32 33 34 35 36 37 38 39 30 31", 0x63C3);
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
    }

    @Test
    public void testTooShortPin() {
        execute("00 20 00 80 01 30", 0x63C3);
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
        execute("00 20 00 80 01 30", 0x63C3);
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
    }

    @Test
    public void testNonExistingPin() {
        execute("00 20 00 79 08 31 32 33 34 35 36 37 38", 0x6a88);
        // pin status
        execute("00 CB 3F FF 04 5C 02 7F 69 00", 0x6984);
    }

    @Test
    public void testVerifyPuk() {
        // puk is disabled
        execute("00200081083132333435363738", 0x6a88);
        execute("00 CB 3F FF 04 5C 02 7F 73 00", 0x6a88);
    }

    @Test
    public void AuthenticateAdminGeneral() {
        authenticateGeneral();
    }

    @Test
    public void AuthenticateAdminMutual() {
        authenticateMutual();
    }

    @Test
    public void WrongAuthenticateAdminGeneral() {
        byte[] key = DatatypeConverter.parseHexBinary("000000000000000000000000000000000000000000000000");
        authenticateGeneral(key, false);
        key = DatatypeConverter.parseHexBinary("010203040506070801020304050607080102030405060708");
        authenticateGeneral(key, true);
    }

    @Test
    public void WrongAuthenticateAdminMutual() {
        byte[] key = DatatypeConverter.parseHexBinary("000000000000000000000000000000000000000000000000");
        authenticateMutual(key, false);
        key = DatatypeConverter.parseHexBinary("010203040506070801020304050607080102030405060708");
        authenticateMutual(key, true);
    }

    @Test
    public void testAdminKeyLength() {
        authenticateGeneral();
        // the admin key is a 3DES key of 24 bytes: 16 or 25 bytes are refused
        execute("00 DB 3F FF 1E 70 1C 84 01 80 A5 17 87 10 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08 88 03 B0 73 DC", 0x6984);
        execute("00 DB 3F FF 27 70 25 84 01 80 A5 20 87 19 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08 09 88 03 B0 73 DC", 0x6984);
        deauthenticate();
        // and the previous key is still there
        authenticateGeneral();
        // replace it
        execute("00 DB 3F FF 26 70 24 84 01 80 A5 1F 87 18 11 12 13 14 15 16 17 18 21 22 23 24 25 26 27 28 31 32 33 34 35 36 37 38 88 03 B0 73 DC");
        deauthenticate();
        authenticateGeneral(DatatypeConverter.parseHexBinary("010203040506070801020304050607080102030405060708"), false);
        authenticateGeneral(DatatypeConverter.parseHexBinary("111213141516171821222324252627283132333435363738"), true);
    }

    @Test
    public void testInterruptedKeyImport() {
        authenticateGeneral();
        // first half of a new admin key, then the card is removed
        execute("10 DB 3F FF 13 70 24 84 01 80 A5 1F 87 18 11 12 13 14 15 16 17 18 21 22 23");
        simulator.reset();
        execute("00A4040409A0000003974254465900");
        // the admin key has not changed
        authenticateGeneral();
        // and a complete import is not disturbed by what was received before
        execute("00 DB 3F FF 26 70 24 84 01 80 A5 1F 87 18 11 12 13 14 15 16 17 18 21 22 23 24 25 26 27 28 31 32 33 34 35 36 37 38 88 03 B0 73 DC");
        deauthenticate();
        authenticateGeneral(DatatypeConverter.parseHexBinary("111213141516171821222324252627283132333435363738"), true);
    }

    @Test
    public void testChallengesAreDifferent() {
        // the challenge must not depend on what the host sends:
        // the same request twice must not give the same challenge
        execute("00 22 81 A4 03 83 01 80");
        ResponseAPDU first = execute("00 87 00 00 04 7C 02 81 00 00");
        ResponseAPDU second = execute("00 87 00 00 04 7C 02 81 00 00");
        assertFalse(Arrays.equals(first.getBytes(), second.getBytes()));
        // same for a mutual authentication with a constant host challenge
        String request = "00 87 00 00 14 7C 12 81 10 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 00";
        first = execute(request);
        second = execute(request);
        assertFalse(Arrays.equals(first.getBytes(), second.getBytes()));
        // even after a reset of the card
        simulator.reset();
        execute("00A4040409A0000003974254465900");
        execute("00 22 81 A4 03 83 01 80");
        ResponseAPDU third = execute(request);
        assertFalse(Arrays.equals(first.getBytes(), third.getBytes()));
        assertFalse(Arrays.equals(second.getBytes(), third.getBytes()));
        // and the authentication still works
        authenticateGeneral();
        deauthenticate();
        authenticateMutual();
    }

    @Test
    public void AuthenticateAdminAfterManyFailures() {
        // a real card ran out of resources after 32 attempts:
        // the admin key must still work after many wrong ones
        byte[] key = DatatypeConverter.parseHexBinary("000000000000000000000000000000000000000000000000");
        for (int i = 0; i < 50; i++) {
            authenticateGeneral(key, false);
            authenticateMutual(key, false);
        }
        authenticateGeneral();
        deauthenticate();
        authenticateMutual();
    }

    @Test
    public void testPinFailure() {
        // good PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x63C2);
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701029301039000");
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x63C1);
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701019301039000");
        // good PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        execute("00 CB 3F FF 04 5C 02 7F 71 00", "7F71069701039301039000");
    }

    @Test
    public void testChangePIN() {
        // good pin
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        // change pin
        execute("00 24 00 80 10 31 32 33 34 35 36 37 38 31 32 33 34 35 36 37 37");
        // try old one
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38", 0x63C2);
        // try new one
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37");
        // change pin again
        execute("00 24 00 80 10 31 32 33 34 35 36 37 37 31 32 33 34 35 36 37 38");
    }

    @Test
    public void testBlockPin() {
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x63C2);
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x63C1);
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x63C0);
        // blocked
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x6983);
        // bad PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 37", 0x6983);

        byte[] key = DatatypeConverter.parseHexBinary("010203040506070801020304050607080102030405060708");
        authenticateGeneral(key, true);

        // unblock PIN
        execute("00 2C 02 80 08 31 32 33 34 35 36 37 38");
        // test PIN
        execute("00 20 00 80 08 31 32 33 34 35 36 37 38");
    }

    @Test
    public void authenticateMutualReplayAttack() {
        byte[] key = DatatypeConverter.parseHexBinary("010203040506070801020304050607080102030405060708");
        byte[] myChallenge= new byte [16], globalchallenge = new byte[40], challengeresponse = new byte[40];
        byte[] challenge;
        Cipher cipherDES = Cipher.getInstance(Cipher.ALG_DES_CBC_NOPAD, false);
        DESKey deskey = (DESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_3KEY, false);
        deskey.setKey(key, (short) 0);
        RandomData randomData = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        randomData.generateData(myChallenge, (short) 0, (short) myChallenge.length);
        // select admin key
        execute("00 22 81 A4 03 83 01 80");
        // get a challenge
        ResponseAPDU response = execute("00 87 00 00 14 7C 12 81 10" + DatatypeConverter.printHexBinary(myChallenge) + "00");
        if (!Arrays.equals(Arrays.copyOfRange(response.getBytes(), 0, 4), new byte[] {0x7C,0x12,(byte) 0x81,0x10})) {
            fail("not a challenge:" + DatatypeConverter.printHexBinary(response.getBytes()));
        }
        // compute the response
        challenge = Arrays.copyOfRange(response.getBytes(), 4, 20);
        //solve challenge
        //R2
        System.arraycopy(challenge, 0, globalchallenge, 0, 16);
        //R1
        System.arraycopy(myChallenge, 0, globalchallenge, 16, 16);
        // keep Z1 random
        globalchallenge[(short)39] = (byte) 0x80;
        cipherDES.init(deskey, Cipher.MODE_ENCRYPT);
        cipherDES.doFinal(globalchallenge, (short) 0, (short)40, challengeresponse, (short) 0);
        // send the response
        execute("00 87 00 00 2C 7C 2A 82 28" + DatatypeConverter.printHexBinary(challengeresponse), 0x9000);
        execute("00 87 00 00 2C 7C 2A 82 28" + DatatypeConverter.printHexBinary(challengeresponse), 0x6985);
    }

    @Test
    public void authenticateGeneralReplayAttack() {
        byte[] challenge, challengeresponse = new byte[8];
        byte[] key = DatatypeConverter.parseHexBinary("010203040506070801020304050607080102030405060708");
        Cipher cipherDES = Cipher.getInstance(Cipher.ALG_DES_CBC_NOPAD, false);
        DESKey deskey = (DESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_3KEY, false);
        deskey.setKey(key, (short) 0);

        // select admin key
        execute("00 22 81 A4 03 83 01 80");
        // get a challenge
        ResponseAPDU response = execute("00 87 00 00 04 7C 02 81 00 00");
        if (!Arrays.equals(Arrays.copyOfRange(response.getBytes(), 0, 4), new byte[] {0x7C,0x0A,(byte) 0x81,0x08})) {
            fail("not a challenge:" + DatatypeConverter.printHexBinary(response.getBytes()));
        }
        // compute the response
        challenge = Arrays.copyOfRange(response.getBytes(), 4, 12);
        //solve challenge
        cipherDES.init(deskey, Cipher.MODE_ENCRYPT);
        cipherDES.doFinal(challenge, (short) 0, (short)8, challengeresponse, (short) 0);
        // send the response
        execute("00 87 00 00 0C 7C 0A 82 08" + DatatypeConverter.printHexBinary(challengeresponse), 0x9000);
        execute("00 87 00 00 0C 7C 0A 82 08" + DatatypeConverter.printHexBinary(challengeresponse), 0x6985);
    }

    @Test
    public void bogusChallenge() {
        execute("00 87 00 00 00", 0x6984);
        execute("00 87 00 00 01 7c", 0x6984);
        execute("00 87 00 00 02 7c 00", 0x6984);
        execute("00 87 00 00 02 7c 01 00", 0x6984);
        execute("00 87 00 00 04 7c 02 79 00", 0x6984);
        execute("00 87 00 00 04 7c 02 82 00", 0x6984);
    }

    @Test
    public void bogusVerifyPin() {
        execute("00 2C 00 81 01 31", 0x6a86);
    }

}
