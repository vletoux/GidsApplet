/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 * Copyright (C) 2016  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * Written from the specification docs/cleanroom/spec-03-applet.md,
 * except importPrivateKey
 *
 * SPDX-License-Identifier: MIT
 */
package com.mysmartlogon.gidsApplet;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.KeyPair;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.RSAPublicKey;
import javacardx.crypto.Cipher;

/**
 * GIDS applet: entry point of the card, command dispatch and the commands
 * working with the RSA keys. PIN, file and transport handling live in their
 * own classes.
 */
public class GidsApplet extends Applet {

    public static final boolean DEF_PRIVATE_KEY_IMPORT_ALLOWED = true;

    public static final byte INS_PERFORM_SECURITY_OPERATION = (byte) 0x2A;
    public static final byte INS_GENERATE_ASYMMETRIC_KEYPAIR = (byte) 0x47;
    public static final byte INS_PUT_DATA = (byte) 0xDB;
    public static final byte INS_GET_RESPONSE = (byte) 0xC0;

    private static final byte INS_VERIFY = (byte) 0x20;
    private static final byte INS_MANAGE_SECURITY_ENVIRONMENT = (byte) 0x22;
    private static final byte INS_CHANGE_REFERENCE_DATA = (byte) 0x24;
    private static final byte INS_RESET_RETRY_COUNTER = (byte) 0x2C;
    private static final byte INS_ACTIVATE_FILE = (byte) 0x44;
    private static final byte INS_GENERAL_AUTHENTICATE = (byte) 0x87;
    private static final byte INS_SELECT = (byte) 0xA4;
    private static final byte INS_GET_DATA = (byte) 0xCB;
    private static final byte INS_CREATE_FILE = (byte) 0xE0;
    private static final byte INS_DELETE_FILE = (byte) 0xE4;
    private static final byte INS_TERMINATE_DF = (byte) 0xE6;

    // P1 P2 values, taken as one short
    private static final short P1P2_APPLET_DATA = (short) 0x3FFF;
    private static final short P1P2_EF_ATR = (short) 0x2F01;
    private static final short P1P2_PSO_SIGN = (short) 0x9E9A;
    private static final short P1P2_PSO_DECIPHER = (short) 0x8086;

    // P1 of MANAGE SECURITY ENVIRONMENT
    private static final byte MSE_COMPUTE_OR_DECIPHER = (byte) 0x41;
    private static final byte MSE_EXTERNAL_AUTH = (byte) 0x81;
    private static final byte MSE_MUTUAL_AUTH = (byte) 0xC1;
    private static final byte MSE_RESTORE = (byte) 0xF3;

    // algorithm reference used for the authentication keys
    private static final byte ALG_REF_AUTHENTICATION = (byte) 0x02;

    private static final short MASTER_FILE_ID = (short) 0x3F00;

    // identifiers of the PIN status objects
    private static final short PIN_STATUS_FIRST = (short) 0x7F71;
    private static final short PIN_STATUS_LAST = (short) 0x7F73;

    // biggest input the card can pad itself for a signature
    private static final short PKCS1_SIGN_INPUT_MAX = (short) 247;

    private static final byte[] ROOT_FCP = {
        (byte) 0x62, (byte) 0x08,
        (byte) 0x82, (byte) 0x01, (byte) 0x38,
        (byte) 0x8C, (byte) 0x03, (byte) 0x03, (byte) 0x30, (byte) 0x30
    };

    private static final byte[] ROOT_FCI = {
        (byte) 0x61, (byte) 0x12,
        (byte) 0x4F, (byte) 0x0B, (byte) 0xA0, (byte) 0x00, (byte) 0x00, (byte) 0x03, (byte) 0x97,
        (byte) 0x42, (byte) 0x54, (byte) 0x46, (byte) 0x59, (byte) 0x02, (byte) 0x01,
        (byte) 0x73, (byte) 0x03, (byte) 0x40, (byte) 0x01, (byte) 0xC0
    };

    private static final byte[] ROOT_FMD = {
        (byte) 0x64, (byte) 0x09,
        (byte) 0x5F, (byte) 0x2F, (byte) 0x01, (byte) 0x60,
        (byte) 0x7F, (byte) 0x65, (byte) 0x02, (byte) 0x80, (byte) 0x00
    };

    // content of EF.ATR, the last 12 bytes are "MySmartLogon"
    private static final byte[] EF_ATR_CONTENT = {
        (byte) 0x43, (byte) 0x01, (byte) 0xF4,
        (byte) 0x47, (byte) 0x03, (byte) 0x08, (byte) 0x01, (byte) 0x80,
        (byte) 0x46, (byte) 0x0C,
        (byte) 0x4D, (byte) 0x79, (byte) 0x53, (byte) 0x6D, (byte) 0x61, (byte) 0x72,
        (byte) 0x74, (byte) 0x4C, (byte) 0x6F, (byte) 0x67, (byte) 0x6F, (byte) 0x6E
    };

    private GidsPINManager pinManager;
    private GidsFileSystem fs;
    private TransmitManager transmitManager;

    // security environment, lost when the applet is deselected:
    // one slot for the key and one byte for the algorithm reference
    private Object[] envKey;
    private byte[] envAlgorithm;

    // Cards differ: any of these is null when the card does not have the algorithm.
    private Cipher pkcs1Cipher;
    private Cipher rawRsaCipher;
    private Cipher oaepCipher;

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new GidsApplet();
    }

    protected GidsApplet() {
        pinManager = new GidsPINManager();
        transmitManager = new TransmitManager();

        envKey = JCSystem.makeTransientObjectArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
        envAlgorithm = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);

        // No key and no key pair here: they are created when a key is
        // generated, so a card without them still installs the applet.
        pkcs1Cipher = cipherIfAvailable(Cipher.ALG_RSA_PKCS1);
        oaepCipher = cipherIfAvailable(Cipher.ALG_RSA_PKCS1_OAEP);
        rawRsaCipher = cipherIfAvailable(Cipher.ALG_RSA_NOPAD);

        fs = new GidsFileSystem(pinManager, transmitManager, MASTER_FILE_ID, ROOT_FCP, ROOT_FCI, ROOT_FMD);

        register();
    }

    /**
     * Gets a cipher of the card, or null when the card does not know the
     * algorithm. Any other problem stops the installation.
     */
    private static Cipher cipherIfAvailable(byte algorithm) {
        try {
            return Cipher.getInstance(algorithm, false);
        } catch (CryptoException e) {
            if (e.getReason() != CryptoException.NO_SUCH_ALGORITHM) {
                throw e;
            }
        }
        return null;
    }

    public boolean select() {
        transmitManager.ClearFlashBuffer();
        return true;
    }

    public void deselect() {
        pinManager.DeauthenticateAllPin();
    }

    public void process(APDU apdu) {
        if ((apdu.getBuffer()[ISO7816.OFFSET_CLA] & 0x0C) != 0) {
            ISOException.throwIt(ISO7816.SW_SECURE_MESSAGING_NOT_SUPPORTED);
        }

        transmitManager.processChainInitialization(apdu);

        try {
            route(apdu);
        } catch (ISOException e) {
            // 9000 and 61xx are normal ends of a command (a chain or an answer
            // goes on), everything else cancels the chain in progress
            short status = e.getReason();
            if (status != ISO7816.SW_NO_ERROR && (byte) (status >> 8) != (byte) 0x61) {
                transmitManager.AbortChain();
            }
            throw e;
        }
    }

    /**
     * Gives the command to the code in charge of its instruction byte.
     */
    private void route(APDU apdu) {
        byte[] header = apdu.getBuffer();
        if ((header[ISO7816.OFFSET_CLA] & 0xE0) != 0) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        switch (header[ISO7816.OFFSET_INS]) {
        case INS_VERIFY:
            pinManager.processVerify(apdu);
            break;
        case INS_CHANGE_REFERENCE_DATA:
            pinManager.processChangeReferenceData(apdu);
            break;
        case INS_RESET_RETRY_COUNTER:
            pinManager.processResetRetryCounter(apdu);
            break;
        case INS_GENERAL_AUTHENTICATE:
            pinManager.processGeneralAuthenticate(apdu);
            break;

        case INS_SELECT:
            fs.processSelectFile(apdu, selectingApplet());
            break;
        case INS_CREATE_FILE:
            fs.processCreateFile(apdu);
            break;
        case INS_DELETE_FILE:
            fs.processDeleteFile(apdu);
            break;
        case INS_ACTIVATE_FILE:
            fs.processActivateFile(apdu);
            break;
        case INS_TERMINATE_DF:
            terminateRoot(apdu);
            break;

        case INS_GET_DATA:
            getData(apdu);
            break;
        case INS_PUT_DATA:
            putData(apdu);
            break;
        case INS_GET_RESPONSE:
            transmitManager.processGetResponse(apdu);
            break;

        case INS_MANAGE_SECURITY_ENVIRONMENT:
            manageSecurityEnvironment(apdu);
            break;
        case INS_PERFORM_SECURITY_OPERATION:
            performSecurityOperation(apdu);
            break;
        case INS_GENERATE_ASYMMETRIC_KEYPAIR:
            generateKeyPair(apdu);
            break;

        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private static short p1p2(APDU apdu) {
        return Util.getShort(apdu.getBuffer(), ISO7816.OFFSET_P1);
    }

    /**
     * Finds a key from its reference. An unknown reference is reported as invalid data.
     */
    private CRTKeyFile keyFromReference(byte reference) {
        CRTKeyFile found = null;
        try {
            found = fs.findKeyCRT(reference);
        } catch (NotFoundException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        return found;
    }

    /**
     * Reads, in a list of simple TLV objects, the object which has this tag and
     * must hold exactly one byte.
     */
    private static byte oneByteObject(byte[] list, short start, short size, byte tag) {
        try {
            short lengthAt = (short) (UtilTLV.findTag(list, start, size, tag) + 1);
            if (UtilTLV.decodeLengthField(list, lengthAt) == 1) {
                return list[(short) (lengthAt + UtilTLV.getLengthFieldLength(list, lengthAt))];
            }
        } catch (NotFoundException e) {
            // the object is mandatory, see below
        } catch (InvalidArgumentsException e) {
            // broken list, see below
        }
        ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        return 0;
    }

    /**
     * Status for a cryptographic object the card refused to create or to use
     * while a key is generated.
     */
    private static short statusOfKeyFailure(CryptoException e) {
        return (e.getReason() == CryptoException.NO_SUCH_ALGORITHM)
                ? ISO7816.SW_FUNC_NOT_SUPPORTED : ISO7816.SW_UNKNOWN;
    }

    // ---- TERMINATE DF ----

    private void terminateRoot(APDU apdu) {
        if (p1p2(apdu) != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        fs.CheckPermission(pinManager, File.ACL_OP_DF_TERMINATE);
        // No rule at all is not a permission here: GIDS wants the condition
        // to be written in the access mode byte of the root.
        if (!fs.HasAccessRule(File.ACL_OP_DF_TERMINATE)) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        fs.setState(File.STATE_TERMINATED);
    }

    // ---- GET DATA / PUT DATA ----

    private void getData(APDU apdu) {
        short target = p1p2(apdu);
        if (target == P1P2_APPLET_DATA) {
            getAppletData(apdu);
        } else if (target == P1P2_EF_ATR) {
            getEfAtr(apdu);
        } else {
            // a data object of the file system
            fs.processGetData(apdu);
        }
    }

    /**
     * GET DATA 3FFF: a public key or the status of a PIN.
     */
    private void getAppletData(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        byte[] cmd = apdu.getBuffer();

        if (received == 10 && cmd[ISO7816.OFFSET_CDATA] == (byte) 0x70) {
            // 70 08 84 01 <key> A5 03 7F 49 80
            CRTKeyFile key = keyFromReference(cmd[(short) (ISO7816.OFFSET_CDATA + 4)]);
            key.CheckPermission(pinManager, File.ACL_OP_KEY_GETPUBLICKEY);
            sendPublicKey(apdu, key.GetPublicKey());
            return;
        }

        if (received == 4 && Util.getShort(cmd, ISO7816.OFFSET_CDATA) == (short) 0x5C02) {
            short statusId = Util.getShort(cmd, (short) (ISO7816.OFFSET_CDATA + 2));
            if (statusId >= PIN_STATUS_FIRST && statusId <= PIN_STATUS_LAST) {
                pinManager.returnPINStatus(apdu, statusId);
                return;
            }
        }

        ISOException.throwIt(ISO7816.SW_DATA_INVALID);
    }

    /**
     * GET DATA 2F01 with an empty tag list: the whole EF.ATR.
     */
    private void getEfAtr(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        byte[] io = apdu.getBuffer();
        if (received != 2 || Util.getShort(io, ISO7816.OFFSET_CDATA) != (short) 0x5C00) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        short size = (short) EF_ATR_CONTENT.length;
        Util.arrayCopyNonAtomic(EF_ATR_CONTENT, (short) 0, io, (short) 0, size);
        apdu.setOutgoingAndSend((short) 0, size);
    }

    private void putData(APDU apdu) {
        if (p1p2(apdu) == P1P2_APPLET_DATA) {
            importPrivateKey(apdu);
        } else {
            fs.processPutData(apdu);
        }
    }

    // Kept from the previous version of the class: not part of the specification 03.
    private void importPrivateKey(APDU apdu) throws ISOException {
        short recvLen;
        short len = 0, pos = 0;
        short innerPos = 0, innerLen = 0;
        byte[] flash_buf = null;
        byte privKeyRef = -1;
        CRTKeyFile crt = null;

        if( ! DEF_PRIVATE_KEY_IMPORT_ALLOWED) {
            ISOException.throwIt(ErrorCode.SW_COMMAND_NOT_ALLOWED_GENERAL);
        }
        try
        {
            // flash buffer is allocated in the next instruction
            recvLen = transmitManager.doChainingOrExtAPDUFlash(apdu);
            // if these 2 lines are reversed, flash_buf can be null
            flash_buf = transmitManager.GetFlashBuffer();

            try {
                innerPos = UtilTLV.findTag(flash_buf, (short) 0, recvLen, (byte) 0x70);
                innerLen = UtilTLV.decodeLengthField(flash_buf, (short)(innerPos+1));
                innerPos += 1 + UtilTLV.getLengthFieldLength(flash_buf, (short)(innerPos+1));
            } catch (Exception e) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }

            try {
                pos = UtilTLV.findTag(flash_buf, innerPos, innerLen, (byte) 0x84);
                len = UtilTLV.decodeLengthField(flash_buf, (short)(innerPos+1));
                if (len != 1) {
                    ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                }
                privKeyRef = flash_buf[(short) (pos+2)];
            } catch (Exception e) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            try {
                pos = UtilTLV.findTag(flash_buf, innerPos, innerLen, (byte) 0xA5);
                len = UtilTLV.decodeLengthField(flash_buf, (short)(innerPos+1));
            } catch (Exception e) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            if(privKeyRef == -1) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            try {
                crt = fs.findKeyCRT(privKeyRef);
            } catch (NotFoundException e) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }

            crt.CheckPermission(pinManager, File.ACL_OP_KEY_PUTKEY);

            try {
                crt.importKey(flash_buf, pos, len);
            } catch (InvalidArgumentsException e) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            // clear resource and avoid leaking a private key in flash (if the private key is deleted after)
            transmitManager.ClearFlashBuffer();
        } catch(ISOException e) {
            if (e.getReason() != ISO7816.SW_NO_ERROR) {
                // clear resource and avoid leaking a private key in flash (if the private key is deleted after)
                transmitManager.ClearFlashBuffer();
            }
            throw e;
        }

    }

    // ---- public key answer ----

    /**
     * Number of bytes of the shortest BER length field for this length.
     */
    private static short lengthFieldSize(short length) {
        if (length < (short) 128) {
            return (short) 1;
        }
        return (length < (short) 256) ? (short) 2 : (short) 3;
    }

    /**
     * Writes a BER length field and returns the position following it.
     */
    private static short writeLengthField(byte[] out, short pos, short length) {
        if (length >= (short) 256) {
            out[pos++] = (byte) 0x82;
            out[pos++] = (byte) (length >> 8);
        } else if (length >= (short) 128) {
            out[pos++] = (byte) 0x81;
        }
        out[pos++] = (byte) length;
        return pos;
    }

    /**
     * Answers 7F49 { 81 modulus, 82 public exponent }. The answer is empty
     * when the key has no public part yet.
     */
    private void sendPublicKey(APDU apdu, RSAPublicKey publicKey) {
        if (publicKey == null) {
            return;
        }

        transmitManager.ClearRamBuffer();
        byte[] out = transmitManager.GetRamBuffer();

        short modulusSize = (short) (publicKey.getSize() / 8);
        // The size of the exponent is only known by reading it. This first copy
        // is a throw away one: the header and the modulus are written over it.
        short exponentSize = publicKey.getExponent(out, (short) 0);

        short contentSize = (short) (2 + lengthFieldSize(modulusSize) + modulusSize
                + lengthFieldSize(exponentSize) + exponentSize);

        short pos = 0;
        out[pos++] = (byte) 0x7F;
        out[pos++] = (byte) 0x49;
        pos = writeLengthField(out, pos, contentSize);

        out[pos++] = (byte) 0x81;
        pos = writeLengthField(out, pos, modulusSize);
        publicKey.getModulus(out, pos);
        pos += modulusSize;

        out[pos++] = (byte) 0x82;
        pos = writeLengthField(out, pos, exponentSize);
        publicKey.getExponent(out, pos);
        pos += exponentSize;

        transmitManager.sendDataFromRamBuffer(apdu, (short) 0, pos);
    }

    // ---- GENERATE ASYMMETRIC KEY PAIR ----

    private void generateKeyPair(APDU apdu) {
        if (p1p2(apdu) != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }

        short received = apdu.setIncomingAndReceive();
        byte[] cmd = apdu.getBuffer();

        // The data is one object, whatever its tag, wrapping the list we need.
        if (received < 2) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        short lengthAt = (short) (ISO7816.OFFSET_CDATA + 1);
        short wrapperSize = (short) (1 + UtilTLV.getLengthFieldLength(cmd, lengthAt));
        short listSize = 0;
        try {
            listSize = UtilTLV.decodeLengthField(cmd, lengthAt);
        } catch (InvalidArgumentsException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        short listAt = (short) (ISO7816.OFFSET_CDATA + wrapperSize);
        // the list must be inside what was really received
        if (wrapperSize > received || listSize < 0 || listSize > (short) (received - wrapperSize)
                || !UtilTLV.isTLVconsistent(cmd, listAt, listSize)) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }

        byte keyReference = oneByteObject(cmd, listAt, listSize, (byte) 0x83);
        byte mechanism = oneByteObject(cmd, listAt, listSize, (byte) 0x80);

        CRTKeyFile key = keyFromReference(keyReference);
        key.CheckPermission(pinManager, File.ACL_OP_KEY_GENERATE_ASYMETRIC);

        short bits = 0;
        switch (mechanism) {
        case (byte) 0x06:
            bits = (short) 1024;
            break;
        case (byte) 0x07:
            bits = (short) 2048;
            break;
        case (byte) 0x08:
            bits = (short) 3072;
            break;
        case (byte) 0x09:
            bits = (short) 4096;
            break;
        default:
            ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        }

        // A new pair object for each generation, it is not reused. Some cards
        // only complain about a key size when the key is used, so storing the
        // key and building the answer are covered too.
        try {
            KeyPair pair = new KeyPair(KeyPair.ALG_RSA_CRT, bits);
            pair.genKeyPair();
            RSAPublicKey generatedPublic = (RSAPublicKey) pair.getPublic();
            key.SaveKey(generatedPublic, (RSAPrivateCrtKey) pair.getPrivate());
            sendPublicKey(apdu, generatedPublic);
        } catch (CryptoException e) {
            ISOException.throwIt(statusOfKeyFailure(e));
        } catch (SystemException e) {
            // NO_RESOURCE: no memory left for the key
            ISOException.throwIt((e.getReason() == SystemException.NO_RESOURCE)
                    ? ISO7816.SW_FILE_FULL : ISO7816.SW_UNKNOWN);
        }
    }

    // ---- MANAGE SECURITY ENVIRONMENT ----

    private void manageSecurityEnvironment(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        byte[] cmd = apdu.getBuffer();
        if (!UtilTLV.isTLVconsistent(cmd, ISO7816.OFFSET_CDATA, received)) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }

        boolean forAuthentication = false;
        byte algorithm = 0;
        byte keyReference = 0;

        switch (cmd[ISO7816.OFFSET_P1]) {
        case MSE_COMPUTE_OR_DECIPHER:
            algorithm = oneByteObject(cmd, ISO7816.OFFSET_CDATA, received, (byte) 0x80);
            keyReference = oneByteObject(cmd, ISO7816.OFFSET_CDATA, received, (byte) 0x84);
            break;
        case MSE_EXTERNAL_AUTH:
        case MSE_MUTUAL_AUTH:
            forAuthentication = true;
            algorithm = ALG_REF_AUTHENTICATION;
            keyReference = oneByteObject(cmd, ISO7816.OFFSET_CDATA, received, (byte) 0x83);
            break;
        case MSE_RESTORE:
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            break;
        default:
            ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        }

        CRTKeyFile key = keyFromReference(keyReference);
        try {
            // P2 says what the key is going to be used for
            key.CheckUsage(cmd[ISO7816.OFFSET_P2], algorithm);
        } catch (NotFoundException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        key.CheckPermission(pinManager, File.ACL_OP_KEY_MANAGE_SEC_ENV);

        // Everything is checked: only now the environment is changed.
        pinManager.SetKeyReference(forAuthentication ? key : null);
        envKey[0] = key;
        envAlgorithm[0] = algorithm;
    }

    // ---- PERFORM SECURITY OPERATION ----

    /**
     * Private key of the current security environment. The access condition
     * is checked at each use: the PIN may have been lost since the MSE command.
     */
    private RSAPrivateCrtKey envPrivateKey() {
        CRTKeyFile key = (CRTKeyFile) envKey[0];
        if (key == null) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        key.CheckPermission(pinManager, File.ACL_OP_KEY_MANAGE_SEC_ENV);

        RSAPrivateCrtKey privateKey = key.GetPrivateKey();
        if (privateKey == null) {
            // nothing generated or imported in this key yet
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        return privateKey;
    }

    /**
     * Upper half of the algorithm reference: the padding scheme.
     */
    private byte envPadding() {
        return (byte) (envAlgorithm[0] & 0xF0);
    }

    private void performSecurityOperation(APDU apdu) {
        short operation = p1p2(apdu);
        if (operation == P1P2_PSO_SIGN) {
            sign(apdu);
        } else if (operation == P1P2_PSO_DECIPHER) {
            decipher(apdu);
        } else {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    private void sign(APDU apdu) {
        // the key comes first, so a missing PIN is reported before anything else
        RSAPrivateCrtKey privateKey = envPrivateKey();

        byte padding = envPadding();
        boolean paddedByHost = (padding == (byte) 0x10);
        if (!paddedByHost && padding != (byte) 0x50) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        Cipher signer = paddedByHost ? rawRsaCipher : pkcs1Cipher;
        if (signer == null) {
            // the card does not have this algorithm
            ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        }

        byte[] work = transmitManager.GetRamBuffer();
        byte[] input;
        short inputAt;
        short inputSize;
        if (paddedByHost) {
            // a full block, which may need several commands to arrive
            inputSize = transmitManager.doChainingOrExtAPDU(apdu);
            input = work;
            inputAt = 0;
        } else {
            // a digest info, the card adds the PKCS#1 v1.5 padding
            inputSize = apdu.setIncomingAndReceive();
            if (inputSize > PKCS1_SIGN_INPUT_MAX) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            input = apdu.getBuffer();
            inputAt = ISO7816.OFFSET_CDATA;
        }

        short signatureSize = 0;
        try {
            signer.init(privateKey, Cipher.MODE_ENCRYPT);
            signatureSize = signer.doFinal(input, inputAt, inputSize, work, (short) 0);
        } catch (CryptoException e) {
            // ILLEGAL_VALUE: the key cannot process this block (bad size or value)
            ISOException.throwIt((e.getReason() == CryptoException.ILLEGAL_VALUE)
                    ? ISO7816.SW_WRONG_DATA : ISO7816.SW_UNKNOWN);
        }

        transmitManager.sendDataFromRamBuffer(apdu, (short) 0, signatureSize);
    }

    private void decipher(APDU apdu) {
        // the cryptogram, alone, possibly received in several commands
        short cryptogramSize = transmitManager.doChainingOrExtAPDU(apdu);

        Cipher unpadder = null;
        switch (envPadding()) {
        case (byte) 0x80:
            unpadder = oaepCipher;
            break;
        case (byte) 0x40:
            unpadder = pkcs1Cipher;
            break;
        case (byte) 0x00:
            unpadder = rawRsaCipher;
            break;
        default:
            break;
        }
        if (unpadder == null) {
            // unknown padding, or a padding this card does not have
            ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        }

        RSAPrivateCrtKey privateKey = envPrivateKey();
        if (cryptogramSize != (short) (privateKey.getSize() / 8)) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        short clearSize = 0;
        try {
            unpadder.init(privateKey, Cipher.MODE_DECRYPT);
            clearSize = unpadder.doFinal(transmitManager.GetRamBuffer(), (short) 0, cryptogramSize,
                    apdu.getBuffer(), (short) 0);
        } catch (CryptoException e) {
            // wrong padding most of the time
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        apdu.setOutgoingAndSend((short) 0, clearSize);
    }
}
