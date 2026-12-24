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
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.DESKey;
import javacard.security.KeyBuilder;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.RSAPublicKey;

/**
 * \brief class used to store key file
 */
public class CRTKeyFile extends ElementaryFile {

    private final short posCRT;
    private final short lenCRT;

    private RSAPublicKey rsaPublicKey = null;
    private RSAPrivateCrtKey rsaPrivateKey = null;
    private DESKey symmetricKey = null;

    public CRTKeyFile(short fileID, byte[] fileControlInformation, short pos, short len) {
        super(fileID, fileControlInformation);
        posCRT = pos;
        lenCRT = len;
    }

    public static void CheckCRT(byte[] fcp, short pos, short len) throws InvalidArgumentsException {
        if (len < 11 || len > 127) {
            throw InvalidArgumentsException.getInstance();
        }
    }

    /**
     * \brief Tell if the key described by this CRT can be used as an admin key.
     *
     * It is a key with a CRT of type A4 (authentication) whose usage qualifier
     * allows the external or the mutual authentication (bit 8).
     *
     * \param fcp The buffer containing the CRT.
     * \param pos The position of the tag A5.
     */
    public static boolean IsAdminKey(byte[] fcp, short pos) throws InvalidArgumentsException {
        short len = UtilTLV.decodeLengthField(fcp, (short)(pos+1));
        short end;
        pos += 1 + UtilTLV.getLengthFieldLength(fcp, (short)(pos+1));
        end = (short) (pos + len);
        while (pos < end) {
            byte tag = fcp[pos];
            len = UtilTLV.decodeLengthField(fcp, (short)(pos+1));
            pos += 1 + UtilTLV.getLengthFieldLength(fcp, (short)(pos+1));
            if (tag == (byte) 0xA4) {
                try {
                    short usage = UtilTLV.findTag(fcp, pos, len, (byte) 0x95);
                    if (UtilTLV.decodeLengthField(fcp, (short)(usage+1)) == 1
                            && (fcp[(short)(usage+2)] & (byte) 0x80) != 0) {
                        return true;
                    }
                } catch (NotFoundException e) {
                    // no usage qualifier in this template
                }
            }
            pos += len;
        }
        return false;
    }

    void clearContents() {
        if (symmetricKey != null) {
            symmetricKey.clearKey();
            symmetricKey = null;
        }
        if (rsaPublicKey != null) {
            rsaPublicKey.clearKey();
            rsaPublicKey = null;
        }
        if (rsaPrivateKey != null) {
            rsaPrivateKey.clearKey();
            rsaPrivateKey = null;
        }
        if(JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        }
    }

    public void SaveKey(RSAPublicKey publicKey, RSAPrivateCrtKey privateKey) {
        clearContents();
        rsaPublicKey = publicKey;
        rsaPrivateKey = privateKey;
    }

    public RSAPublicKey GetPublicKey() {
        return rsaPublicKey;
    }

    public RSAPrivateCrtKey GetPrivateKey() {
        return rsaPrivateKey;
    }

    public void CheckUsage(byte operation, byte algRef) throws NotFoundException {
        short innerPos = (short) (posCRT+2), pos = 0;
        short innerLen = 0, len = 0;
        // end of the CRT
        short end = (short) (posCRT+2+lenCRT);
        boolean found = false;
        while( !found) {
            // Search the operation tag. If not found, then raise an error
            try {
                innerPos = UtilTLV.findTag(fcp, innerPos, (short) (end - innerPos), operation);
                innerLen = UtilTLV.decodeLengthField(fcp, (short)(innerPos+1));
            } catch (NotFoundException e) {
                throw NotFoundException.getInstance();
            } catch (InvalidArgumentsException e) {
                throw NotFoundException.getInstance();
            }
            try {
                pos = UtilTLV.findTag(fcp, (short) (innerPos+2), innerLen, (byte) 0x80);
                len = UtilTLV.decodeLengthField(fcp, (short)(pos+1));
                if (len != 1) {
                    throw InvalidArgumentsException.getInstance();
                }
                byte ref = fcp[(short) (pos+2)];
                if (algRef == ref) {
                    found = true;
                    break;
                }
            } catch (NotFoundException e) {
                // no algorithm in this template: search the next one
            } catch (InvalidArgumentsException e) {
                throw NotFoundException.getInstance();
            }
            innerPos += 2;
            innerPos += innerLen;
        }
        if (!found) {
            throw NotFoundException.getInstance();
        }
    }

    public void importKey(byte[] buffer, short offset, short length) throws InvalidArgumentsException {
        // focused on A5 tag
        short innerPos = 0, innerLen = 0;
        short pos = 0, len = 0;
        // keytype is missing for symmetric key
        byte keytype = 1;
        byte keyref = 0;
        if (buffer[offset] != (byte) 0xA5) {
            throw InvalidArgumentsException.getInstance();
        }

        innerPos = (short) (offset + 1 + UtilTLV.getLengthFieldLength(buffer, (short) (offset+1)));
        innerLen = UtilTLV.decodeLengthField(buffer, (short) (offset+1));

        try {
            pos = UtilTLV.findTag(buffer, innerPos, innerLen, (byte) 0x83);
            len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
            if (len != 1) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            keytype = buffer[(short) (pos+2)];
        } catch (NotFoundException e) {
            // optional tag: default = symmetric key
        } catch (InvalidArgumentsException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        try {
            pos = UtilTLV.findTag(buffer, innerPos, innerLen, (byte) 0x84);
            len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
            if (len != 1) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            // key ref used to encrypt the imported key
            keyref = buffer[(short) (pos+2)];
            if (keyref != 0) {
                ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
            }
        } catch (NotFoundException e) {
            // optional tag: default = none
        } catch (InvalidArgumentsException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }

        try {
            pos = UtilTLV.findTag(buffer, innerPos, innerLen, (byte) 0x87);
            len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));

            pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
            // the key must be inside the buffer
            CheckInside(pos, len, (short) buffer.length);
            if (keytype == 1) {
                importSymmetricKey(buffer, pos, len);
            } else if (keytype == 2) {
                importRsaKey(buffer, pos, len);
            } else {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
        } catch (ISOException e) {
            // the import has chosen its status word (key size not supported, memory full ...): keep it
            ReleaseFailedImport();
            throw e;
        } catch (Exception e) {
            ReleaseFailedImport();
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }

    }

    /**
     * \brief Free the key objects of an import which did not succeed.
     *
     * They are not referenced anymore but they stay in the persistent memory
     * until the next collection.
     */
    private static void ReleaseFailedImport() {
        if(JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        }
    }

    /**
     * \brief Check that a value does not go past the end of the data it is in.
     */
    private static void CheckInside(short pos, short len, short end) throws InvalidArgumentsException {
        if (pos < 0 || len < 0 || pos > end || len > (short) (end - pos)) {
            throw InvalidArgumentsException.getInstance();
        }
    }

    private void importRsaKey(byte[] buffer, short offset, short length) throws InvalidArgumentsException {

        short pos = offset;
        short len = 0;
        short end = (short) (offset + length);
        RSAPrivateCrtKey rsaPrKey = null;
        RSAPublicKey rsaPuKey = null;
        if (buffer[pos] != 0x30) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        if (len > (short) (length +2)) {
            throw InvalidArgumentsException.getInstance();
        }
        // version; len=1 ; value = 0
        if (buffer[pos++] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        if (buffer[pos++] != 0x01) {
            throw InvalidArgumentsException.getInstance();
        }
        if (buffer[pos++] != 0x00) {
            throw InvalidArgumentsException.getInstance();
        }
        // modulus
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        if ((len & 0x0F) == (byte) 1 && buffer[pos] == 0) {
            len -= 1;
            pos++;
        }
        short keysize = (short) (len * 8);
        try {
            rsaPrKey = (RSAPrivateCrtKey) KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_CRT_PRIVATE, keysize, false);
            rsaPuKey = (RSAPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PUBLIC, keysize, false);
        } catch(CryptoException e) {
            // the card does not have this key size
            ThrowAllocationError(e.getReason() == CryptoException.NO_SUCH_ALGORITHM);
        } catch(SystemException e) {
            ThrowAllocationError(false);
        }
        rsaPuKey.setModulus(buffer, pos, len);
        pos += len;
        // public exponent
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);

        rsaPuKey.setExponent(buffer, pos, len);
        pos += len;
        // private exponent
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        pos += len;
        // P
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        // the minidriver may prepend a 00 before (len = len+1) and the javacards don't like it => remove the 00
        if ((len & 0x0F) == (byte) 1 && buffer[pos] == 0) {
            len -= 1;
            pos++;
        }
        // one byte too small?
        if ((len & 0x0F) == (byte) 0x0F) {
            len += 1;
            pos--;
            buffer[pos] = (byte) 0x00;
        }
        // a component refused by the card ends in SW_DATA_INVALID (see importKey)
        rsaPrKey.setP(buffer, pos, len);
        pos += len;
        // Q
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        if ((len & 0x0F) == (byte) 1 && buffer[pos] == 0) {
            len -= 1;
            pos++;
        }
        if ((len & 0x0F) == (byte) 0x0F) {
            len += 1;
            pos--;
            buffer[pos] = (byte) 0x00;
        }
        rsaPrKey.setQ(buffer, pos, len);
        pos += len;
        // d mod p-1
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        if (((len & 0x0F) == (byte) 0x01) && (buffer[pos] == 0)) {
            len -= 1;
            pos++;
        }
        if ((len & 0x0F) == (byte) 0x0F) {
            len += 1;
            pos--;
            buffer[pos] = (byte) 0x00;
        }
        rsaPrKey.setDP1(buffer, pos, len);
        pos += len;
        // d mod q-1
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        if ((len & 0x0F) == (byte) 1 && buffer[pos] == 0) {
            len -= 1;
            pos++;
        }
        if ((len & 0x0F) == (byte) 0x0F) {
            len += 1;
            pos--;
            buffer[pos] = (byte) 0x00;
        }
        rsaPrKey.setDQ1(buffer, pos, len);
        pos += len;
        // q-1 mod p
        if (buffer[pos] != 0x02) {
            throw InvalidArgumentsException.getInstance();
        }
        len = UtilTLV.decodeLengthField(buffer, (short)(pos+1));
        pos += 1 + UtilTLV.getLengthFieldLength(buffer, (short)(pos+1));
        CheckInside(pos, len, end);
        if ((len & 0x0F) == (byte) 1 && buffer[pos] == 0) {
            len -= 1;
            pos++;
        }
        if ((len & 0x0F) == (byte) 0x0F) {
            len += 1;
            pos--;
            buffer[pos] = (byte) 0x00;
        }
        rsaPrKey.setPQ(buffer, pos, len);
        pos += len;

        if(rsaPrKey.isInitialized()) {
            // If the key is usable, it MUST NOT remain in buf.
            Util.arrayFillNonAtomic(buffer, offset, length, (byte)0x00);
            clearContents();
            this.rsaPublicKey = rsaPuKey;
            this.rsaPrivateKey = rsaPrKey;
            if(JCSystem.isObjectDeletionSupported()) {
                JCSystem.requestObjectDeletion();
            }

        } else {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
    }

    /**
     * \brief Status word when a key object cannot be created.
     *
     * \param notSupported true if the card does not have the algorithm or the key size.
     *			Else the memory is considered as full.
     */
    private static void ThrowAllocationError(boolean notSupported) {
        if (notSupported) {
            ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
        }
        ISOException.throwIt(ISO7816.SW_FILE_FULL);
    }

    private void importSymmetricKey(byte[] buffer, short offset, short length) {
        // only a 3DES key with 3 keys can be used by GENERAL AUTHENTICATE
        if (length != (short) 24) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        if (symmetricKey == null) {
            // a key object and not a byte array: the platform protects it
            // the previous key, if any, is kept if the allocation fails
            try {
                symmetricKey = (DESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_3KEY, false);
            } catch(CryptoException e) {
                // the card does not have 3DES
                ThrowAllocationError(e.getReason() == CryptoException.NO_SUCH_ALGORITHM);
            } catch(SystemException e) {
                ThrowAllocationError(false);
            }
        }
        symmetricKey.setKey(buffer, offset);
        // the key MUST NOT remain in buf
        Util.arrayFillNonAtomic(buffer, offset, length, (byte)0x00);
    }

    /**
     * \brief Get the symmetric key of this file.
     *
     * \throw ISOException SW_CONDITIONS_NOT_SATISFIED if no key has been imported.
     */
    public DESKey GetSymmetricKey() {
        if (symmetricKey == null || !symmetricKey.isInitialized()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        return symmetricKey;
    }
}
