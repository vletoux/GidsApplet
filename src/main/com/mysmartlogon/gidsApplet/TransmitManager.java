/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 * Copyright (C) 2026  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * Written from the specification docs/cleanroom/spec-04-file-and-transmit.md
 *
 * SPDX-License-Identifier: MIT
 */
/*
 * Handles the data which does not fit in one command or one answer: reception of chained
 * or extended length commands, and emission of an answer in pieces with 61xx / GET RESPONSE.
 */
package com.mysmartlogon.gidsApplet;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;

public class TransmitManager {

    private static final short RAM_BUF_SIZE = (short) 530;

    // Slots of the transient short array.
    private static final byte ST_CHAIN_ACTIVE = 0;
    private static final byte ST_CHAIN_INS = 1;
    private static final byte ST_CHAIN_P1P2 = 2;
    private static final byte ST_RECEIVED = 3;
    private static final byte ST_SEND_KIND = 4;
    // Next byte to send: offset in the working buffer or in the current record.
    private static final byte ST_SEND_POS = 5;
    // End of the range of the working buffer (exclusive).
    private static final byte ST_SEND_END = 6;
    // Current entry when an array of records is sent.
    private static final byte ST_SEND_INDEX = 7;
    private static final byte ST_CACHED_OFFSET = 8;
    private static final short ST_SIZE = (short) 9;

    // Slots of the transient object array.
    private static final byte OBJ_SEND_RECORD = 0;
    private static final byte OBJ_SEND_RECORDS = 1;
    private static final byte OBJ_CACHED_RECORD = 2;
    private static final short OBJ_SIZE = (short) 3;

    // Values of ST_SEND_KIND. Zero is what a deselection leaves.
    private static final short SEND_NOTHING = (short) 0;
    private static final short SEND_RAM = (short) 1;
    private static final short SEND_RECORD = (short) 2;
    private static final short SEND_RECORDS = (short) 3;

    private static final short MAX_SHORT = (short) 0x7FFF;

    private static final short OFFSET_EXT_LC = (short) 5;
    private static final short OFFSET_EXT_CDATA = (short) 7;

    private final byte[] ramBuffer;
    private final short[] st;
    private final Object[] objs;
    // Persistent, only allocated for the import of a large private key.
    private byte[] flashBuffer;

    public TransmitManager() {
        ramBuffer = JCSystem.makeTransientByteArray(RAM_BUF_SIZE, JCSystem.CLEAR_ON_DESELECT);
        st = JCSystem.makeTransientShortArray(ST_SIZE, JCSystem.CLEAR_ON_DESELECT);
        objs = JCSystem.makeTransientObjectArray(OBJ_SIZE, JCSystem.CLEAR_ON_DESELECT);
        flashBuffer = null;
    }

    public byte[] GetRamBuffer() {
        return ramBuffer;
    }

    public byte[] GetFlashBuffer() {
        return flashBuffer;
    }

    public void ClearRamBuffer() {
        Util.arrayFillNonAtomic(ramBuffer, (short) 0, RAM_BUF_SIZE, (byte) 0);
        forgetEmission();
    }

    public void ClearFlashBuffer() {
        if (flashBuffer == null) {
            return;
        }
        if (JCSystem.isObjectDeletionSupported()) {
            flashBuffer = null;
            JCSystem.requestObjectDeletion();
        } else {
            Util.arrayFillNonAtomic(flashBuffer, (short) 0, (short) flashBuffer.length, (byte) 0);
        }
    }

    // APDU.isCommandChainingCLA() is not available in Java Card 2.2.1.
    static boolean isCommandChainingCLA(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        return (buf[ISO7816.OFFSET_CLA] & 0x10) != 0;
    }

    public void AbortChain() {
        if (st[ST_CHAIN_ACTIVE] == 0) {
            return;
        }
        st[ST_CHAIN_ACTIVE] = 0;
        st[ST_CHAIN_INS] = 0;
        st[ST_CHAIN_P1P2] = 0;
        st[ST_RECEIVED] = 0;
        clearCachedRecord();
    }

    // To be called first for every command, before its data is received.
    public void processChainInitialization(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS];
        short p1p2 = Util.getShort(buf, ISO7816.OFFSET_P1);
        boolean chaining = isCommandChainingCLA(apdu);
        boolean active = st[ST_CHAIN_ACTIVE] != 0;

        if (active || chaining) {
            if (ins != GidsApplet.INS_PERFORM_SECURITY_OPERATION
                    && ins != GidsApplet.INS_GENERATE_ASYMMETRIC_KEYPAIR
                    && ins != GidsApplet.INS_PUT_DATA) {
                ISOException.throwIt(ErrorCode.SW_COMMAND_CHAINING_NOT_SUPPORTED);
            }
            if (!active) {
                // First command of a chain.
                st[ST_CHAIN_ACTIVE] = 1;
                st[ST_CHAIN_INS] = ins;
                st[ST_CHAIN_P1P2] = p1p2;
                st[ST_RECEIVED] = 0;
            } else if (st[ST_CHAIN_INS] != ins || st[ST_CHAIN_P1P2] != p1p2) {
                ISOException.throwIt(ErrorCode.SW_COMMAND_NOT_ALLOWED_GENERAL);
            } else if (!chaining) {
                // Last command: the count of bytes received is kept for the reception.
                st[ST_CHAIN_ACTIVE] = 0;
            }
        } else {
            // Plain command: nothing can be left from an older chain.
            st[ST_RECEIVED] = 0;
        }

        // The host did not read the whole answer and moved on.
        if (st[ST_SEND_KIND] == SEND_RAM && remaining() > 0
                && ins != GidsApplet.INS_GET_RESPONSE) {
            ClearRamBuffer();
        }

        if (ins != GidsApplet.INS_PUT_DATA) {
            clearCachedRecord();
        }
    }

    public short doChainingOrExtAPDU(APDU apdu) throws ISOException {
        return receive(apdu, ramBuffer);
    }

    public short doChainingOrExtAPDUFlash(APDU apdu) throws ISOException {
        if (flashBuffer == null) {
            try {
                flashBuffer = new byte[Config.FLASH_BUF_SIZE];
            } catch (SystemException e) {
                if (e.getReason() == SystemException.NO_RESOURCE) {
                    ISOException.throwIt(ISO7816.SW_FILE_FULL);
                }
                ISOException.throwIt(ISO7816.SW_UNKNOWN);
            }
        }
        return receive(apdu, flashBuffer);
    }

    // Appends the data of the command to dest. Returns the total only when the chain is over.
    private short receive(APDU apdu, byte[] dest) {
        byte[] buf = apdu.getBuffer();
        boolean chaining = isCommandChainingCLA(apdu);
        short stored = st[ST_RECEIVED];

        short read = apdu.setIncomingAndReceive();
        short lc = (short) (buf[ISO7816.OFFSET_LC] & 0x00FF);
        short dataOffset = ISO7816.OFFSET_CDATA;
        if (lc == 0 && read > 0) {
            // Extended length: a zero byte, then Lc on two bytes.
            lc = Util.getShort(buf, OFFSET_EXT_LC);
            dataOffset = OFFSET_EXT_CDATA;
        }
        if (lc < 0) {
            ISOException.throwIt(ISO7816.SW_FILE_FULL);
        }

        short left = lc;
        while (read > 0) {
            if (read > (short) (dest.length - stored)) {
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            }
            Util.arrayCopyNonAtomic(buf, dataOffset, dest, stored, read);
            stored += read;
            left -= read;
            if (left <= 0) {
                break;
            }
            read = apdu.receiveBytes(dataOffset);
        }
        if (left != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        if (chaining) {
            // More to come: stop the command here so the caller never sees partial data.
            st[ST_RECEIVED] = stored;
            ISOException.throwIt(ISO7816.SW_NO_ERROR);
        }
        st[ST_RECEIVED] = 0;
        return stored;
    }

    public void processGetResponse(APDU apdu) {
        if (st[ST_SEND_KIND] == SEND_NOTHING) {
            // Nothing pending: empty answer, 9000.
            return;
        }
        sendPiece(apdu);
    }

    public void sendRecord(APDU apdu, Record data) {
        ClearRamBuffer();
        if (data == null) {
            return;
        }
        objs[OBJ_SEND_RECORD] = data;
        st[ST_SEND_POS] = 0;
        st[ST_SEND_KIND] = SEND_RECORD;
        sendPiece(apdu);
    }

    public void sendRecords(APDU apdu, Record[] data) {
        ClearRamBuffer();
        if (data == null) {
            return;
        }
        objs[OBJ_SEND_RECORDS] = data;
        st[ST_SEND_INDEX] = 0;
        st[ST_SEND_POS] = 0;
        st[ST_SEND_KIND] = SEND_RECORDS;
        sendPiece(apdu);
    }

    public void sendDataFromRamBuffer(APDU apdu, short offset, short length) {
        // The data is in the working buffer: do not wipe it.
        forgetEmission();
        if (offset < 0 || length < 0 || offset > RAM_BUF_SIZE
                || length > (short) (RAM_BUF_SIZE - offset)) {
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
        st[ST_SEND_POS] = offset;
        st[ST_SEND_END] = (short) (offset + length);
        st[ST_SEND_KIND] = SEND_RAM;
        sendPiece(apdu);
    }

    public Record returnCachedRecord() {
        return (Record) objs[OBJ_CACHED_RECORD];
    }

    public void setCachedRecord(Record record) {
        objs[OBJ_CACHED_RECORD] = record;
    }

    public short returnCachedOffset() {
        return st[ST_CACHED_OFFSET];
    }

    public void setCachedOffset(short offset) {
        st[ST_CACHED_OFFSET] = offset;
    }

    public void clearCachedRecord() {
        objs[OBJ_CACHED_RECORD] = null;
        st[ST_CACHED_OFFSET] = 0;
    }

    private void forgetEmission() {
        st[ST_SEND_KIND] = SEND_NOTHING;
        st[ST_SEND_POS] = 0;
        st[ST_SEND_END] = 0;
        st[ST_SEND_INDEX] = 0;
        objs[OBJ_SEND_RECORD] = null;
        objs[OBJ_SEND_RECORDS] = null;
        clearCachedRecord();
    }

    private static short dataLength(Record record) {
        byte[] data = record.GetData();
        if (data == null) {
            return 0;
        }
        return (short) data.length;
    }

    // Bytes not sent yet. Capped to 32767 if an array of records holds more.
    private short remaining() {
        short kind = st[ST_SEND_KIND];
        if (kind == SEND_RAM) {
            return (short) (st[ST_SEND_END] - st[ST_SEND_POS]);
        }
        if (kind == SEND_RECORD) {
            return (short) (dataLength((Record) objs[OBJ_SEND_RECORD]) - st[ST_SEND_POS]);
        }
        if (kind == SEND_RECORDS) {
            Record[] records = (Record[]) objs[OBJ_SEND_RECORDS];
            short total = (short) (-st[ST_SEND_POS]);
            for (short i = st[ST_SEND_INDEX]; i < (short) records.length && records[i] != null; i++) {
                short len = dataLength(records[i]);
                if (total > (short) (MAX_SHORT - len)) {
                    return MAX_SHORT;
                }
                total += len;
            }
            return total;
        }
        return 0;
    }

    // Sends as much of the current emission as the host accepts, then 61xx or 9000.
    private void sendPiece(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS];

        short le = apdu.setOutgoing();
        if (le == 0) {
            if (ins == GidsApplet.INS_GENERATE_ASYMMETRIC_KEYPAIR) {
                // The host did not ask for data: everything goes through GET RESPONSE.
                le = 0;
            } else {
                le = (short) 256;
            }
        }

        short left = remaining();
        short count = (left < le) ? left : le;
        if (count < 0) {
            count = 0;
        }
        apdu.setOutgoingLength(count);

        short kind = st[ST_SEND_KIND];
        if (count > 0) {
            if (kind == SEND_RAM) {
                apdu.sendBytesLong(ramBuffer, st[ST_SEND_POS], count);
                st[ST_SEND_POS] = (short) (st[ST_SEND_POS] + count);
            } else if (kind == SEND_RECORD) {
                Record record = (Record) objs[OBJ_SEND_RECORD];
                apdu.sendBytesLong(record.GetData(), st[ST_SEND_POS], count);
                st[ST_SEND_POS] = (short) (st[ST_SEND_POS] + count);
            } else {
                sendFromRecords(apdu, count);
            }
        }

        left = remaining();
        if (left > 0) {
            short sw = ISO7816.SW_BYTES_REMAINING_00;
            if (left < (short) 256) {
                sw = (short) (sw | left);
            }
            ISOException.throwIt(sw);
        }
        ClearRamBuffer();
    }

    // Walks the array record by record, straight from each record: no copy is needed.
    private void sendFromRecords(APDU apdu, short count) {
        Record[] records = (Record[]) objs[OBJ_SEND_RECORDS];
        short index = st[ST_SEND_INDEX];
        short pos = st[ST_SEND_POS];
        while (count > 0 && index < (short) records.length && records[index] != null) {
            short len = dataLength(records[index]);
            short chunk = (short) (len - pos);
            if (chunk > count) {
                chunk = count;
            }
            if (chunk > 0) {
                apdu.sendBytesLong(records[index].GetData(), pos, chunk);
                pos += chunk;
                count -= chunk;
            }
            if (pos >= len) {
                index++;
                pos = 0;
            }
        }
        st[ST_SEND_INDEX] = index;
        st[ST_SEND_POS] = pos;
    }
}
