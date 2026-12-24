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
 * Small helpers to walk a list of simple TLV objects (one tag byte, a length
 * field, the value), as found in the file control parameters.
 */
package com.mysmartlogon.gidsApplet;

import javacard.framework.Util;

public class UtilTLV {

    private static final byte LEN_ONE_MORE_BYTE = (byte) 0x81;
    private static final byte LEN_TWO_MORE_BYTES = (byte) 0x82;

    // returned by readLength when the field cannot be used
    private static final short BAD_LENGTH = (short) -1;

    private UtilTLV() {
    }

    /*
     * Reads the length field at "at" without ever touching a byte at or after
     * "limit". Gives BAD_LENGTH when the field is cut short, when its first
     * byte is not one we accept (zero included) or when the value does not
     * fit in a positive short.
     */
    private static short readLength(byte[] buf, short at, short limit) {
        if (at < 0 || at >= limit) {
            return BAD_LENGTH;
        }
        short room = (short) (limit - at);
        byte lead = buf[at];
        if (lead > 0) {
            // 0x01..0x7F: the byte is the length
            return lead;
        }
        if (lead == LEN_ONE_MORE_BYTE) {
            if (room < 2) {
                return BAD_LENGTH;
            }
            return (short) (buf[(short) (at + 1)] & 0x00FF);
        }
        if (lead == LEN_TWO_MORE_BYTES) {
            if (room < 3) {
                return BAD_LENGTH;
            }
            short wide = Util.getShort(buf, (short) (at + 1));
            // above 0x7FFF shows up as a negative short
            return (wide < 0) ? BAD_LENGTH : wide;
        }
        return BAD_LENGTH;
    }

    /*
     * Value of the length field found at offset.
     * A zero length is refused on purpose, callers count on it.
     */
    public static short decodeLengthField(byte[] buf, short offset) throws InvalidArgumentsException {
        short value = readLength(buf, offset, (short) buf.length);
        if (value < 0) {
            throw InvalidArgumentsException.getInstance();
        }
        return value;
    }

    /* Number of bytes taken by the length field found at offset. */
    public static short getLengthFieldLength(byte[] buf, short offset) {
        switch (buf[offset]) {
        case LEN_TWO_MORE_BYTES:
            return (short) 3;
        case LEN_ONE_MORE_BYTE:
            return (short) 2;
        default:
            return (short) 1;
        }
    }

    /* Number of bytes the length field will take once "length" is encoded. */
    public static short getEncodingLengthFieldLength(short length) throws InvalidArgumentsException {
        if (length < 0) {
            throw InvalidArgumentsException.getInstance();
        }
        if (length < (short) 128) {
            return (short) 1;
        }
        if (length < (short) 256) {
            return (short) 2;
        }
        return (short) 3;
    }

    /*
     * Looks for the first object carrying "tag" in the list and gives the
     * position of its tag byte. We jump from object to object, so nested
     * objects and value bytes are never mistaken for a tag.
     */
    public static short findTag(byte[] tlv, short tlvOffset, short tlvLength, byte tag)
            throws NotFoundException, InvalidArgumentsException {
        short stop = (short) (tlvOffset + tlvLength);
        short cursor = tlvOffset;

        // an object needs at least a tag and one length byte
        while (cursor >= tlvOffset && (short) (stop - cursor) >= 2) {
            if (tlv[cursor] == tag) {
                return cursor;
            }
            short lengthAt = (short) (cursor + 1);
            short valueSize = readLength(tlv, lengthAt, stop);
            if (valueSize < 0) {
                throw InvalidArgumentsException.getInstance();
            }
            short valueAt = (short) (lengthAt + getLengthFieldLength(tlv, lengthAt));
            if (valueSize > (short) (stop - valueAt)) {
                // this object runs past the end, nothing can follow it
                break;
            }
            cursor = (short) (valueAt + valueSize);
        }
        throw NotFoundException.getInstance();
    }

    /*
     * Tells whether the area is made of complete objects only, the last one
     * finishing on the last byte of the area.
     */
    public static boolean isTLVconsistent(byte[] tlv, short offset, short length) {
        if (tlv == null || offset < 0 || length < 0) {
            return false;
        }
        if (offset > (short) tlv.length || length > (short) (tlv.length - offset)) {
            return false;
        }
        short stop = (short) (offset + length);
        short cursor = offset;

        while (cursor != stop) {
            // skip the tag, then the length field must be readable
            short lengthAt = (short) (cursor + 1);
            short valueSize = readLength(tlv, lengthAt, stop);
            if (valueSize < 0) {
                return false;
            }
            short valueAt = (short) (lengthAt + getLengthFieldLength(tlv, lengthAt));
            if (valueSize > (short) (stop - valueAt)) {
                return false;
            }
            cursor = (short) (valueAt + valueSize);
        }
        return true;
    }

    /* returns 0 or the size of the BERTLV structure */
    public static short CheckBERTLV(byte[] buf, short offset, short len) {
        short size = 0;
        short sizeforsize = 0;
        short i = 1;
        short totalsize = 0;

        if ((buf[offset] & 0x1F) != 0x1F) {
            // simplified tag
        } else {
            // tag start with all 5 last bits to 1
            // skip the tag
            while (((buf[(short) (offset + i)] & 0x80) != 0) && i < len) {
                i++;
            }
            // pass the last byte of the tag
            i+=1;
        }
        if ((short) (i+1) >len) {
            return 0;
        }
        // check the size
        if ((buf[(short) (offset + i)] & 0x80) != 0) {
            // size encoded in many bytes
            sizeforsize = (short) (buf[(short) (offset + i)] & 0x7F);
            if ((short) (i+1+sizeforsize) >len) {
                return 0;
            }
            if (sizeforsize > (short) 2) {
                // more than two bytes for encoding => not something than we can handle
                return 0;
            } else if (sizeforsize == (short) 1) {
                if ((short) (offset + i + 1 + sizeforsize) > len) {
                    return 0;
                }
                size = Util.makeShort((byte) 0,buf[(short) (offset + i + 1)]);
            } else if (sizeforsize == 2) {
                totalsize = (short) (i + 1 + sizeforsize + size);
                if ((short) (offset + i + 1 + sizeforsize) > len) {
                    return (short) 0;
                }
                size = Util.getShort(buf, (short) (offset + i + 1));
            }
        } else {
            // size encode in one byte
            size = Util.makeShort((byte) 0,buf[(short) (offset + i)]);
        }
        totalsize = (short) (i + 1 + sizeforsize + size);
        if (totalsize < (short) 240 && (short) (offset +  totalsize) > len) {
            return (short) 0;
        }
        return totalsize;
    }


    public static boolean IsBERTLVTagEqual(byte[] tag, short offset, short length, byte[] value) {
        short i = 1;
        // first byte contains the class description
        if (tag[offset] != value[(short)0]) {
            return false;
        }
        // simplified tag
        if ((value[(short) 0] & 0x1F ) != 0x1F) {
            return true;
        }
        // subsequent bytes starts by 1xxxxxxx until the last byte 0xxxxxxx
        while(((short) (offset + i) < length) && (tag[(short) (offset+i)] == value[i]) && ((value[i] & 0x80) != 0)) {
            i++;
        }
        // check if the loop stopped because of 0xxxxxxx or an error
        if (((short) (offset + i + 1) <= length) && (tag[(short) (offset+i)] == value[i])) {
            return true;
        }
        return false;
    }

    /* input data is supposed to have been validaded before */
    public static short GetBERTLVDataLen(byte[] buf, short offset, short len) {
        short size = 0;
        short sizeforsize = 0;
        short i = 1;

        if ((buf[offset] & 0x1F) != 0x1F) {
            // simplified tag
        } else {
            // tag start with all 5 last bits to 1
            // skip the tag
            while (((buf[(short) (offset + i)] & 0x80) != 0) && ((short)(i+offset)) < len) {
                i++;
            }
            // pass the last byte of the tag
            i+=1;
        }
        // check the size
        if ((buf[(short) (offset + i)] & 0x80) != 0) {
            // size encoded in many bytes
            sizeforsize = (short) (buf[(short) (offset + i)] & 0x7F);
            if (sizeforsize > 2) {
                // more than two bytes for encoding => not something than we can handle
                return 0;
            } else if (sizeforsize == 1) {
                size = Util.makeShort((byte) 0,buf[(short) (offset + i + 1)]);
            } else if (sizeforsize == 2) {
                size = Util.getShort(buf, (short) (offset + i + 1));
            }
        } else {
            // size encode in one byte
            size = Util.makeShort((byte) 0,buf[(short) (offset + i)]);
        }
        return size;
    }
}
