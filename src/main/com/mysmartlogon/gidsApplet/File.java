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
 * Base class of every file of the card: identifier, parent directory, file control
 * parameters, life cycle state and the check of the access rules.
 */
package com.mysmartlogon.gidsApplet;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;

public abstract class File {

    // Operation bits of the access mode byte. The meaning depends on the kind of file.
    public static final byte ACL_OP_DF_DELETE_CHILD = (byte) 0x01;
    public static final byte ACL_OP_EF_READ = (byte) 0x01;
    public static final byte ACL_OP_DO_GET_DATA = (byte) 0x01;
    public static final byte ACL_OP_KEY_GETPUBLICKEY = (byte) 0x01;

    public static final byte ACL_OP_DF_CREATE_EF = (byte) 0x02;
    public static final byte ACL_OP_EF_UPDATE = (byte) 0x02;
    public static final byte ACL_OP_DO_PUT_DATA = (byte) 0x02;
    public static final byte ACL_OP_KEY_PUTKEY = (byte) 0x02;

    public static final byte ACL_OP_DF_CREATE_DF = (byte) 0x04;
    public static final byte ACL_OP_EF_WRITE = (byte) 0x04;
    public static final byte ACL_OP_KEY_MANAGE_SEC_ENV = (byte) 0x04;

    public static final byte ACL_OP_DF_DEACTIVATE = (byte) 0x08;
    public static final byte ACL_OP_EF_DEACTIVATE = (byte) 0x08;
    public static final byte ACL_OP_KEY_GENERATE_ASYMETRIC = (byte) 0x08;

    public static final byte ACL_OP_DF_ACTIVATE = (byte) 0x10;
    public static final byte ACL_OP_EF_ACTIVATE = (byte) 0x10;

    public static final byte ACL_OP_DF_TERMINATE = (byte) 0x20;
    public static final byte ACL_OP_EF_TERMINATE = (byte) 0x20;

    public static final byte ACL_OP_DF_DELETE_SELF = (byte) 0x40;
    public static final byte ACL_OP_EF_DELETE = (byte) 0x40;

    // Life cycle status byte (ISO 7816-4).
    public static final byte STATE_CREATION = (byte) 0x01;
    public static final byte STATE_INITIALISATION = (byte) 0x03;
    public static final byte STATE_OPERATIONAL_ACTIVATED = (byte) 0x07;
    public static final byte STATE_OPERATIONAL_DEACTIVATED = (byte) 0x06;
    public static final byte STATE_TERMINATED = (byte) 0x0F;

    private static final byte TAG_SECURITY_ATTRIBUTE_COMPACT = (byte) 0x8C;
    private static final short NO_SECURITY_ATTRIBUTE = (short) -1;

    private final short fileID;
    private DedicatedFile parentDF;
    final byte[] fcp;
    // Offset of the access mode byte in fcp, or NO_SECURITY_ATTRIBUTE.
    private final short accessModeOffset;
    private byte state;

    public File(short fileID, byte[] fileControlParameter) {
        this.fileID = fileID;
        this.parentDF = null;
        this.fcp = fileControlParameter;
        this.state = STATE_CREATION;
        this.accessModeOffset = locateAccessMode(fileControlParameter);
    }

    // Looks for the object 8C inside the FCP. Any problem means "no security attribute".
    private static short locateAccessMode(byte[] fcp) {
        try {
            // fcp[0] is the outer tag, its length field starts at 1.
            short listLength = UtilTLV.decodeLengthField(fcp, (short) 1);
            short listOffset = (short) (1 + UtilTLV.getLengthFieldLength(fcp, (short) 1));
            short tagOffset = UtilTLV.findTag(fcp, listOffset, listLength, TAG_SECURITY_ATTRIBUTE_COMPACT);
            // One length byte, then the access mode byte.
            short amOffset = (short) (tagOffset + 2);
            if (amOffset >= (short) fcp.length || fcp[(short) (tagOffset + 1)] == (byte) 0) {
                return NO_SECURITY_ATTRIBUTE;
            }
            return amOffset;
        } catch (Exception e) {
            // tag absent, malformed list, null or truncated array
            return NO_SECURITY_ATTRIBUTE;
        }
    }

    public short getFileID() {
        return fileID;
    }

    public DedicatedFile getParentDF() {
        return parentDF;
    }

    public void setParentDF(DedicatedFile parent) {
        this.parentDF = parent;
    }

    public final byte[] getFileControlParameter() {
        return fcp;
    }

    public final byte getState() {
        return state;
    }

    public final void setState(byte state) {
        this.state = state;
    }

    // Wipe what the file holds.
    abstract void clearContents();

    public boolean HasAccessRule(byte flag_operation) {
        if (accessModeOffset == NO_SECURITY_ATTRIBUTE) {
            return false;
        }
        return (fcp[accessModeOffset] & flag_operation & 0x7F) != 0;
    }

    public void CheckPermission(GidsPINManager pinManager, byte flag_operation) {
        // Step 1: what the life cycle state allows.
        if (state == STATE_CREATION) {
            if (this instanceof ApplicationFile) {
                // Nothing is protected while the application is being created.
                return;
            } else if (this instanceof DedicatedFile) {
                if (flag_operation != ACL_OP_DF_ACTIVATE) {
                    ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                }
            } else if (this instanceof ElementaryFile) {
                if (flag_operation != ACL_OP_EF_ACTIVATE) {
                    ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                }
            }
        } else if (state == STATE_TERMINATED) {
            if (this instanceof ApplicationFile) {
                ISOException.throwIt(ErrorCode.SW_TERMINATION_STATE);
            } else if (this instanceof DedicatedFile) {
                if (flag_operation != ACL_OP_DF_DELETE_SELF) {
                    ISOException.throwIt(ErrorCode.SW_TERMINATION_STATE);
                }
            } else if (this instanceof ElementaryFile) {
                if (flag_operation != ACL_OP_EF_DELETE) {
                    ISOException.throwIt(ErrorCode.SW_TERMINATION_STATE);
                }
            }
        }

        // Step 2: the access rule of the compact security attribute.
        if (accessModeOffset == NO_SECURITY_ATTRIBUTE) {
            return;
        }
        byte accessMode = fcp[accessModeOffset];
        if ((accessMode & flag_operation & 0x7F) == 0) {
            return;
        }
        // The conditions follow the access mode byte, bit 40 first, bit 01 last,
        // and only for the bits which are set.
        short conditionOffset = (short) (accessModeOffset + 1);
        for (short mask = (short) 0x40; mask != 0; mask = (short) (mask >> 1)) {
            if ((accessMode & mask) == 0) {
                continue;
            }
            if ((flag_operation & mask) != 0) {
                break;
            }
            conditionOffset++;
        }
        if (conditionOffset >= (short) fcp.length) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        pinManager.CheckACL(fcp[conditionOffset]);
    }
}
