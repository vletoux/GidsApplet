/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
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

package com.mysmartlogon.gidsApplet;

import javacard.framework.*;

/**
 * The root of the file tree and the handler of the file commands.
 * The members up to processCreateFile have been written from the
 * specification docs/cleanroom/spec-02-file-system.md
 */
public class GidsFileSystem extends ApplicationFile {
    private TransmitManager transmitManager = null;
    public static final short AFDID = 0x3FFF;

    private GidsPINManager pinManager = null;
    public GidsFileSystem(GidsPINManager pinManager, TransmitManager transmitManager, short fileID, byte[] fileControlParameter, byte[] fileControlInformation, byte[] fileManagementData) {
        super(fileID, fileControlParameter, fileControlInformation, fileManagementData);
        initSelection();
        this.pinManager = pinManager;
        this.transmitManager = transmitManager;
        // file system is in creation state
    }


    /** Position of the current directory in the selection array. */
    private static final byte SEL_DIRECTORY = 0;
    /** Position of the current elementary file in the selection array. */
    private static final byte SEL_ELEMENTARY = 1;

    /** Bits of P2 telling what SELECT has to answer. */
    private static final byte P2_ANSWER_MASK = (byte) 0x0C;

    /**
     * What is selected now. Transient, so it is forgotten at reset and when
     * the applet is deselected. A null directory means the root.
     */
    private Object[] selection;

    /**
     * Allocate the memory of the selection. Called once by the constructor.
     */
    private void initSelection() {
        selection = JCSystem.makeTransientObjectArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
    }

    /**
     * The current directory. It is the root when nothing else was selected.
     */
    public DedicatedFile getCurrentlySelectedDF() {
        Object directory = selection[SEL_DIRECTORY];
        if (directory == null) {
            return this;
        }
        return (DedicatedFile) directory;
    }

    /**
     * The current elementary file, or null.
     */
    public ElementaryFile getCurrentlySelectedEF() {
        return (ElementaryFile) selection[SEL_ELEMENTARY];
    }

    /**
     * Make a file the current selection. null goes back to the root.
     */
    public void selectFile(File file) {
        if (file == null || file == this) {
            // the root is stored as "nothing"
            selection[SEL_DIRECTORY] = null;
            selection[SEL_ELEMENTARY] = null;
        } else if (file instanceof DedicatedFile) {
            selection[SEL_DIRECTORY] = file;
            selection[SEL_ELEMENTARY] = null;
        } else if (file instanceof ElementaryFile) {
            // an elementary file is always selected together with its directory
            DedicatedFile owner = file.getParentDF();
            selection[SEL_DIRECTORY] = (owner == this) ? null : owner;
            selection[SEL_ELEMENTARY] = file;
        }
    }

    /**
     * Select the directory having this identifier.
     */
    public void setCurrentlySelectedDF(short fileID) throws NotFoundException {
        selectFile(findFile(fileID, DedicatedFile.SPECIFY_DF));
    }

    /**
     * Select the elementary file having this identifier.
     */
    public void setCurrentlyselectedEF(short fileID) throws NotFoundException {
        selectFile(findFile(fileID, DedicatedFile.SPECIFY_EF));
    }

    /**
     * Look for a file in the whole tree. flag restricts the kind of file.
     */
    public File findFile(short fileID, byte flag) throws NotFoundException {
        // the root is a directory and is not one of its own children
        if (fileID == getFileID() && flag != DedicatedFile.SPECIFY_EF) {
            return this;
        }
        return findChildrenRec(fileID, flag);
    }

    /**
     * Look for a directory by its name, starting with the root itself.
     */
    public DedicatedFile findDedicatedFileByName(byte[] dfName, short nameOffset, short nameLength) throws NotFoundException {
        if (isName(dfName, nameOffset, nameLength)) {
            return this;
        }
        return findDedicatedFileByNameRec(dfName, nameOffset, nameLength);
    }

    /**
     * Look for a key by its reference. The key number keyID is kept in the
     * elementary file B0xx where xx is keyID.
     */
    public CRTKeyFile findKeyCRT(byte keyID) throws NotFoundException {
        File candidate = findFile(Util.makeShort((byte) 0xB0, keyID), DedicatedFile.SPECIFY_EF);
        if (!(candidate instanceof CRTKeyFile)) {
            throw NotFoundException.getInstance();
        }
        return (CRTKeyFile) candidate;
    }

    /**
     * Put a file in the current directory.
     */
    public void addFile(File file) throws NotEnoughSpaceException {
        DedicatedFile directory = getCurrentlySelectedDF();
        directory.addChildren(file);
        file.setParentDF(directory);
    }

    /**
     * Check the description received in CREATE FILE and build the file.
     * The file is not put in the tree here. Nothing is allocated before
     * every check has passed.
     */
    public File getSafeFile(byte[] fci, short offset, short length) throws ISOException, InvalidArgumentsException, NotFoundException {
        // the description has to be inside the array
        if (offset < 0 || length < 1 || offset >= (short) fci.length
                || length > (short) (fci.length - offset)) {
            throw InvalidArgumentsException.getInstance();
        }

        // one object, FCP (62) or FCI (6F)
        if (fci[offset] != (byte) 0x62 && fci[offset] != (byte) 0x6F) {
            throw NotFoundException.getInstance();
        }

        // its length must cover exactly what follows
        if (length < 2) {
            throw InvalidArgumentsException.getInstance();
        }
        short headerSize = (short) (1 + UtilTLV.getLengthFieldLength(fci, (short) (offset + 1)));
        if (headerSize > length) {
            throw InvalidArgumentsException.getInstance();
        }
        short innerStart = (short) (offset + headerSize);
        short innerSize = (short) (length - headerSize);
        if (UtilTLV.decodeLengthField(fci, (short) (offset + 1)) != innerSize
                || !UtilTLV.isTLVconsistent(fci, innerStart, innerSize)) {
            throw InvalidArgumentsException.getInstance();
        }

        // file identifier, two bytes
        short idTag = UtilTLV.findTag(fci, innerStart, innerSize, (byte) 0x83);
        if (valueSizeAt(fci, idTag) != 2) {
            throw InvalidArgumentsException.getInstance();
        }
        short newFileID = Util.getShort(fci, valueStartAt(fci, idTag));
        if (isFileIDUsed(newFileID)) {
            throw InvalidArgumentsException.getInstance();
        }

        // file descriptor, its first byte says what we have to build
        short descriptorTag = UtilTLV.findTag(fci, innerStart, innerSize, (byte) 0x82);
        short descriptorSize = valueSizeAt(fci, descriptorTag);
        if (descriptorSize < 1 || descriptorSize > 6) {
            throw InvalidArgumentsException.getInstance();
        }
        byte kind = fci[valueStartAt(fci, descriptorTag)];

        if (kind == (byte) 0x39) {
            // BER-TLV file
            getCurrentlySelectedDF().CheckPermission(pinManager, File.ACL_OP_DF_CREATE_EF);
            return new BerTlvFile(newFileID, privateCopy(fci, offset, length));
        }

        if (kind == (byte) 0x18) {
            // key: it needs its control reference template
            short crtTag = findTagOrInvalid(fci, innerStart, innerSize, (byte) 0xA5);
            short crtSize = valueSizeAt(fci, crtTag);
            CRTKeyFile.CheckCRT(fci, crtTag, crtSize);
            getCurrentlySelectedDF().CheckPermission(pinManager, File.ACL_OP_DF_CREATE_EF);
            // once the card is in use, only the administrator adds an admin key
            if (getState() == File.STATE_OPERATIONAL_ACTIVATED && CRTKeyFile.IsAdminKey(fci, crtTag)) {
                pinManager.CheckACL((byte) 0xA0);
            }
            return new CRTKeyFile(newFileID, privateCopy(fci, offset, length),
                                  (short) (crtTag - offset), crtSize);
        }

        throw InvalidArgumentsException.getInstance();
    }

    /** Length of the value of the simple TLV whose tag byte is at tagPos. */
    private short valueSizeAt(byte[] tlv, short tagPos) throws InvalidArgumentsException {
        return UtilTLV.decodeLengthField(tlv, (short) (tagPos + 1));
    }

    /** Position of the value of the simple TLV whose tag byte is at tagPos. */
    private short valueStartAt(byte[] tlv, short tagPos) {
        short lengthPos = (short) (tagPos + 1);
        return (short) (lengthPos + UtilTLV.getLengthFieldLength(tlv, lengthPos));
    }

    /** Same as UtilTLV.findTag, but a missing tag is an invalid argument. */
    private short findTagOrInvalid(byte[] tlv, short start, short size, byte tag) throws InvalidArgumentsException {
        short found = -1;
        try {
            found = UtilTLV.findTag(tlv, start, size, tag);
        } catch (NotFoundException e) {
            throw InvalidArgumentsException.getInstance();
        }
        return found;
    }

    /** Tell if a file of the tree, root included, has this identifier. */
    private boolean isFileIDUsed(short fileID) {
        try {
            findFile(fileID, DedicatedFile.SPECIFY_ANY);
        } catch (NotFoundException e) {
            return false;
        }
        return true;
    }

    /** Persistent copy of a description lying in the APDU buffer. */
    private byte[] privateCopy(byte[] source, short start, short size) {
        byte[] kept = new byte[size];
        Util.arrayCopyNonAtomic(source, start, kept, (short) 0, size);
        return kept;
    }

    /**
     * SELECT (INS A4). selectingApplet is true when the platform is
     * selecting the applet: the root is then selected without reading
     * the command data.
     */
    public void processSelectFile(APDU apdu, boolean selectingApplet) throws ISOException {
        byte[] apduBuffer = apdu.getBuffer();
        byte answerChoice = (byte) (apduBuffer[ISO7816.OFFSET_P2] & P2_ANSWER_MASK);
        File target = this;

        if (!selectingApplet) {
            if (answerChoice != apduBuffer[ISO7816.OFFSET_P2]) {
                // a bit outside of the answer choice is set
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            byte method = apduBuffer[ISO7816.OFFSET_P1];
            short received = apdu.setIncomingAndReceive();
            try {
                if (method == (byte) 0x00) {
                    target = fileFromIdentifier(apduBuffer, received);
                } else if (method == (byte) 0x04) {
                    target = findDedicatedFileByName(apduBuffer, ISO7816.OFFSET_CDATA, received);
                } else {
                    ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                }
            } catch (NotFoundException e) {
                ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
            }
        }

        selectFile(target);

        byte[] answer = null;
        switch (answerChoice) {
        case (byte) 0x00:
            // file control information, only applications have one
            if (target instanceof ApplicationFile) {
                answer = ((ApplicationFile) target).getFileControlInformation();
            }
            if (answer == null) {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            break;
        case (byte) 0x04:
            // file control parameters, may be missing
            answer = target.getFileControlParameter();
            break;
        case (byte) 0x08:
            // file management data, only applications have one
            if (target instanceof ApplicationFile) {
                answer = ((ApplicationFile) target).getFileManagementData();
            }
            if (answer == null) {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            break;
        default:
            // 0x0C: no answer wanted
            break;
        }

        if (answer != null) {
            short answerSize = (short) answer.length;
            Util.arrayCopyNonAtomic(answer, (short) 0, apduBuffer, (short) 0, answerSize);
            apdu.setOutgoingAndSend((short) 0, answerSize);
        }
    }

    /**
     * Selection by identifier: no data or the reserved identifier is the
     * root, two bytes are the identifier of any file.
     */
    private File fileFromIdentifier(byte[] apduBuffer, short dataSize) throws NotFoundException {
        if (dataSize == 0) {
            return this;
        }
        if (dataSize != 2) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short wanted = Util.getShort(apduBuffer, ISO7816.OFFSET_CDATA);
        if (wanted == AFDID) {
            return this;
        }
        return findFile(wanted, DedicatedFile.SPECIFY_ANY);
    }

    /**
     * DELETE FILE (INS E4). Deletes the current elementary file, or the
     * current directory when no elementary file is selected.
     */
    public void processDeleteFile(APDU apdu) throws ISOException {
        byte[] apduBuffer = apdu.getBuffer();
        if (Util.getShort(apduBuffer, ISO7816.OFFSET_P1) != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        // this command comes without data
        if (apduBuffer[ISO7816.OFFSET_LC] != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        File doomed = getCurrentlySelectedEF();
        if (doomed == null) {
            doomed = getCurrentlySelectedDF();
        }
        DedicatedFile owner = doomed.getParentDF();
        if (doomed == this || owner == null) {
            // the root stays
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }

        // the directory must accept to lose a child, and the file to be deleted
        owner.CheckPermission(pinManager, File.ACL_OP_DF_DELETE_CHILD);
        doomed.CheckPermission(pinManager, File.ACL_OP_EF_DELETE);

        // do not keep a selection on a file which is going away
        selectFile(owner);
        try {
            owner.deleteChildren(doomed.getFileID());
        } catch (NotFoundException e) {
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        }
    }

    /**
     * CREATE FILE (INS E0). The data describes the file, which is created
     * in the current directory and then selected.
     */
    public void processCreateFile(APDU apdu) throws ISOException {
        byte[] apduBuffer = apdu.getBuffer();
        if (Util.getShort(apduBuffer, ISO7816.OFFSET_P1) != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        short descriptionSize = apdu.setIncomingAndReceive();

        // a refused permission is an ISOException and is not caught here
        try {
            File created = getSafeFile(apduBuffer, ISO7816.OFFSET_CDATA, descriptionSize);
            addFile(created);
            selectFile(created);
        } catch (NotFoundException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        } catch (InvalidArgumentsException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        } catch (NotEnoughSpaceException e) {
            // the directory is full: the file just built is lost, give its
            // memory back when the card can
            if (JCSystem.isObjectDeletionSupported()) {
                JCSystem.requestObjectDeletion();
            }
            ISOException.throwIt(ISO7816.SW_FILE_FULL);
        } catch (SystemException e) {
            if (e.getReason() == SystemException.NO_RESOURCE) {
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            }
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
    }

    public void processGetData(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS];
        byte p1 = buf[ISO7816.OFFSET_P1];
        byte p2 = buf[ISO7816.OFFSET_P2];
        short lc, pos = 0, len = 0, fileID;
        File file = null;
        BerTlvFile bertlvfile = null;

        if (ins != (byte) 0xCB) {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }

        // Bytes received must be Lc.
        lc = apdu.setIncomingAndReceive();

        if (p1 == 0x3F && p2 == (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        } else if (p1 == 0x00 && p2 == 0x00) {
            file = getCurrentlySelectedEF();
        } else if (p1 == (byte) 0xFF && p2 == (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        } else {
            fileID = Util.getShort(buf, (short) 2);
            try {
                file = findFile(fileID, SPECIFY_EF);
            } catch (NotFoundException e) {
                ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
            }
        }

        if(!(file instanceof BerTlvFile)) {
            ISOException.throwIt(ErrorCode.SW_COMMAND_INCOMPATIBLE_WITH_FILE_STRUCTURE);
        }
        bertlvfile = (BerTlvFile) file;

        file.CheckPermission(pinManager, ACL_OP_DO_GET_DATA);

        fileID = bertlvfile.getFileID();

        if (fileID != (short) 0x2F00 && fileID != (short) 0x2F01 && fileID != (short) 0x3F00  && fileID != (short) 0x0000) {
            // implicit selection not valid for every file
            selectFile(bertlvfile);
        }
        try {
            // Extract the FID from the FCI which is passed to the FileXXX constructor and saved
            // separately for performance reasons.
            pos = UtilTLV.findTag(buf, ISO7816.OFFSET_CDATA, (byte) lc, (byte) 0x5C);
            if (buf[(short)(pos+(short)1)] == (byte) 0) {
                len = (short) 0;
            } else {
                len = UtilTLV.decodeLengthField(buf, (short)(pos+1));
            }
        } catch (Exception e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        if ((len == 0)
                || (len == 1 && buf[(short) (pos+2)]== (byte)0x5C)) {
            transmitManager.sendRecords(apdu, bertlvfile.getAllData());
        } else {
            try {
                Record record = bertlvfile.getData(buf, (short)(pos+1+UtilTLV.getLengthFieldLength(buf, (short)(pos+1))), (short) (ISO7816.OFFSET_CDATA + lc));
                transmitManager.sendRecord(apdu,record);
            } catch (NotFoundException e) {
                ISOException.throwIt(ErrorCode.SW_REFERENCE_DATA_NOT_FOUND);
            }
        }
    }


    public void processPutData(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS];
        byte p1 = buf[ISO7816.OFFSET_P1];
        byte p2 = buf[ISO7816.OFFSET_P2];
        short lc;
        short fileID;
        File file = null;
        BerTlvFile bertlvfile = null;
        short size;
        Record record = null;
        if (ins != (byte) 0xDB) {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }

        if (p1 == (byte) 0x3F && p2 == (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        } else if (p1 == 0x00 && p2 == 0x00) {
            file = getCurrentlySelectedEF();
        } else if (p1 == (byte) 0xFF && p2 == (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        } else {
            fileID = Util.getShort(buf, (short) 2);
            try {
                file = findFile(fileID, SPECIFY_EF);
            } catch (NotFoundException e) {
                ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
            }
        }

        if(!(file instanceof BerTlvFile)) {
            ISOException.throwIt(ErrorCode.SW_COMMAND_INCOMPATIBLE_WITH_FILE_STRUCTURE);
        }
        bertlvfile = (BerTlvFile) file;

        file.CheckPermission(pinManager, ACL_OP_DO_PUT_DATA);

        selectFile(bertlvfile);
        lc = apdu.setIncomingAndReceive();

        record = transmitManager.returnCachedRecord();
        if (record == null && TransmitManager.isCommandChainingCLA(apdu)) {
            // handle first chained APDU
            size = UtilTLV.CheckBERTLV(buf, ISO7816.OFFSET_CDATA, (short) (ISO7816.OFFSET_CDATA + lc));
            // the tag and the length must be complete in the first APDU
            if (size <= 0) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            try {
                record = bertlvfile.addChildren(buf, ISO7816.OFFSET_CDATA, size, lc);
            } catch(NotEnoughSpaceException e) {
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            } catch(SystemException e) {
                if(e.getReason() == SystemException.NO_RESOURCE) {
                    ISOException.throwIt(ISO7816.SW_FILE_FULL);
                }
                ISOException.throwIt(ISO7816.SW_UNKNOWN);
            }
            transmitManager.setCachedRecord(record);
            transmitManager.setCachedOffset(lc);
        } else if (record != null) {
            // handle next chained APDU
            short offset = transmitManager.returnCachedOffset();
            byte[] data = record.GetData();
            if ((short) (offset + lc) > data.length) {
                transmitManager.clearCachedRecord();
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, data, offset, lc);
            transmitManager.setCachedOffset((short) (offset + lc));
            if ((short) (offset + lc) == data.length) {
                transmitManager.clearCachedRecord();
            } else if (!TransmitManager.isCommandChainingCLA(apdu)) {
                // the data sent is too short
                // clear it
                transmitManager.clearCachedRecord();
                Util.arrayFillNonAtomic(data, (short) 0, (short) data.length, (byte) 0);
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            // else wait for the next record
        } else {
            size = UtilTLV.CheckBERTLV(buf, ISO7816.OFFSET_CDATA, (short) (ISO7816.OFFSET_CDATA + lc));
            if (size <= 0) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            try {
                bertlvfile.addChildren(buf, ISO7816.OFFSET_CDATA, size, lc);
            } catch(NotEnoughSpaceException e) {
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            } catch(SystemException e) {
                if(e.getReason() == SystemException.NO_RESOURCE) {
                    ISOException.throwIt(ISO7816.SW_FILE_FULL);
                }
                ISOException.throwIt(ISO7816.SW_UNKNOWN);
            }
        }
        return;
    }

    public void processActivateFile(APDU apdu) throws ISOException {
        byte[] buf = apdu.getBuffer();
        byte p1 = buf[ISO7816.OFFSET_P1];
        byte p2 = buf[ISO7816.OFFSET_P2];
        if (p1 != 0x00 || p2 != 0x00) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        // only a file or the applet can be selected
        File file = getCurrentlySelectedEF();
        if (file == null) {
            file = getCurrentlySelectedDF();
            if (file != this) {
                ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
            }
        }

        file.CheckPermission(pinManager, ACL_OP_EF_ACTIVATE);

        file.setState(STATE_OPERATIONAL_ACTIVATED);

        if (file == this) {
            pinManager.SetInitializationMode(false);
        }

    }

}
