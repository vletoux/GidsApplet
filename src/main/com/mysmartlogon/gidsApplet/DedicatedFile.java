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
 * A directory of the card file system. It keeps references to the files and
 * directories placed in it and knows how to search them.
 */
package com.mysmartlogon.gidsApplet;

import javacard.framework.JCSystem;
import javacard.framework.Util;

public class DedicatedFile extends File {

    public static final byte SPECIFY_EF = 0x01;
    public static final byte SPECIFY_DF = 0x02;
    public static final byte SPECIFY_ANY = 0x03;

    private static final short SLOTS_AT_START = (short) 10;
    private static final short SLOTS_STEP = (short) 10;
    private static final short SLOTS_LIMIT = (short) 30;

    private static final byte TAG_DF_NAME = (byte) 0x84;

    // slots [0, used) are filled, the others are null
    private File[] slots;
    private short used;

    public DedicatedFile(short fileID, byte[] fileControlInformation) {
        super(fileID, fileControlInformation);
        slots = new File[SLOTS_AT_START];
        used = 0;
    }

    /* Wipes every file below this directory and empties it. */
    void clearContents() {
        while (used > 0) {
            short last = (short) (used - 1);
            slots[last].clearContents();
            slots[last] = null;
            used = last;
        }
    }

    /*
     * Compares the DF name stored in the control parameters (tag 0x84) with
     * the bytes given. Any problem with the parameters simply means "no".
     */
    public boolean isName(byte[] name, short offset, short length) {
        if (name == null || offset < 0 || length < 0 || offset > (short) name.length
                || length > (short) (name.length - offset)) {
            return false;
        }
        if (fcp == null || fcp.length < 2) {
            return false;
        }
        try {
            // fcp = outer tag, outer length, then the list we want to scan
            short listSize = UtilTLV.decodeLengthField(fcp, (short) 1);
            short listAt = (short) (1 + UtilTLV.getLengthFieldLength(fcp, (short) 1));
            if (listSize > (short) (fcp.length - listAt)) {
                return false;
            }
            short listEnd = (short) (listAt + listSize);

            short nameTagAt = UtilTLV.findTag(fcp, listAt, listSize, TAG_DF_NAME);
            short nameLenAt = (short) (nameTagAt + 1);
            short storedSize = UtilTLV.decodeLengthField(fcp, nameLenAt);
            if (storedSize != length) {
                return false;
            }
            short storedAt = (short) (nameLenAt + UtilTLV.getLengthFieldLength(fcp, nameLenAt));
            if (storedSize > (short) (listEnd - storedAt)) {
                return false;
            }
            return Util.arrayCompare(fcp, storedAt, name, offset, length) == 0;
        } catch (NotFoundException e) {
            return false;
        } catch (InvalidArgumentsException e) {
            return false;
        }
    }

    /* Puts a file in this directory. Only the reference is kept. */
    public void addChildren(File childFile) throws NotEnoughSpaceException {
        if (used >= SLOTS_LIMIT) {
            throw NotEnoughSpaceException.getInstance();
        }
        if (used == (short) slots.length) {
            enlarge();
        }
        slots[used] = childFile;
        used++;
    }

    // Moves the children to a bigger array. Costly, but files are rarely created.
    private void enlarge() {
        short wanted = (short) (slots.length + SLOTS_STEP);
        if (wanted > SLOTS_LIMIT) {
            wanted = SLOTS_LIMIT;
        }
        File[] bigger = new File[wanted];
        for (short i = 0; i < used; i++) {
            bigger[i] = slots[i];
        }
        slots = bigger;
        // the old array is garbage now
        if (JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        }
    }

    /* Removes the file with this identifier from this directory (not from the ones below). */
    public void deleteChildren(short fileID) throws NotFoundException {
        short where = 0;
        while (where < used && slots[where].getFileID() != fileID) {
            where++;
        }
        if (where == used) {
            throw NotFoundException.getInstance();
        }

        boolean canFree = JCSystem.isObjectDeletionSupported();
        if (!canFree) {
            // the object will stay on the card for ever, at least empty it
            slots[where].clearContents();
        }

        // Fill the hole with the last child. Keep the three writes together
        // when nobody above us has already opened a transaction.
        boolean ownTransaction = (JCSystem.getTransactionDepth() == 0);
        if (ownTransaction) {
            JCSystem.beginTransaction();
        }
        short last = (short) (used - 1);
        slots[where] = slots[last];
        slots[last] = null;
        used = last;
        if (ownTransaction) {
            JCSystem.commitTransaction();
        }

        if (canFree) {
            JCSystem.requestObjectDeletion();
        }
    }

    // Does this file belong to the kind the caller asked for?
    private static boolean kindAccepted(File candidate, byte flag) {
        if (flag == SPECIFY_ANY) {
            return true;
        }
        if (flag == SPECIFY_EF) {
            return candidate instanceof ElementaryFile;
        }
        if (flag == SPECIFY_DF) {
            return candidate instanceof DedicatedFile;
        }
        return false;
    }

    /*
     * Finds a file by identifier, here first and then in the sub directories.
     * If the identifier exists here with the wrong kind we give up for this
     * directory: the caller may still find it in another branch.
     */
    public File findChildrenRec(short fileID, byte flag) throws NotFoundException {
        short i;

        // our own children first
        for (i = 0; i < used; i++) {
            File candidate = slots[i];
            if (candidate.getFileID() == fileID) {
                if (kindAccepted(candidate, flag)) {
                    return candidate;
                }
                throw NotFoundException.getInstance();
            }
        }

        // then go down each sub directory in turn
        for (i = 0; i < used; i++) {
            if (slots[i] instanceof DedicatedFile) {
                try {
                    return ((DedicatedFile) slots[i]).findChildrenRec(fileID, flag);
                } catch (NotFoundException e) {
                    // not in that branch, try the next one
                }
            }
        }
        throw NotFoundException.getInstance();
    }

    /*
     * Finds a directory below this one by its DF name. A directory is checked
     * before the directories it contains.
     */
    public DedicatedFile findDedicatedFileByNameRec(byte[] name, short nameOffset, short nameLength)
            throws NotFoundException {
        for (short i = 0; i < used; i++) {
            if (!(slots[i] instanceof DedicatedFile)) {
                continue;
            }
            DedicatedFile sub = (DedicatedFile) slots[i];
            if (sub.isName(name, nameOffset, nameLength)) {
                return sub;
            }
            try {
                return sub.findDedicatedFileByNameRec(name, nameOffset, nameLength);
            } catch (NotFoundException e) {
                // keep looking in the other directories
            }
        }
        throw NotFoundException.getInstance();
    }
}
