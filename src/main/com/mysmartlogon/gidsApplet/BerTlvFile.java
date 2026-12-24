/*
 * GidsApplet: A Java Card implementation of the GIDS (Generic Identity
 * Device Specification) specification
 * https://msdn.microsoft.com/en-us/library/windows/hardware/dn642100%28v=vs.85%29.aspx
 * Copyright (C) 2016  Vincent Le Toux(vincent.letoux@mysmartlogon.com)
 *
 * SPDX-License-Identifier: MIT
 */

package com.mysmartlogon.gidsApplet;

import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * \brief class used to store DO
 */
public class BerTlvFile extends ElementaryFile {


    private Record[] children;
    private byte currentNumChildren;

    public BerTlvFile(short fileID, byte[] fileControlInformation) {
        super(fileID, fileControlInformation);
        initStorage();
    }

    // The members below, up to makeRoom, have been written from the
    // specification docs/cleanroom/spec-02-file-system.md (addendum A)

    /** Number of records the file can hold when it is created. */
    private static final short CAPACITY_AT_CREATION = 10;
    /** A file never holds more records than this. */
    private static final short CAPACITY_MAX = 30;
    /** Positions added each time the array is too small. */
    private static final short CAPACITY_INCREMENT = 10;

    /**
     * Allocate the array of an empty file. Called by the constructor.
     */
    private void initStorage() {
        children = new Record[CAPACITY_AT_CREATION];
        currentNumChildren = 0;
    }

    /**
     * Erase the data of every record and empty the file.
     */
    void clearContents() {
        short filled = currentNumChildren;
        // the counter goes first: the entries above it are not read any more
        currentNumChildren = 0;
        for (short i = 0; i < filled; i++) {
            Record old = children[i];
            children[i] = null;
            if (old != null) {
                old.clearContents();
            }
        }
        if (filled > 0 && JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        }
    }

    /**
     * Remove the record at the position childNum. The last record takes
     * its place, so the records stay together at the beginning of the array.
     */
    protected void deleteChildren(short childNum) {
        Record removed = children[childNum];
        short lastUsed = (short) (currentNumChildren - 1);

        // array and counter change together when we can open a transaction
        boolean ownTransaction = (JCSystem.getTransactionDepth() == 0);
        if (ownTransaction) {
            JCSystem.beginTransaction();
        }
        if (childNum != lastUsed) {
            children[childNum] = children[lastUsed];
        }
        children[lastUsed] = null;
        currentNumChildren = (byte) lastUsed;
        if (ownTransaction) {
            JCSystem.commitTransaction();
        }

        // the record is out of the file now
        if (JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        } else if (removed != null) {
            // it will stay in memory for ever: do not leave the data in it
            removed.clearContents();
        }
    }

    /**
     * Make sure that one more record can be stored behind the others.
     * The array is replaced by a bigger one when it has no position left.
     */
    private void makeRoom() throws NotEnoughSpaceException {
        short filled = currentNumChildren;
        if (filled >= CAPACITY_MAX) {
            throw NotEnoughSpaceException.getInstance();
        }
        if (filled < (short) children.length) {
            // still a free position
            return;
        }

        short newCapacity = (short) (children.length + CAPACITY_INCREMENT);
        if (newCapacity > CAPACITY_MAX) {
            newCapacity = CAPACITY_MAX;
        }
        Record[] larger = new Record[newCapacity];
        Record[] smaller = children;
        for (short i = 0; i < filled; i++) {
            larger[i] = smaller[i];
        }
        children = larger;

        if (JCSystem.isObjectDeletionSupported()) {
            JCSystem.requestObjectDeletion();
        } else {
            // the old array cannot be freed: empty it at least
            for (short i = 0; i < filled; i++) {
                smaller[i] = null;
            }
        }
    }



    /**
     * \brief add or replace a DO
     *
     * \param children The children to add.
     *
     * \throw NotEnoughSpaceException If CHILDREN_COUNT_MAX is reached.
     * @param size
     * @param offset_cdata
     */
    public Record addChildren(byte[] buffer, short offset, short wholelength, short lengthavailable) throws NotEnoughSpaceException {
        // try to find a previous TLV
        short i;
        short lengthToCopy = (lengthavailable > wholelength ? wholelength: lengthavailable);
        for(i = 0; i < currentNumChildren; i++) {
            byte[] value = children[i].GetData();

            if (UtilTLV.IsBERTLVTagEqual(buffer, offset, (short) (offset + lengthavailable), value)) {
                // found => replace or erase ?

                // erase if empty DO pushed and already empty DO stored
                short oldlen = UtilTLV.GetBERTLVDataLen(value, (short) 0, (short) value.length);
                short newlen = UtilTLV.GetBERTLVDataLen(buffer, offset, (short) (offset + lengthavailable));
                if (oldlen == 0) {
                    if (newlen == 0) {
                        deleteChildren(i);
                        return null;
                    }
                }
                // replace
                if (oldlen == newlen) {
                    // no need to add / remove data, just replace the buffer
                    Util.arrayCopyNonAtomic(buffer, offset, value, (short) 0, lengthToCopy);
                } else {
                    // remove previous data, add new
                    byte[] data = new byte[wholelength];
                    Record record = new Record(data);
                    Util.arrayCopyNonAtomic(buffer, offset, data, (short) 0, lengthToCopy);
                    deleteChildren(i);
                    children[currentNumChildren++] = record;
                    return record;
                }
                return children[i];
            }

        }


        makeRoom();
        byte[] data = new byte[wholelength];
        Util.arrayCopyNonAtomic(buffer, offset, data, (short) 0, lengthToCopy);
        children[currentNumChildren++] = new Record(data);
        return children[(short) (currentNumChildren-1)];
    }


    public Record getData(byte[] tag, short offset, short len) throws NotFoundException {
        short i;

        for(i = 0; i < currentNumChildren; i++) {
            byte[] value = children[i].GetData();
            if(UtilTLV.IsBERTLVTagEqual(tag, offset, len, value)) {
                return children[i];
            }
        }

        throw NotFoundException.getInstance();
    }

    public Record[] getAllData() {
        return children;
    }

}
