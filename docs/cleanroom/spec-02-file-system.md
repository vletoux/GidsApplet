# Specification 02: BER-TLV file and file system commands

<!--
SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
SPDX-License-Identifier: MIT
-->

## Context

Java Card 2.2.1 applet, package `com.mysmartlogon.gidsApplet`, implementing the GIDS smart card
(ISO 7816-4 commands). Reminder of the platform: no `int`, `long`, `String` nor collections; arithmetic on
`short` with explicit casts; no automatic garbage collection, so nothing is allocated in a command unless
this specification says that the command creates something. `javacard.framework.*` is available.

Status words are thrown with `ISOException.throwIt(sw)`. Those used here:
6700 `ISO7816.SW_WRONG_LENGTH`, 6984 `ISO7816.SW_DATA_INVALID`, 6986 `ISO7816.SW_COMMAND_NOT_ALLOWED`,
6A82 `ISO7816.SW_FILE_NOT_FOUND`, 6A84 `ISO7816.SW_FILE_FULL`, 6A86 `ISO7816.SW_INCORRECT_P1P2`,
6F00 `ISO7816.SW_UNKNOWN`.

Two deliverables:

* `BerTlvFile.java`: a complete class.
* `GidsFileSystemMembers.java.txt`: members (fields and methods) to be inserted in the existing class
  `GidsFileSystem`. Not a complete class: no `package`, no `class` line, only the members, each with a short
  comment. Private helpers and private fields may be added freely.

Comments are in English. No license header.

## Existing classes (do not write them)

`public abstract class File`

* `short getFileID()`
* `DedicatedFile getParentDF()`, `void setParentDF(DedicatedFile parent)`
* `byte[] getFileControlParameter()`: the FCP as stored, a complete TLV object, or null
* `byte getState()`, constant `File.STATE_OPERATIONAL_ACTIVATED`
* `void CheckPermission(GidsPINManager pinManager, byte operation)`: returns when the operation is allowed on
  this file for the current authentication, throws the right `ISOException` itself otherwise.
  Operations: `File.ACL_OP_DF_CREATE_EF`, `File.ACL_OP_DF_DELETE_CHILD`, `File.ACL_OP_EF_DELETE`
* `abstract void clearContents()` (package visibility)

`public class DedicatedFile extends File` (a directory)

* constants `SPECIFY_EF`, `SPECIFY_DF`, `SPECIFY_ANY` (bytes)
* `boolean isName(byte[] name, short offset, short length)`
* `void addChildren(File child) throws NotEnoughSpaceException`
* `void deleteChildren(short fileID) throws NotFoundException`
* `File findChildrenRec(short fileID, byte flag) throws NotFoundException`: search below this directory
* `DedicatedFile findDedicatedFileByNameRec(byte[] name, short offset, short length) throws NotFoundException`:
  search below this directory

`public class ApplicationFile extends DedicatedFile`

* `byte[] getFileControlInformation()`, `byte[] getFileManagementData()`: complete objects ready to be sent, or null

`public abstract class ElementaryFile extends File`, constructor `ElementaryFile(short fileID, byte[] fcp)`

`public class Record`: `Record(byte[] data)` keeps the array, `byte[] GetData()`, `void clearContents()` wipes it

`public class CRTKeyFile extends ElementaryFile` (a key)

* `CRTKeyFile(short fileID, byte[] fcp, short crtPosition, short crtLength)`
* `static void CheckCRT(byte[] fcp, short pos, short len) throws InvalidArgumentsException`
* `static boolean IsAdminKey(byte[] fcp, short pos) throws InvalidArgumentsException`

`GidsPINManager`: `void CheckACL(byte acl)` throws the right `ISOException` itself when the condition is not met

`UtilTLV` (static)

* `short decodeLengthField(byte[] buf, short offset) throws InvalidArgumentsException`: value of a length field
* `short getLengthFieldLength(byte[] buf, short offset)`: size of a length field (1 to 3)
* `short findTag(byte[] tlv, short offset, short length, byte tag) throws NotFoundException, InvalidArgumentsException`:
  position of the tag byte of the first object with this tag in a list of simple TLV objects
* `boolean isTLVconsistent(byte[] tlv, short offset, short length)`: the bytes are a list of whole objects
* `boolean IsBERTLVTagEqual(byte[] buf, short offset, short end, byte[] object)`: the BER-TLV tag found at
  `buf[offset]` (the buffer is valid up to index `end`, exclusive) is the tag of the BER-TLV object stored at
  the beginning of the array `object`
* `short GetBERTLVDataLen(byte[] buf, short offset, short end)`: length of the value of the BER-TLV object at `buf[offset]`

Exceptions `NotFoundException`, `InvalidArgumentsException`, `NotEnoughSpaceException`: each has a shared
object given by `getInstance()`; never use `new`.

## 1. BerTlvFile

`public class BerTlvFile extends ElementaryFile`: a file holding data objects. Each object is a complete
BER-TLV (tag, length, value) kept in its own persistent byte array, wrapped in a `Record`. A file never holds
two objects with the same tag.

Capacity: room for 10 objects at the beginning, up to 30. How the room grows is free. When an array or an
object is dropped and `JCSystem.isObjectDeletionSupported()` is true, call `JCSystem.requestObjectDeletion()`.
When it is false the dropped object stays in memory forever: wipe it before forgetting it.

* `public BerTlvFile(short fileID, byte[] fileControlInformation)`: an empty file.
* `void clearContents()`: wipe every object and forget all of them.
* `public Record addChildren(byte[] buffer, short offset, short wholelength, short lengthavailable) throws NotEnoughSpaceException`:
  store the object which starts at `buffer[offset]`. `wholelength` is the size of the complete object.
  `lengthavailable` is the number of bytes of it present in `buffer` now; it can be smaller than `wholelength`
  when the object arrives in several commands, and the caller then writes the rest itself in the array of the
  `Record` returned. Only the bytes present are copied (never more than `wholelength`). The copy does not need
  to be atomic. The valid part of `buffer` ends at `offset + lengthavailable`.
  * No object with this tag in the file: a new array of `wholelength` bytes is created and the record added.
    `NotEnoughSpaceException` when the file already holds 30 objects.
  * An object with this tag exists, and both the stored value and the new value are empty: the stored object
    is removed and the method returns null. This is how an object is deleted.
  * An object with this tag exists and the values have the same length: the bytes are written over the stored
    array and its record is returned. Nothing is allocated.
  * An object with this tag exists and the lengths differ: a new array of `wholelength` bytes replaces the
    stored object, and its record is returned. This must work when the file is full.
* `public Record getData(byte[] tag, short offset, short len) throws NotFoundException`: the record of the
  object whose tag is the one at `tag[offset]` (`len` is the end index given to `IsBERTLVTagEqual`).
  `NotFoundException` when there is none.
* `public Record[] getAllData()`: the array holding the records, not a copy. Contract relied on by the caller:
  the records are in the first positions without any gap, and every position after them is null. The array
  can be completely full.

## 2. Members of GidsFileSystem

`public class GidsFileSystem extends ApplicationFile`: the root of the file tree and the handler of the file
commands. The class already has, and the new members can use:

* `private GidsPINManager pinManager`
* `public static final short AFDID = 0x3FFF`: identifier under which the root can always be selected
* everything inherited from `ApplicationFile`, `DedicatedFile` and `File`

### Current selection

The card remembers one current directory and at most one current elementary file. This is lost at each reset
or when the applet is deselected, so it must be kept in transient memory (`CLEAR_ON_DESELECT`), allocated once.
When nothing is remembered, the current directory is the root and there is no current elementary file.
The current elementary file, when there is one, is always a child of the current directory.

* `private void initSelection()`: called once by the constructor of the class; allocates what is needed.
* `public DedicatedFile getCurrentlySelectedDF()`: never null.
* `public ElementaryFile getCurrentlySelectedEF()`: null when there is none.
* `public void selectFile(File file)`: null selects the root alone; a directory becomes the current directory
  and there is no current elementary file any more; an elementary file becomes the current one and its parent
  becomes the current directory.
* `public void setCurrentlySelectedDF(short fileID) throws NotFoundException`: select the directory with this identifier.
* `public void setCurrentlyselectedEF(short fileID) throws NotFoundException`: select the elementary file with
  this identifier (the name has a lower case `s` in `selected`: keep it).

### Search

* `public File findFile(short fileID, byte flag) throws NotFoundException`: the file with this identifier in the
  whole tree, of the kind given by `flag` (`SPECIFY_EF`, `SPECIFY_DF`, `SPECIFY_ANY`). The root has an identifier
  too and is a directory.
* `public DedicatedFile findDedicatedFileByName(byte[] dfName, short nameOffset, short nameLength) throws NotFoundException`:
  the directory with this name in the whole tree, the root included.
* `public CRTKeyFile findKeyCRT(byte keyID) throws NotFoundException`: the key whose reference is `keyID`.
  It is the elementary file with the identifier `0xB0` followed by `keyID`. `NotFoundException` when this file
  does not exist or is not a key.
* `public void addFile(File file) throws NotEnoughSpaceException`: put the file in the current directory, which
  becomes its parent.

### Building a file from its description

`public File getSafeFile(byte[] fci, short offset, short length) throws ISOException, InvalidArgumentsException, NotFoundException`

Check the file description sent with CREATE FILE (`length` bytes at `fci[offset]`) and build the file object,
without adding it to the tree. The checks are done in this order, and nothing is allocated before all of them
have passed:

1. The bytes must lie inside the array: `InvalidArgumentsException`.
2. The description is one object with the tag 0x62 or 0x6F: `NotFoundException` for another tag.
3. Its length field must describe exactly the rest of the `length` bytes, and its value must be a list of whole
   simple TLV objects: `InvalidArgumentsException`.
4. It must hold a file identifier, tag 0x83 (`NotFoundException` when absent), of exactly two bytes
   (`InvalidArgumentsException`), big endian.
5. No file of the tree, the root included, may already have this identifier: `InvalidArgumentsException`.
6. It must hold a file descriptor, tag 0x82 (`NotFoundException` when absent), of 1 to 6 bytes
   (`InvalidArgumentsException`). Its first byte gives the kind of file:
   * 0x39, a BER-TLV file: the current directory must allow `File.ACL_OP_DF_CREATE_EF` (`CheckPermission`).
     Result: a `BerTlvFile`.
   * 0x18, a key: the description must hold a control reference template, tag 0xA5
     (`InvalidArgumentsException` when absent); `CRTKeyFile.CheckCRT` is called with the position of this tag
     and the length of its value; the current directory must allow `File.ACL_OP_DF_CREATE_EF`; then, when the
     state of the root is `File.STATE_OPERATIONAL_ACTIVATED` and `CRTKeyFile.IsAdminKey` (position of the tag
     0xA5) is true, `pinManager.CheckACL((byte) 0xA0)` must pass too. Result: a `CRTKeyFile`, built with the
     position of the tag 0xA5 relative to the beginning of the description and the length of its value.
   * anything else: `InvalidArgumentsException`.

The file keeps its own persistent copy of the `length` bytes of the description; the array received is the
APDU buffer and is not kept.

### SELECT (INS A4)

`public void processSelectFile(APDU apdu, boolean selectingApplet) throws ISOException`

When `selectingApplet` is true the command is the selection of the applet by the platform: the root is selected
and the command data is not read. Otherwise:

* P2 may only use the bits 3 and 4 (mask 0x0C), described below: 6A86 when another bit is set.
* The data is received with `apdu.setIncomingAndReceive()`.
* P1 = 0x00, selection by identifier: no data selects the root; two bytes are an identifier, big endian:
  `AFDID` selects the root, any other value selects the file with this identifier whatever its kind,
  6A82 when it does not exist; any other length is 6700.
* P1 = 0x04, selection by directory name, the name being the whole data: 6A82 when it does not exist.
* Other P1: 6A86.

Then the file becomes the current selection and the answer depends on the bits 3 and 4 of P2:

| P2 & 0x0C | Answer |
|---|---|
| 0x00 | the file control information of the file. 6A86 when the file is not an `ApplicationFile` or has none |
| 0x04 | the file control parameters of the file; nothing when it has none |
| 0x08 | the file management data of the file. 6A86 when the file is not an `ApplicationFile` or has none |
| 0x0C | nothing |

The answer is sent in one piece (`apdu.setOutgoingAndSend`); these objects are always shorter than 256 bytes.

### DELETE FILE (INS E4)

`public void processDeleteFile(APDU apdu) throws ISOException`

* P1 and P2 must be zero: 6A86.
* There must be no command data: 6700.
* The file deleted is the current elementary file or, when there is none, the current directory.
* The root cannot be deleted: 6986.
* The parent of the file must allow `File.ACL_OP_DF_DELETE_CHILD`, then the file itself must allow
  `File.ACL_OP_EF_DELETE` (`CheckPermission` on each).
* The parent becomes the current directory, without current elementary file, and the file is removed from it.
  6A82 if the parent does not know it.

### CREATE FILE (INS E0)

`public void processCreateFile(APDU apdu) throws ISOException`

* P1 and P2 must be zero: 6A86.
* The command data is the description of the file. The file is built with `getSafeFile`, added to the current
  directory and becomes the current selection.
* `NotFoundException` and `InvalidArgumentsException` give 6984, `NotEnoughSpaceException` gives 6A84.
  A `SystemException` with the reason `SystemException.NO_RESOURCE` (memory full) gives 6A84, another
  `SystemException` gives 6F00. An `ISOException` thrown by a permission check goes through unchanged.

## Deliverables

`BerTlvFile.java` and `GidsFileSystemMembers.java.txt`.

## Addendum A: storage members of BerTlvFile

Decision taken after the first delivery: the class `BerTlvFile` was written by the author of the applet and is
kept. Only the management of its array came from the original code and is replaced. The complete class of the
first delivery is not used.

The existing class has these two fields, which the kept methods read and write directly:

* `private Record[] children`: the records, in the first positions without any gap; every other position is null
* `private byte currentNumChildren`: the number of records

The kept methods add a record with `children[currentNumChildren++] = record`, after having called the method
which guarantees a free position.

Members to write, delivered in `BerTlvFileMembers.java.txt` (members only, as for `GidsFileSystem`), with the
constants they need:

* the initial capacity (10) and the maximum (30), as private constants, and
  `private void initStorage()`: called by the constructor, allocates the empty array.
* `void clearContents()`: wipe every record, forget all of them, the file is empty afterwards.
* `protected void deleteChildren(short childNum)`: remove the record at the position `childNum`, which is
  always a valid position. The contract of the two fields must hold afterwards; the order of the remaining
  records is free. Rule for dropped objects as in section 1 (request deletion when supported, wipe otherwise).
* `private void makeRoom() throws NotEnoughSpaceException`: guarantee that `children` has at least one free
  position after the records, growing the array when needed. `NotEnoughSpaceException` when the file already
  holds the maximum. Rule for the dropped array as in section 1.
