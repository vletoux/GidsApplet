# Specification 01: file tree, records, exceptions and simple TLV helpers

<!--
SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
SPDX-License-Identifier: MIT
-->

## Context

Java Card 2.2.1 applet, package `com.mysmartlogon.gidsApplet`. Reminder of the platform:
no `int`, `long`, `String` nor collections; arithmetic is done on `short` and must be cast; there is no
automatic garbage collection, so objects are allocated once and kept, and nothing must be allocated in a
method which is called often. `javacard.framework.Util` and `javacard.framework.JCSystem` are available.

Seven source files are to be written. Each file starts with a comment giving its purpose in one or two
sentences; the license header is added afterwards by the project. Comments are in English.

## Existing class used by these files (do not write it)

`public abstract class File`:

* constructor `File(short fileID, byte[] fileControlParameter)`
* field `final byte[] fcp` (package visibility): the file control parameters, a TLV object: one tag byte,
  a length field, then a list of simple TLV objects
* `short getFileID()`
* `abstract void clearContents()` (package visibility): wipe what the file holds

## 1. Exceptions

Three checked exceptions extending `java.lang.Exception`, without any data:

* `NotFoundException`: a file or a tag was looked for and does not exist
* `InvalidArgumentsException`: the data given to a method is malformed
* `NotEnoughSpaceException`: a container is full

An exception object must not be allocated each time one is thrown. Each class gives its single shared object
with `public static <Class> getInstance()`, created at the first call. The classes cannot be instantiated
from outside.

## 2. Record

`public class Record`: holder of one byte array, used where an array of byte arrays would be needed.

* constructor `Record(byte[] data)` (package visibility): keeps the array given, without copying it
* constructor `Record(short size)` (package visibility): allocates an array of this size
* `byte[] GetData()` (package visibility): the array
* `public void clearContents()`: fill the array with zeros. Atomicity is not required.

## 3. ElementaryFile

`public abstract class ElementaryFile extends File`: common parent of all the files which hold data, as opposed
to the directories. Its only purpose is to tell them apart with `instanceof`.

* constructor `ElementaryFile(short fileID, byte[] fileControlInformation)`: gives both to `File`.

## 4. DedicatedFile

`public class DedicatedFile extends File`: a directory. It holds references to its children, which are
`File` objects (elementary files or other directories). It does not copy them.

Constants: `public static final byte SPECIFY_EF = 0x01`, `SPECIFY_DF = 0x02`, `SPECIFY_ANY = 0x03`, used to say
which kind of file a search accepts.

Capacity: a directory starts with room for 10 children and must accept up to 30. The room grows when it is
full; how it grows is free. When an array is replaced and the platform supports object deletion
(`JCSystem.isObjectDeletionSupported()`), deletion is requested (`JCSystem.requestObjectDeletion()`).
Growing writes to persistent memory and is acceptable because files are rarely created.

* constructor `DedicatedFile(short fileID, byte[] fileControlInformation)`: an empty directory.
* `void clearContents()`: wipe the contents of every child and forget all of them.
* `public boolean isName(byte[] name, short offset, short length)`: true when the file control parameters
  contain a DF name (tag 0x84 among the objects inside `fcp`) whose value is exactly the `length` bytes at
  `name[offset]`. False when there is no name, when it differs or when the parameters are malformed.
  It never throws.
* `public void addChildren(File childFile) throws NotEnoughSpaceException`: add a child.
  `NotEnoughSpaceException` when there are already 30 children.
* `public void deleteChildren(short fileID) throws NotFoundException`: remove the direct child with this
  file identifier. `NotFoundException` when no direct child has it. The order of the remaining children
  does not matter. No reference to the removed child may remain in the directory. When the platform supports
  object deletion, request it; when it does not, the object stays in memory forever, so wipe its contents
  before forgetting it.
* `public File findChildrenRec(short fileID, byte flag) throws NotFoundException`: search this directory, then
  the directories below it, depth first, for a file with this identifier. `flag` is one of the constants above.
  When a file with the identifier is met but is not of the kind asked, the search of this directory stops with
  `NotFoundException` (the search of the directories above it goes on). `NotFoundException` when nothing is found.
* `public DedicatedFile findDedicatedFileByNameRec(byte[] name, short nameOffset, short nameLength) throws NotFoundException`:
  search the directories below this one, depth first, for one whose `isName` is true. `NotFoundException`
  when there is none.

## 5. TLV helpers

`public class UtilTLV`, static methods only, on "simple TLV" lists as found in file control parameters:
each object is one tag byte, a length field, then the value.

Length field (ISO 7816-4 / BER, limited to what fits in a positive `short`):

| First byte | Meaning |
|---|---|
| 0x01 to 0x7F | the length itself, field of 1 byte |
| 0x81 | length in the next byte (0 to 255), field of 2 bytes |
| 0x82 | length in the next two bytes, big endian, field of 3 bytes |

* `public static short decodeLengthField(byte[] buf, short offset) throws InvalidArgumentsException`:
  the length encoded by the field at `offset`. `InvalidArgumentsException` for any first byte not in the table
  (this includes 0x00: an empty value is refused, the callers rely on it) and for a 0x82 length above 0x7FFF.
* `public static short getLengthFieldLength(byte[] buf, short offset)`: the size of the field at `offset`:
  3 when the first byte is 0x82, 2 when it is 0x81, 1 otherwise. It does not throw.
* `public static short getEncodingLengthFieldLength(short length) throws InvalidArgumentsException`:
  the size of the field needed to encode `length`: 1 below 128, 2 below 256, 3 above.
  `InvalidArgumentsException` for a negative length.
* `public static short findTag(byte[] tlv, short tlvOffset, short tlvLength, byte tag) throws NotFoundException, InvalidArgumentsException`:
  position of the first object with this tag in the list of `tlvLength` bytes starting at `tlvOffset`.
  Only the objects of the list itself are looked at, not what is nested in their values, and a byte of a value
  is never taken for a tag. `NotFoundException` when the tag is absent, `InvalidArgumentsException` when a
  length field is invalid. A tag byte alone at the very end of the list, without length, is not looked at.
* `public static boolean isTLVconsistent(byte[] tlv, short offset, short length)`: true when the `length` bytes
  starting at `offset` are exactly a sequence of whole objects: walking from object to object ends precisely
  at `offset + length`. False otherwise, including when a length field is invalid. It never throws.

## Deliverables

`NotFoundException.java`, `InvalidArgumentsException.java`, `NotEnoughSpaceException.java`, `Record.java`,
`ElementaryFile.java`, `DedicatedFile.java`, `UtilTLV.java`.
