# Specification 04: the File class and the transmit manager

<!--
SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
SPDX-License-Identifier: MIT
-->

## Context

Java Card 2.2.1 applet, package `com.mysmartlogon.gidsApplet`. Reminder of the platform:
no `int`, `long`, `String` nor collections; arithmetic is done on `short` and must be cast; there is no
automatic garbage collection, so objects are allocated once and kept, and nothing must be allocated in a
method which is called for each command, except where this document says so.

Two source files are to be written: `File.java` and `TransmitManager.java`. Each file starts with a comment
giving its purpose in one or two sentences; the license header is added afterwards by the project.
Comments are in English. Every public or package visible member named in this document is called by the rest
of the applet: its name, its parameters and its visibility are fixed. The private members are free.

## Existing members used by these files (do not write them)

* `UtilTLV.findTag(byte[] tlv, short offset, short length, byte tag)`: searches a list of simple TLV objects
  (one tag byte, a length field, a value) and returns the position of the tag byte of the object found.
  Throws the checked exceptions `NotFoundException` or `InvalidArgumentsException` (malformed list).
* `UtilTLV.decodeLengthField(byte[] buf, short offset)`: the value of the length field which starts at
  `offset`. Throws `InvalidArgumentsException`.
* `UtilTLV.getLengthFieldLength(byte[] buf, short offset)`: the number of bytes of this length field.
* `GidsPINManager.CheckACL(byte securityCondition)`: returns if the security condition is satisfied by the
  authentications done so far, throws an `ISOException` otherwise.
* `ErrorCode.SW_TERMINATION_STATE` (6285), `ErrorCode.SW_COMMAND_CHAINING_NOT_SUPPORTED` (6884),
  `ErrorCode.SW_COMMAND_NOT_ALLOWED_GENERAL` (6900).
* Classes `ApplicationFile`, `DedicatedFile`, `ElementaryFile`: subclasses of `File`. `ApplicationFile`
  extends `DedicatedFile`.
* `Record`: holder of one byte array, given by `byte[] GetData()` (package visibility). The whole array is
  the data of the record.
* `Config.FLASH_BUF_SIZE`: a `short` constant.
* `GidsApplet.INS_PERFORM_SECURITY_OPERATION`, `GidsApplet.INS_GENERATE_ASYMMETRIC_KEYPAIR`,
  `GidsApplet.INS_PUT_DATA`, `GidsApplet.INS_GET_RESPONSE`: `byte` constants, instruction bytes.

## 1. File

`public abstract class File`: what every file of the card has in common: an identifier, a parent directory,
its file control parameters, a life cycle state and the check of the access rules.

### Constants

All `public static final byte`.

Bits of an operation in the access mode byte. The same bit has a different meaning for each kind of file:

| Name | Value |
|---|---|
| `ACL_OP_DF_DELETE_CHILD`, `ACL_OP_EF_READ`, `ACL_OP_DO_GET_DATA`, `ACL_OP_KEY_GETPUBLICKEY` | 01 |
| `ACL_OP_DF_CREATE_EF`, `ACL_OP_EF_UPDATE`, `ACL_OP_DO_PUT_DATA`, `ACL_OP_KEY_PUTKEY` | 02 |
| `ACL_OP_DF_CREATE_DF`, `ACL_OP_EF_WRITE`, `ACL_OP_KEY_MANAGE_SEC_ENV` | 04 |
| `ACL_OP_DF_DEACTIVATE`, `ACL_OP_EF_DEACTIVATE`, `ACL_OP_KEY_GENERATE_ASYMETRIC` | 08 |
| `ACL_OP_DF_ACTIVATE`, `ACL_OP_EF_ACTIVATE` | 10 |
| `ACL_OP_DF_TERMINATE`, `ACL_OP_EF_TERMINATE` | 20 |
| `ACL_OP_DF_DELETE_SELF`, `ACL_OP_EF_DELETE` | 40 |

Life cycle states (ISO 7816-4, life cycle status byte):

| Name | Value |
|---|---|
| `STATE_CREATION` | 01 |
| `STATE_INITIALISATION` | 03 |
| `STATE_OPERATIONAL_ACTIVATED` | 07 |
| `STATE_OPERATIONAL_DEACTIVATED` | 06 |
| `STATE_TERMINATED` | 0F |

### Members

* field `final byte[] fcp` (package visibility): the file control parameters given to the constructor.
* constructor `public File(short fileID, byte[] fileControlParameter)`: keeps the identifier and the array
  (no copy). The file has no parent and is in the creation state. The file control parameters are one TLV
  object: a tag byte, a length field which can take more than one byte, and a value which is a list of
  simple TLV objects. The constructor looks once for the object of tag 8C in this list, the security
  attribute in compact format, and remembers where it is. If it is absent or if the list is malformed, the
  file has no security attribute. No exception leaves the constructor for that.
* `public short getFileID()`
* `public DedicatedFile getParentDF()`: null as long as the file is not in a directory.
* `public void setParentDF(DedicatedFile parent)`
* `public final byte[] getFileControlParameter()`: the array given to the constructor.
* `public final byte getState()`, `public final void setState(byte state)`: the life cycle state.
* `abstract void clearContents()` (package visibility): wipe what the file holds.
* `public boolean HasAccessRule(byte flag_operation)`
* `public void CheckPermission(GidsPINManager pinManager, byte flag_operation)`

### Security attribute in compact format

The length field of the object 8C is one byte. Its value starts with the access mode byte. Then comes one
security condition byte for each bit set among the bits 40, 20, 10, 08, 04, 02 and 01 of the access mode
byte, in this order: the condition of the bit 40 first if this bit is set, the condition of the bit 01 last.
The bit 80 of the access mode byte is ignored.

`HasAccessRule` answers true when the file has a security attribute and the bit of the operation is set in
the access mode byte.

### CheckPermission

Returns when the operation is allowed, throws an `ISOException` otherwise. `flag_operation` is one of the
bits above. Two steps.

Step 1, the life cycle state:

* Creation state:
  * `ApplicationFile`: every operation is allowed, and step 2 is skipped.
  * another `DedicatedFile`: only `ACL_OP_DF_ACTIVATE` is accepted, 6985 otherwise.
  * `ElementaryFile`: only `ACL_OP_EF_ACTIVATE` is accepted, 6985 otherwise.
* Terminated state:
  * `ApplicationFile`: every operation is refused with 6285.
  * another `DedicatedFile`: only `ACL_OP_DF_DELETE_SELF` is accepted, 6285 otherwise.
  * `ElementaryFile`: only `ACL_OP_EF_DELETE` is accepted, 6285 otherwise.
* Any other state: nothing is checked at this step.

Step 2, the access rule:

* The file has no security attribute: the operation is allowed.
* The bit of the operation is not set in the access mode byte: the operation is allowed.
* Otherwise the security condition byte of this bit is given to `pinManager.CheckACL`, which decides.
  If this byte would be outside of the array, the operation is refused with 6982.

## 2. TransmitManager

`public class TransmitManager`: everything about data which does not fit in one command or one answer.
On the way in, it gathers the data of a chain of commands (bit 10 of the class byte set on every command of
the chain but the last one) or of an extended length command. On the way out, it sends an answer in several
pieces: the card answers 61xx and the host asks for the next piece with GET RESPONSE.

### Memory

* A working buffer of 530 bytes in RAM, cleared when the applet is deselected. The rest of the applet uses
  it as a scratch area too.
* A second buffer of `Config.FLASH_BUF_SIZE` bytes in persistent memory, for the import of a private key
  which does not fit in the first one. It is allocated the first time it is needed, not before.
* Every other piece of state described below lives in RAM and is cleared when the applet is deselected.
  Handling a command must not write to persistent memory for this state.

### State

* Chain in progress: the instruction byte and the two parameter bytes of the chain, or nothing.
* Reception: how many bytes of the chain in progress were stored so far.
* Emission: what is being sent, one of
  * a range of the working buffer, given by an offset and a length,
  * one `Record`,
  * an array of `Record`: the data of its entries one after the other, from the first entry until the first
    null entry or the end of the array,
  
  and how much of it was already sent.
* Record kept for PUT DATA: one `Record` and one offset, which another class stores here between the commands
  of a chained PUT DATA.

"Forget the emission" below means: nothing is being sent anymore, and the record kept for PUT DATA and its
offset are dropped too.

### Members

* `public TransmitManager()`: allocates the RAM objects. Does not allocate the persistent buffer.
* `public byte[] GetRamBuffer()`: the working buffer.
* `public byte[] GetFlashBuffer()`: the persistent buffer, null if it was never allocated.
* `public void ClearRamBuffer()`: fills the working buffer with zeros and forgets the emission.
* `public void ClearFlashBuffer()`: nothing if the persistent buffer does not exist. If the platform supports
  the deletion of objects, the buffer is released and the deletion requested. Otherwise it is filled with
  zeros and kept.
* `static boolean isCommandChainingCLA(APDU apdu)` (package visibility): true when the bit 10 of the class
  byte of the command is set. The method of the platform with the same purpose must not be used: it does not
  exist in Java Card 2.2.1.
* `public void AbortChain()`: if a chain is in progress, it is forgotten, the count of bytes received goes
  back to zero and the record kept for PUT DATA is dropped. Nothing otherwise.
* `public void processChainInitialization(APDU apdu)`: see below.
* `public short doChainingOrExtAPDU(APDU apdu) throws ISOException`: reception in the working buffer.
* `public short doChainingOrExtAPDUFlash(APDU apdu) throws ISOException`: reception in the persistent buffer.
* `public void processGetResponse(APDU apdu)`: the GET RESPONSE command: sends the next piece.
* `public void sendRecord(APDU apdu, Record data)`
* `public void sendRecords(APDU apdu, Record[] data)`
* `public void sendDataFromRamBuffer(APDU apdu, short offset, short length)`
* `public Record returnCachedRecord()`: the record kept for PUT DATA, or null.
* `public void setCachedRecord(Record record)`
* `public short returnCachedOffset()`: the offset kept for PUT DATA, 0 if none.
* `public void setCachedOffset(short offset)`
* `public void clearCachedRecord()`: drops the record kept for PUT DATA and puts its offset back to 0.

### processChainInitialization

Called at the beginning of every command, before the command itself is handled and before its data is
received.

1. If a chain is in progress, or if the command has the chaining bit:
   * the instruction must be one of PERFORM SECURITY OPERATION, GENERATE ASYMMETRIC KEY PAIR or PUT DATA,
     6884 otherwise;
   * if no chain is in progress, a chain starts with the instruction and the parameters of this command;
   * else if the instruction or the parameters are not the ones of the chain, 6900;
   * else if the command does not have the chaining bit, it is the last one: the chain is not in progress
     anymore. The count of bytes received is kept: the reception below needs it.
2. If a range of the working buffer is being sent and is not finished, and the instruction is not
   GET RESPONSE: the host gave up reading. The working buffer is filled with zeros and the emission is
   forgotten.
3. If the instruction is not PUT DATA, the record kept for PUT DATA is dropped.

### Reception

Both methods do the same thing with a different buffer. The command is in its initial state: its data was not
received yet.

* All the data of the command is received and appended to the buffer, after the bytes received by the previous
  commands of the chain. The data of an extended length command arrives in several pieces.
* Data which would go past the end of the buffer: 6A84.
* If the command has the chaining bit, the chain is not finished: the method does not return. It ends the
  command with the status 9000, by throwing an `ISOException` with this value, so the caller does not use
  incomplete data.
* Otherwise the method returns the total number of bytes in the buffer, and the count of bytes received goes
  back to zero for the next command.

`doChainingOrExtAPDUFlash` allocates the persistent buffer first if it does not exist. A `SystemException`
during this allocation gives 6A84 when its reason is `NO_RESOURCE`, 6F00 otherwise.

### Emission

`sendRecord`, `sendRecords` and `sendDataFromRamBuffer` start an emission and send its first piece.
`processGetResponse` sends the next piece of the emission in progress.

* `sendRecord` and `sendRecords` first fill the working buffer with zeros and forget the previous emission.
* `sendDataFromRamBuffer` first forgets the previous emission, without touching the working buffer: the data
  to send is in it.

Sending a piece:

* The number of bytes the host accepts is the expected length that the platform reports when the command
  switches to the outgoing direction. When it reports 0, 256 is used. Exception: when it reports 0 and the
  instruction of the current command is GENERATE ASYMMETRIC KEY PAIR, nothing is sent in this answer and the
  whole data is left for GET RESPONSE.
* The piece is what is left to send, limited to this number of bytes.
* If something is left after this piece, the command ends with 61xx, where xx is the number of bytes left
  when it is lower than 256, and 00 otherwise.
* If nothing is left, the working buffer is filled with zeros, the emission is forgotten and the command ends
  normally (9000).
* GET RESPONSE when nothing is being sent: an empty answer and 9000.

Sending an array of records must not need a buffer as large as the whole data: the total can be several
kilobytes. The working buffer can be used for that, it holds nothing useful during such an emission.
