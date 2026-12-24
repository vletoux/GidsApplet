# Specification 03: the applet class and the cryptographic commands

<!--
SPDX-FileCopyrightText: 2026 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
SPDX-License-Identifier: MIT
-->

## Context

Java Card 2.2.1 applet, package `com.mysmartlogon.gidsApplet`, implementing a GIDS smart card (Generic
Identity Device Specification of Microsoft, commands of ISO 7816-4 and 7816-8). Reminder of the platform:
no `int`, `long`, `String` nor collections; arithmetic on `short` with explicit casts; a `byte` is signed, so
comparisons with constants above 0x7F need a cast; no automatic garbage collection, so nothing is allocated in
a command unless this specification says so. `javacard.framework.*`, `javacard.security.*` and
`javacardx.crypto.Cipher` are available.

One deliverable: `GidsApplet.java`, the complete class `public class GidsApplet extends Applet`, except one
method which exists already and is kept (see "Kept method"). Comments in English. No license header.

Status words, thrown with `ISOException.throwIt`:
6700 `SW_WRONG_LENGTH`, 6882 `SW_SECURE_MESSAGING_NOT_SUPPORTED`, 6982 `SW_SECURITY_STATUS_NOT_SATISFIED`,
6984 `SW_DATA_INVALID`, 6985 `SW_CONDITIONS_NOT_SATISFIED`, 6A80 `SW_WRONG_DATA`, 6A81 `SW_FUNC_NOT_SUPPORTED`,
6A84 `SW_FILE_FULL`, 6A86 `SW_INCORRECT_P1P2`, 6D00 `SW_INS_NOT_SUPPORTED`, 6E00 `SW_CLA_NOT_SUPPORTED`,
6F00 `SW_UNKNOWN`, 9000 `SW_NO_ERROR`, 61xx `SW_BYTES_REMAINING_00` (all in `ISO7816`).

## Existing classes (do not write them)

`GidsPINManager`: `GidsPINManager()`; `void DeauthenticateAllPin()`; `void SetKeyReference(CRTKeyFile key)`;
command handlers `void processVerify(APDU)`, `void processChangeReferenceData(APDU)`,
`void processResetRetryCounter(APDU)`, `void processGeneralAuthenticate(APDU)`;
`void returnPINStatus(APDU apdu, short id)`: sends the answer itself.

`TransmitManager`: handles command chaining, extended data and answers longer than one APDU.

* `TransmitManager()`
* `void processChainInitialization(APDU apdu)`: must be called for every command, before it is handled
* `void AbortChain()`: forget a chain which is in progress
* `void processGetResponse(APDU apdu)`: the GET RESPONSE command
* `byte[] GetRamBuffer()`: a transient work buffer of 530 bytes; `void ClearRamBuffer()`
* `short doChainingOrExtAPDU(APDU apdu) throws ISOException`: receive the data of the command, which can come in
  several chained commands. Returns the total length when all of it has arrived; the data is then in the RAM
  buffer from the index 0. While parts are still expected it does not return: it ends the command itself by
  throwing an `ISOException` with 9000.
* `void sendDataFromRamBuffer(APDU apdu, short offset, short length)`: send an answer held in the RAM buffer,
  whatever its length
* `void ClearFlashBuffer()`

`GidsFileSystem` (the root of the file tree, a `File`):

* `GidsFileSystem(GidsPINManager pinManager, TransmitManager transmitManager, short fileID, byte[] fileControlParameter, byte[] fileControlInformation, byte[] fileManagementData)`
* command handlers `void processSelectFile(APDU apdu, boolean selectingApplet)`, `void processCreateFile(APDU)`,
  `void processDeleteFile(APDU)`, `void processActivateFile(APDU)`, `void processGetData(APDU)`,
  `void processPutData(APDU)`
* `CRTKeyFile findKeyCRT(byte keyID) throws NotFoundException`: the key with this reference
* from `File`: `void CheckPermission(GidsPINManager pinManager, byte operation)` (returns when allowed, throws
  the right `ISOException` itself otherwise), `boolean HasAccessRule(byte operation)`, `void setState(byte state)`

`File` constants: `ACL_OP_DF_TERMINATE`, `ACL_OP_KEY_GETPUBLICKEY`, `ACL_OP_KEY_MANAGE_SEC_ENV`,
`ACL_OP_KEY_GENERATE_ASYMETRIC` (this spelling), `STATE_TERMINATED`.

`CRTKeyFile` (a key, a `File`):

* `void SaveKey(RSAPublicKey publicKey, RSAPrivateCrtKey privateKey)`
* `RSAPublicKey GetPublicKey()`, `RSAPrivateCrtKey GetPrivateKey()`: null when the key has not been generated or imported
* `void CheckUsage(byte operation, byte algRef) throws NotFoundException`: the key accepts this usage

`UtilTLV` (static), on lists of simple TLV objects (one tag byte, a length field, the value):
`short findTag(byte[] tlv, short offset, short length, byte tag) throws NotFoundException, InvalidArgumentsException`
(position of the tag byte), `short decodeLengthField(byte[] buf, short offset) throws InvalidArgumentsException`,
`short getLengthFieldLength(byte[] buf, short offset)`, `boolean isTLVconsistent(byte[] tlv, short offset, short length)`.

Exceptions `NotFoundException`, `InvalidArgumentsException`, `NotEnoughSpaceException` (checked).

## Members with a fixed name

Other classes and the kept method use them:

* `private GidsPINManager pinManager`, `private GidsFileSystem fs`, `private TransmitManager transmitManager`
* `public static final boolean DEF_PRIVATE_KEY_IMPORT_ALLOWED = true`
* `public static final byte` constants: `INS_PERFORM_SECURITY_OPERATION = 0x2A`,
  `INS_GENERATE_ASYMMETRIC_KEYPAIR = 0x47`, `INS_PUT_DATA = 0xDB`, `INS_GET_RESPONSE = 0xC0`

## Kept method

`private void importPrivateKey(APDU apdu) throws ISOException` exists and is not part of this work. Write it as
an empty method whose body is the single comment `// KEPT`; it will be replaced by the existing one.

## Life cycle

* `public static void install(byte[] bArray, short bOffset, byte bLength)`: creates the applet. The parameters
  are not used.
* Constructor (`protected`): creates the PIN manager, the transmit manager, the transient memory of the security
  environment, the RSA ciphers and the file system, then registers the applet (`register()`).
  * Three RSA ciphers are needed: PKCS#1 v1.5 padding, OAEP padding and no padding. OAEP is optional on a card:
    when `Cipher.getInstance` reports `CryptoException.NO_SUCH_ALGORITHM` for it, the applet works without it.
    Any other failure is not caught.
  * The file system is created with the identifier 0x3F00 and three constant arrays:
    * file control parameters: `62 08 82 01 38 8C 03 03 30 30`
    * file control information: `61 12 4F 0B A0 00 00 03 97 42 54 46 59 02 01 73 03 40 01 C0`
    * file management data: `64 09 5F 2F 01 60 7F 65 02 80 00`
* `public boolean select()`: calls `transmitManager.ClearFlashBuffer()` and accepts the selection.
* `public void deselect()`: calls `pinManager.DeauthenticateAllPin()`.

## Dispatch

`public void process(APDU apdu)`

1. When one of the secure messaging bits of CLA (mask 0x0C) is set: 6882.
2. `transmitManager.processChainInitialization(apdu)`.
3. When one of the three upper bits of CLA (mask 0xE0) is set: 6E00. Otherwise the command is given to its
   handler according to INS; an unknown INS is 6D00.

| INS | Handler |
|---|---|
| 0x20 | `pinManager.processVerify` |
| 0x22 | MANAGE SECURITY ENVIRONMENT, below |
| 0x24 | `pinManager.processChangeReferenceData` |
| 0x2A | PERFORM SECURITY OPERATION, below |
| 0x2C | `pinManager.processResetRetryCounter` |
| 0x44 | `fs.processActivateFile` |
| 0x47 | GENERATE ASYMMETRIC KEY PAIR, below |
| 0x87 | `pinManager.processGeneralAuthenticate` |
| 0xA4 | `fs.processSelectFile(apdu, selectingApplet())` |
| 0xC0 | `transmitManager.processGetResponse` |
| 0xCB | GET DATA, below |
| 0xDB | PUT DATA, below |
| 0xE0 | `fs.processCreateFile` |
| 0xE4 | `fs.processDeleteFile` |
| 0xE6 | TERMINATE DF, below |

4. When step 3 ends with an `ISOException` whose status is neither 9000 nor 61xx, `transmitManager.AbortChain()`
   is called and the exception goes on. This covers the 6E00 and 6D00 of step 3, not the 6882 of step 1.

## TERMINATE DF (INS E6)

* P1 and P2 must be zero: 6A86.
* `fs.CheckPermission(pinManager, File.ACL_OP_DF_TERMINATE)` must pass.
* The root must have an explicit rule for this operation: when `fs.HasAccessRule(File.ACL_OP_DF_TERMINATE)` is
  false, 6982. (GIDS: only the conditions defined in the access mode byte are enforced; without a rule the
  command cannot be executed.)
* The state of the root becomes `File.STATE_TERMINATED`.

## GET DATA (INS CB)

Three cases according to P1 P2.

**3F FF, information from the applet.** The data is received with `apdu.setIncomingAndReceive()`.

* Ten bytes starting with 0x70: request of a public key, `70 08 84 01 <key reference> A5 03 7F 49 80`. Only the
  length, the first byte and the key reference (fifth byte) are looked at. Unknown key: 6984.
  `CheckPermission(pinManager, File.ACL_OP_KEY_GETPUBLICKEY)` on the key must pass. The answer is the public key,
  in the format below; a key without public key gives an empty answer.
* Four bytes `5C 02 <identifier on two bytes>`: status of a PIN. The identifiers 7F71, 7F72 and 7F73 are given to
  `pinManager.returnPINStatus(apdu, identifier)`; another identifier: 6984.
* Anything else: 6984.

**2F 01, EF.ATR.** The data is received; it must be exactly `5C 00`, otherwise 6984. The answer is the 22 bytes
`43 01 F4 47 03 08 01 80 46 0C 4D 79 53 6D 61 72 74 4C 6F 67 6F 6E`.

**Other values.** `fs.processGetData(apdu)`, called before anything has been received.

### Format of a public key

`7F 49 L { 81 L modulus, 82 L public exponent }`, the length fields in the shortest BER form (one byte up to
127, `81 xx` up to 255, `82 xx xx` above). The modulus has as many bytes as the key size (`getSize()` is in
bits). It is built in the RAM buffer of the transmit manager, cleared first, from the index 0, and sent with
`sendDataFromRamBuffer`. A 4096 bit key fits in the buffer.

## GENERATE ASYMMETRIC KEY PAIR (INS 47)

* P1 and P2 must be zero: 6A86.
* The data is received with `apdu.setIncomingAndReceive()`. It is one TLV object (its tag is not checked) whose
  value is a list of simple TLV objects holding the key reference, tag 0x83, one byte, and the mechanism, tag
  0x80, one byte. A malformed structure, a missing object or another length: 6984.
* Unknown key: 6984. `CheckPermission(pinManager, File.ACL_OP_KEY_GENERATE_ASYMETRIC)` on the key must pass.
* Mechanism: 0x06 RSA 1024 bits, 0x07 RSA 2048, 0x08 RSA 3072, 0x09 RSA 4096; another value: 6A81.
* A new RSA key pair with CRT private key is generated (`KeyPair.ALG_RSA_CRT`). A `CryptoException` with the
  reason `NO_SUCH_ALGORITHM` gives 6A81, another one 6F00. A `SystemException` with the reason `NO_RESOURCE`
  gives 6A84, another one 6F00.
* The pair is given to the key with `SaveKey` and the answer is the public key, in the format above.

A key pair object is allocated by each successful command; this is accepted.

## MANAGE SECURITY ENVIRONMENT (INS 22)

Selects the key and the algorithm of the next PERFORM SECURITY OPERATION, or the key of the next GENERAL
AUTHENTICATE.

* The data is received with `apdu.setIncomingAndReceive()` and must be a list of whole simple TLV objects: 6984.
* P1 = 0x41 (computation, decipherment): the algorithm reference is in the tag 0x80, one byte, and the key
  reference in the tag 0x84, one byte.
* P1 = 0x81 or 0xC1 (authentication): the key reference is in the tag 0x83, one byte, and the algorithm
  reference is 0x02.
* P1 = 0xF3: 6984. Any other P1: 6A81.
* A missing object or another length: 6984. Unknown key: 6984.
* `key.CheckUsage(P2, algorithm reference)` must not throw `NotFoundException`: 6984.
* `CheckPermission(pinManager, File.ACL_OP_KEY_MANAGE_SEC_ENV)` on the key must pass.
* With P1 = 0x81 or 0xC1 the key is given to `pinManager.SetKeyReference`; with P1 = 0x41
  `pinManager.SetKeyReference(null)` is called.
* The key and the algorithm reference are remembered until the applet is deselected or the card reset
  (transient memory, `CLEAR_ON_DESELECT`, allocated in the constructor). Nothing is remembered when the command fails.

## PERFORM SECURITY OPERATION (INS 2A)

P1 P2 = 9E 9A: signature. P1 P2 = 80 86: decipherment. Other values: 6A86.

Both use the key remembered by MANAGE SECURITY ENVIRONMENT. Each time the key is used: when no key is
remembered, 6985; `CheckPermission(pinManager, File.ACL_OP_KEY_MANAGE_SEC_ENV)` on the key must pass again,
because the PIN may have been unverified since the key was selected. A key without private key: 6985.

**Signature.** The key is obtained first. The upper four bits of the algorithm reference give the operation:

* 0x10, padding made by the host: the data is received with `doChainingOrExtAPDU`, and the block is processed
  with the private key without any padding (the no padding cipher in `Cipher.MODE_ENCRYPT`). The result is sent
  with `sendDataFromRamBuffer`.
* 0x50, PKCS#1 v1.5 padding made by the card: the data is received with `apdu.setIncomingAndReceive()`; more
  than 247 bytes: 6700. The data is processed with the private key and the PKCS#1 cipher in
  `Cipher.MODE_ENCRYPT`, and the result is sent with `sendDataFromRamBuffer`.
* Other values: 6985.

**Decipherment.** In this order:

1. The data is received with `doChainingOrExtAPDU`. It is the cryptogram alone.
2. The upper four bits of the algorithm reference give the padding to remove: 0x80 OAEP, 0x40 PKCS#1 v1.5,
   0x00 none. Other values: 6A81. OAEP when the card does not have it: 6A81.
3. The key is obtained.
4. The cryptogram must have exactly the size of the modulus: 6700.
5. It is deciphered with the private key. A `CryptoException`: 6A80. The clear text is never longer than 256
   bytes and is sent in one piece with `apdu.setOutgoingAndSend` from the APDU buffer.

## PUT DATA (INS DB)

P1 P2 = 3F FF: `importPrivateKey(apdu)`. Other values: `fs.processPutData(apdu)`. Nothing is received before.

## Deliverable

`GidsApplet.java`.

## Addendum A: cards which do not have every cryptographic object

Remark of the author: Java Cards differ, and some do not provide all the objects used here (a cipher
algorithm, `KeyPair` for a given size or at all, a key size). The applet must install and work with what the
card has, and answer cleanly for the rest. This replaces what the sections above say on these points.

* Constructor: each of the three ciphers is optional, not only OAEP. A `CryptoException` with the reason
  `NO_SUCH_ALGORITHM` from `Cipher.getInstance` means that the cipher is absent; the installation goes on.
  Any other failure is still not caught.
* A command which needs an absent cipher answers 6A81, before any cryptographic operation. For the signature
  this check comes after the key has been obtained (the security status is reported first); for the
  decipherment it keeps the place given in step 2.
* Nothing which may be missing on a card is created in the constructor apart from these ciphers: in particular
  no `KeyPair` and no key object. They are created by GENERATE ASYMMETRIC KEY PAIR only, where
  `NO_SUCH_ALGORITHM` gives 6A81 as already specified. This also covers the creation of the `KeyPair` object
  itself and the call to `genKeyPair`, and a `CryptoException` thrown while the result is given to `SaveKey`
  or read to build the answer (6A81 for `NO_SUCH_ALGORITHM`, 6F00 otherwise).
* A failure of the signature computation itself (`CryptoException` from `init` or `doFinal`) gives 6F00, except
  `ILLEGAL_VALUE`, which is a block the key cannot process: 6A80.
