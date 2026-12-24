## Unreleased

* Initialize typed properties to defaults.
* Use cryptographically secure randomness for order IDs and unique IDs.
* Add `UploadOrderResult::getOrderId()` method.
* Validate missing `TransactionKey` in responses.
* Use `lastSegment` when `NumSegments` missing.
* Improve `AES::unpad()` error messages.

## 3.2

* Verify bank X002 response signatures.
* Extract processor services for ZIP/AES/Base64.
* Normalize PEM certificates before fingerprinting.
* Secure nonce generation with `random_bytes()`.
* Require certificate for 3.0 digest.
* Validate AES cipher and IV.
* Catch XML load errors.
* Use `DecryptionException` for RSA failures.

## 3.1

* Added Logger.
* Add `curlOptions` client option.
* Safety & Stability & Documentation improvements.

## 3.0

* Support large files upload.
* Updated custom keyring details.
* Dynamic Orders.
* Updated EDS logic.
* Updated `Timestamp` format.
* Added `SystemID` support.
* Added `Parameter` to BTF.
* Added `HAC` order type.
* Fix Upload orders Digest.
* Fix `BankX509Generator`

## 2.5

* Added `HCS` order type.
* Changed `options` for `createUserSignatures`.

## 2.4

* Fixed HVE order type.
* Change algo to generate OrderId for EBICS 2.4
* Validation schema for Request.
* Update CustomerCreditTransferBuilder.
* Add debugger for requests option.
* Support specify custom keyring details for Authorization & Encryption.
* Add support upload txt file.
* Added `BKA` order type.
* Optimized upload transaction.
* Fix decryption for data.
* Optimized memory usage.

## 2.3

* Support specify custom keyring details for Electronic Signature.
* Support switching A005/A006
* Change signature for KeyringManagerInterface. Attributes `USER.A.Version` moved from Bank to Keyring.
* Add `withES` param for downloading order types. Default `withES=false`.
* Extended OrderData handler.
* Add CountryCode for FUL.
* Add Parameters for FDL.
* Add ParserFormat for BTD.
* Client methods signatures refactoring.

## 2.2

* Change signature for KeyringManagerInterface. Attributes `IsCertified`, `Version` moved from Bank to Keyring.
* Change signature for EbicsInterface. Attributes `X509Generator`, moved from EbicsClient to Keyring `certificateGenerator`.
* Remove UTF-8 encoding for content.
* Support EBICS TS mode.
* Add 'xml_files' parser for order data.
* Updated BTD method signature.
* Added support for EBICS version 2.4.
* Added option to specify custom PDF Factory.
* Changed pdf generator to FPDF.
* Add methods `XEK` order type for EBICS 3.0
* Add method to check keyring.
* Add method to change keyring password.
* Changed logic for certificate storing into keyring.

## 2.1

* Up supported PHP version to >= 7.4
* Add `FUL`, `H3K` order type for EBICS 2.5
* Add methods `YCT`, `ZSR`, `Z54` order type for EBICS 3.0
* Major update for keyring manager. Added Array & File keyring managers instead of keyring.
* Add responseHandler into ClientInterface
* Add $storageCallback for download methods that handle acknowledge.
* Fix UTF-8 encoding.
* Added CurlHttpClient and PsrHttpClient to use standard client.
* Updated AbstractX509Generator to handle custom options.
* Improved Bank-letter
* Fixed padding for encoding that caused problems for upload methods.
* Added XE3
* Fixed CCT, CDD builder.
