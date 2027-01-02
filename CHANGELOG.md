# Changelog

See README.md for the differences between QCBOR v1.x and v2.0.

All notable changes to QCBOR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased] - 2026-MM-DD

### Added
- Optimization level can be give as an argument with Makefile

### Changed
- Reduced dependency on <math.h> to the minimum and removed use of <fenv.h>
- QCBORDecode_GetUInt64Convert() error codes are simpler and aligned with
  those of QCBORDecode_GetInt64Convert().
- Range of floating-point tag 0 dates converted adjusted slightly
- Updated documentation for QCBOR_DISABLE_FLOAT_HW_USE
- Conversion of 65-bit negative integers to double by
  QCBORDecode_GetDoubleConvert() rounds more correctly and accurately.
- QCBORDecode_GetDoubleConvert() no longer requires an FPU or a soft float
  library and works even with QCBOR_DISABLE_FLOAT_HW_USE
- QCBORDecode_GetTBigNumberRaw() now handles the sign the same as
  QCBORDecode_GetTBigNumber(). Unless the tag requirement is
  QCBOR_TAG_REQUIREMENT_TAG, pbIsNegative is an input that gives the sign
  of borrowed big number content. Previously borrowed content was always
  reported as positive. Callers using QCBOR_TAG_REQUIREMENT_NOT_A_TAG or
  QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG must now set pbIsNegative before the call.

### Fixed
- UsefulBuf_SkipLeading() returned a pointer just past the end of its input
  when every byte was skipped. It now returns an empty UsefulBufC that points
  to the last byte. Without this fix QCBOREncode_AddTBigNumber(),
  QCBOREncode_AddTBigNumberNoPreferred() and the big mantissa encoders read
  one byte past the end of a big number made only of zero bytes, such as
  h'0000', and encoded that byte in place of the zero.
- Decoding with QCBOR_DECODE_MODE_DCBOR or QCBOR_DECODE_MODE_ONLY_REDUCED_FLOATS
  incorrectly rejected every half-precision float when it should not.  
- Functions with a tag requirement argument, like QCBORDecode_GetTEpochDate(),
  ignored extra outer tag numbers when a tag content decoder was installed for
  the tag. They now return QCBOR_ERR_UNPROCESSED_TAG_NUMBER (except in v1 mode).
  This may cause errors for code that relied on the incorrect behavior.
- Many bignum decoding fixes
  - QCBORDecode_GetTBigNumberRaw() returned the wrong sign for negative big numbers
    when no tag content decoder was installed, which is the default in v2.
  - QCBORDecode_GetTBigNumber() failed on tagged big numbers when no tag content
    decoder was installed.
  - QCBORDecode_GetTBigNumber() always failed on byte strings that are borrowed
    big number content.
  - QCBORDecode_GetTBigNumber() rejected integers when the tag requirement was
    QCBOR_TAG_REQUIREMENT_NOT_A_TAG.
  - QCBORDecode_GetTBigNumber() ignored unprocessed tag numbers on integers. It now
    returns an error.
  - QCBORDecode_GetTBigNumber() could read pbIsNegative before it was set when the
    tag requirement was QCBOR_TAG_REQUIREMENT_TAG combined with
    QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS.
  - Decimal fractions and big floats with a big number mantissa failed to decode
    when QCBORDecode_BigNumTagCB() was not installed, which is the default in v2.
    A tag number on the mantissa other than 2 or 3 is now an error.
- A tag content decoder that called QCBORDecode_GetNextTagNumber() on an item
  in its content caused QCBORDecode_GetNext() to report the tag numbers the
  caller had already consumed with QCBORDecode_VGetNextTagNumber() as
  unprocessed.
- QCBORDecode_EnterBstrWrapped() returned success without entering the byte string
  when a tag content decoder was installed for tag 24 or 63. This includes use of
  QCBORDecode_CompatibilityV1(). QCBORDecode_EnterBstrWrappedFromMapN() and
  QCBORDecode_EnterBstrWrappedFromMapSZ() returned an error.
- Fix sanitizer error at qcbor_number_decode.c:1964 for int64 conversion
- Fix sanitizer error in QCBORDecode_ProcessBigNumber() negating INT64_MIN when
  decoding -9223372036854775808 as a big number


## [2.0.0-beta.1] - 2026-11-18

### Added
- Going forward, CHANGELOG.md (this file) is the source of truth for change history
  - Text in GitHub release notes will be copied from here 
  - Some of the version history from GitHub releases has been copied in here
- QCBOR_VERSION_NUMBER allows > and < version number comparison
- QCBOREncode_OpenSizedBytes() to encoded definite-length strings in streaming mode
- Support for changing compiled-in limits on nesting and tag numbers
  - Documentation
  - Makefile and Cmake support
  - Test coverage for nesting and tag number limits other than defaults
- Add subject documentation on strings
- New header added: qcbor_config.h for custom configurations. CMake
  generates this for custom configuration installs.
- QCBORDecode_SetTagNestMax() to limit tag content decoding recursion to 
  limit and protect stack usage. A limit of 8 levels is set by default.


### Changed
- QCBOR_VERSION_STRING no longer has "libqcbor" at the start (comply with convention)
- Version documentation grouped as a Doxygen topic
- Removed recursion from negative big number encoding
- Expand test coverage of big number encoding
- Source code nits in qcbor_number_encode
- Improve QCBOREncode_OpenBytes() nesting error detection
- Mark UsefulOutBuf_SubString() as deprecated (was not correctly marked so)
- QCBOREncode_CancelBstrWrap() is smaller with less checks for QCBOR_DISABLE_ENCODE_USAGE_GUARDS
- Various documentation clarifications 
- Forward declarations of indefinite length encode stuff
- Rename QCBOR_ERR_ARRAY_DECODE_NESTING_TOO_DEEP to QCBOR_ERR_DECODE_NESTING_TOO_DEEP
- Rename QCBOR_ERR_ARRAY_NESTING_TOO_DEEP to QCBOR_ERR_ENCODE_NESTING_TOO_DEEP
- Improve documentation on nesting and tag number limits
- Default nesting maximum is increase from 15 to 35
- Revised & moved qcbor.spec to be much more useful for downstream packagers
- CI now checks qcbor.spec
- Establish SOVERSION and ABI version management policy
- Remove Make-based shared lib install because it doesn't handle SOVERSION
- CMake improvements for compiler optimization flags and libm config
- User-defined error strings now include the correct final decimal digit.
- New error code classification: halting errors which include unrecoverable
  and conformance errors.
- Large error code renumbering to have more space for future errors and allows
  user-defined unrecoverable and halting errors.
- Map searches by label, VGetNextConsume and related exit or don't exit based
  on whether an error is a halting error.
- Split QCBOR_ERR_DUPLICATE_LABEL into QCBOR_ERR_DECODE_DUPLICATE_LABEL and
  QCBOR_ERR_ENCODE_DUPLICATE_LABEL so all encode errors are disticnt from decode.
- Split QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED out of QCBOR_ERR_NOT_ALLOWED.
- Map lables that are tags are not allowed in v2 (except v1 compat mode).


### Fixed
- Critical bad stack reference bug fix for big number decoding
- Fix encoding of negative big nums that are one non-zero byte followed by zeros
- Documentation / Doxygen -- fix undocumented items and bad references
- When QCBOR_NUM_MAPPED_TAGS is re configured to less than QCBOR_MAX_TAGS_PER_ITEM
  and the input has more than QCBOR_NUM_MAPPED_TAGS tag numbers above
  QCBOR_LAST_UNMAPPED_TAG, the error is not reported and incorrect tag numbers are returned.
- Unpredictable results for QCBORDecode_GetItemsInMap() when getting more 
  than 64 items. Now errors if more than QCBOR_DECODE_MAX_GET_ITEMS.
- QCBORDecode_GetDoubleConvertAll() and related functions suceeded and returned
  wrong results when the encoded CBOR input is floating-point and conversion
  for float is not requested, for example when conversion types is not QCBOR_CONVERT_TYPE_FLOAT.
- QCBORDecode_GetInt64ConvertAll() and related functions succeeded and returned
  wrong results when the encoded CBOR input is floating-point and conversion
  for float is not requested, for example when then conversion type is not QCBOR_CONVERT_TYPE_FLOAT.
- Error reporting for all decode number conversion is more accurate.
- QCBORDecode_ProcessBigNumber() correctly handles integers now and
  omits leading zeros.
- QCBORDecode_GetTDecimalFractionBigMantissaRaw() and
  QCBORDecode_GetTBigFloatBigMantissaRaw() return correct values when
  the encoded mantissa is an integer, including 65-bit negative
  and full 64-bit unsigned values.
- Fix some #include path names by adding "qcbor/" to the beginning of them.
- Calling QCBORDecode_GetItemsInMap() with an empty search (first item's type
  is QCBOR_TYPE_NONE) on encoded input that is a non-aggregate CBOR type
  (e.g., an integer) resulted in a NULL deference.
- Calling QCBORDecode_GetItemsInMap() with an empty search (first item's type
  is QCBOR_TYPE_NONE) on an entered array returned QCBOR_SUCCESS instead of
  QCBOR_ERR_MAP_NOT_ENTERED.
- Fix QCBORDecode_GetArray() and QCBORDecode_GetMap() called on some indefinite
  length arrays or maps nested in definite length arrays or maps. The returned
  CBOR did not include the terminating break.
- Exiting a definite-length array/map inside, and at the end of, an
  indefinite-length array/map didn't fully complete the exit; nesting
  tracking was off and a subsequet QCBORDecode_GetNext() succeeded that
  should have failed.
- QCBORDecode_VGetNextConsume() returns non-recoverable errors. Previously
  it ignored them and returned success.
- More correctly abort decoding of map labels that are arrays or maps.
- Positive big numbers encoded with QCBOR_ENCODE_AS_BORROWED were tagged as
  negative (#439).
- A negative big number of value zero was encoded as -1 or -2^64; it is now
  encoded as 0 (#440).
- The epoch date and days getters no longer overwrite the caller's output with
  an uninitialized value on error (#442).
- QCBORDecode_VGetNextConsume() set an uninitialized uNextNestLevel when an
  array or map was truncated (#444).
- QCBOREncode_EncodeHead() wrote before its buffer when uMinLen was more than
  8; it now returns NULLUsefulBufC (#443).
- UsefulOutBuf_Compare() could read outside the buffer for offsets or
  lengths near SIZE_MAX (#441).


## [2.0.0-alpha.6] - 2025-05-01

### Added
- New API to save and restore decoder state. In particular, to save a decoder state and then abandon some subsequent decoding.

### Changed

- Build and Configuration:
  - Modernize cmake configuration! Works with find_package() and cmake GUIS to select configuration options.
  - Better GitHub CI, particularly for Windows
  - The floating-point configuration documentation is much improved.
  - Better overall build instructions.
- Substantial refactoring of floating-point testing
- Decode conformance checking:
  - Errors reflect specific error, rather than decoder mode
  - Changed names of some of the conformance modes
- Preferred and deterministic serialization no longer allow NaN payloads in alignment with the upcoming draft-cbor-serialization. NaNs with payloads are no longer reduced to single or half-precision. The only way to output a NaN with a payload is QCBOREncode_DoubleRaw() or QCBOREncode_AddFloatRaw().
  
### Fixed
- Small bug fix to QCBORDecode_EnteryArray(). pItem-> uDataType now correctly set to QCBOR_TYPE_NONE on error.
- Fix major bug with QCBOR_DECODE_MODE_ONLY_SORTED_MAPS. It would always error. Expand related test coverage.
