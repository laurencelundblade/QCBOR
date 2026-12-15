# Changelog

All notable changes to QCBOR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [unreleased] 2026-MM-DD

### Fixed
- An effectively infinite loop when the encode CBOR input to
  QCBORDecode_GetInt64ConvertAll() and QCBORDecode_GetUInt64ConvertAll() is
  a big float with exponent INT64_MAX and mantissa 0 and
  QCBOR_CONVERT_TYPE_BIGFLOAT is allowed.
- QCBORDecode_GetInt64ConvertAll() and QCBORDecode_GetUInt64ConvertAll() failed
  and did nothing on big floats with big number mantissas even though
  QCBOR_CONVERT_TYPE_BIGFLOAT was requested.
- QCBORDecode_GetDoubleConvertAll() returned NaN instead of 0.0 for big floats
  and decimal fractions with a zero mantissa and a very large exponent.
- Map searching by label now errors out on all not-well-formed CBOR. It used
  to silently skip such that could be skipped and are associated with the
  error codes QCBOR_ERR_BAD_TYPE_7, QCBOR_ERR_UNSUPPORTED and QCBOR_ERR_BAD_INT.
- No HW FPU is required anymore for floating point support. Setting
  QCBOR_DISABLE_FLOAT_HW_USE still disables support for e.g. conversion
  functions, which might pull Soft FPU functions from the standard library
  which have a high memory footprint.


## [1.7.0] 2026-11-21

### Added
- Going forward, CHANGELOG.md (this file) is the source of truth for change history
  - Text in GitHub release notes will be copied from here 
- New header added: qcbor_config.h for custom configurations. CMake
  generates this for custom configuration installs.
- Support for changing compiled-in limits on nesting and tag numbers
- QCBOR_VERSION_NUMBER allows > and < version number comparison

### Changed
- Default nesting maximum is increased from 15 to 35
- Improve documentation on nesting and tag number limits
- QCBOR_VERSION_STRING no longer has "libqcbor" at the start (comply with convention)
- Establish SOVERSION and ABI version management policy
- Revised & moved qcbor.spec to be much more useful for downstream packagers
- CI now checks qcbor.spec
- Remove Make-based shared lib install because it doesn't handle SOVERSION
- CMake improvements for compiler optimization flags and libm config

### Fixed
- QCBORDecode_GetDoubleConvertAll() and related functions suceeded and returned
  wrong results when the encoded CBOR input is floating-point and conversion
  for float is not requested, for example when conversion types is QCBOR_CONVERT_TYPE_XINT64
- Fix multiple bugs in QCBORDecode_GetDecimalFractionBig() and
  QCBORDecode_GetBigFloatBig() including infinite loops and incorrect
  results. (Sorry these bugs were so bad; test coverage is much expanded).
- Defend against infinite recursion triggered by malformed big floats and
  decimal fractions.
- Exiting a definite-length array/map inside, and at the end of, an
  indefinite-length array/map didn't fully complete the exit; nesting
  tracking was off and a subsequet QCBORDecode_GetNext() succeeded that
  should have failed.
- Fix QCBORDecode_GetArray() and QCBORDecode_GetMap() called on some indefinite
  length arrays or maps nested in definite length arrays or maps. The returned
  CBOR did not include the terminating break.
- QCBORDecode_GetArray(), QCBORDecode_GetMap() and QCBORDecode_VGetNextConsume()
  now error out on recoverable errors; they didn't previously. This is
  a small change in behavior. Behavior now aligns with documentation.
- QCBORDecode_VGetNextConsume() set an uninitialized uNextNestLevel when an
  array or map was truncated (#444).
- Calling QCBORDecode_GetItemsInMap() with an empty search (first item's type
  is QCBOR_TYPE_NONE) on encoded input that is a non-aggregate CBOR type
  (e.g., an integer) resulted in a NULL deference.
- Unpredictable results for QCBORDecode_GetItemsInMap() when getting more 
  than 64 items. Now errors if more than QCBOR_DECODE_MAX_GET_ITEMS.
- Calling QCBORDecode_GetItemsInMap() with an empty search (first item's type
  is QCBOR_TYPE_NONE) on an entered array returned QCBOR_SUCCESS instead of
  QCBOR_ERR_MAP_NOT_ENTERED.
- When QCBOR_NUM_MAPPED_TAGS is re configured to less than QCBOR_MAX_TAGS_PER_ITEM
  and the input has more than QCBOR_NUM_MAPPED_TAGS tag numbers above 
  QCBOR_LAST_UNMAPPED_TAG, the error is not reported and incorrect tag numbers are returned.
- Fix warning from UBSan about incorrect shift in ieee754.
- Fix some #include path names by adding "qcbor/" to the beginning of them.
- QCBOREncode_EncodeHead() wrote before its buffer when uMinLen was more than
  8; it now returns NULLUsefulBufC (#443).
- User-defined error strings now include the correct final decimal digit.



## [1.6.1] - 2025-03-03

### Changed
- Building with cmake is modernized:
  - Cmake-based install is supported
  - Package files are created for use by dependents
  - All configuration options are in the cmake cache
  - A couple of the cmake configuration symbols, QCBOR_OPT_DISABLE_XXX, for floating-point are renamed that may cause a small backward compatibility problem for build environments that turn off float features. This is not an API compatibility issue, just a build environment issue
 - CI internals factoring is improved
- Windows CI is improved

### Fixed
- Small bug fix to QCBORDecode_EnteryArray() -- pItem-> uDataType is set to QCBOR_TYPE_NONE on error.


## [1.6] - 2025-11-23

### Added
- "strings libqcbor.a" can be run to discover the library version (but use cpp macros if your code needs to be version conditional).

### Changed
- Better support for Windows/MSVC:
  - Continuous integration includes Windows/MSVC
  - Fix compiler errors and warnings in the test suite (not the library)
  - Address issues with type "long" which is 32-bits, not 64 in test suite (not the library)
- Fix compiler warnings raised by gcc.
- Remove use of strcpy(), a function often "banned" for security reasons.
- Floating point NaN payload handling: This is an obscure part of CBOR and floating-point. This change only applies to encoding using preferred serialization where floating-point values are reduced to be shorter. This change makes this comply to the (implied) behavior required in RFC 8949. In order to fix this in a uniform way across all CPUs, reliance on the HW floating-point instructions for conversion was replaced by a SW implementation of the conversion.  Warning: NaN payloads are a hotly debated topic in the IETF CBOR working group. The standard behavior for them may change. Don't rely on them unless you are up to speed on the debate.
- This also changes how #ifdef QCBOR_DISABLE_FLOAT_HW_USE and QCBOR_DISABLE_PREFERRED_FLOAT work. When decoding floating-point, singles are usually returned as doubles. Previously this was disabled (singles are returned as singles) by QCBOR_DISABLE_FLOAT_HW_USE. Now it is disabled by QCBOR_DISABLE_PREFERRED_FLOAT.

### Fixed
- QCBORDecode_EnterBstrWrapped() called on an empty string at the very end of the whole CBOR input would fail.
- Bug in QCBORDecode_GetArray() and QCBORDecode_GetMap(). It was previously fixed in 1.5.2 and reintroduced in 1.5.3.



