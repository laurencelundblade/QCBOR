
![QCBOR Logo](https://github.com/laurencelundblade/qdv/blob/dev/v2logo.png?raw=true)

## QCBOR 2.0 Beta

This is a QCBOR 2.0 beta release. It is suitable for test and prototyping,
but not commerical use. The planned 2.0 changes are complete and stable,
but they are not fully tested or documented.

QCBOR 2.0.0 is compatible with 1.x.x with one exception that can be overriden
with a call to QCBORDecode_Compatibilityv1().

Please file issues found with this release in GitHub.

## Differences between QCBOR v1 and v2

- **Improved tag handling**
  - Tag numbers that aren't processed now cause a decode error instead of
    being silently ignored. This is more correct decoding behavior; the v1
    behavior is still available in a compatibility mode.
  - New API for explicitly decoding tag numbers, which makes them easier
    to work with.
  - Plug-in scheme for custom tag content decoders.
- **Serialization modes and conformance checking**
  - Encode modes for preferred-plus serialization, deterministic encoding
    and dCBOR.
  - Map sorting and duplicate label detection when encoding.
  - Decode modes that check input for conformance with preferred-plus
    serialization, deterministic encoding and dCBOR.
  - QCBOR has always rejected input that isn't well-formed. These modes add
    checks beyond well-formedness.
- **Improved number handling**
  - Full support for bignums, decimal fractions and big floats including
    there serialization as preferred-plus.
  - Full support for 65-bit negative integers (down to -2^64).
- **Encoding in low-memory environments**
  - Streamed encoding mode, so the encoded output doesn't have to fit
    in one buffer.
  - Indefinite-length string encoding.
- **Reorganized headers**
  - The public interface is split into several header files,
    grouped by function.

### Compatibility with QCBOR v1

QCBOR v2 handles tag numbers more strictly than v1. A tag number changes
the type of the item it applies to, so ignoring an unrecognized tag
number can silently produce a wrong result. For this reason, v2 reports
an error when a tag number is not processed. QCBOR v1 ignored such tag
numbers.

In QCBOR v2, every tag number must be consumed in one of three ways:

- Explicitly, by calling `QCBORDecode_VGetNextTagNumber()`.
- By a tag content decoder, such as `QCBORDecode_DateEpochTagCB()`,
  installed with `QCBORDecode_InstallTagDecoders()`.
- By a spiffy decode function that expects the tag, such as
  `QCBORDecode_GetTBigNumber()`.

If a tag number is not consumed in one of these ways, decoding fails
with `QCBOR_ERR_UNPROCESSED_TAG_NUMBER`.

The second difference is that v2 does not install any tag content
decoders by default. In v1, tags such as big numbers, big floats, and
URIs were recognized automatically and converted to the corresponding
QCBOR types. In v2, you must install these decoders yourself.

For many protocols, the stricter v2 behavior gives a more correct
implementation, so restore v1 behavior only if you need it. There are
three options:

- To get full v1 behavior, call `QCBORDecode_CompatibilityV1()`. This
  disables the error for unprocessed tag numbers and installs the same
  tag content decoders that v1 used.

- To install the v1 tag content decoders but keep the error for
  unprocessed tag numbers, call:

  ```c
  QCBORDecode_InstallTagDecoders(pMe, QCBORDecode_TagDecoderTablev1, NULL);
  ```

- To relax the tag number consumption requirement without
  installing the tag content decoders, set
  `QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS`

### Forward Change Porting from 1.x.x

All changes made to QCBOR 1.x.x since QCBOR 2.0.0 was forked
away from it have been forward-ported into QCBOR 2.0.0. This
includes better version indication, make system and CI.
This also includes bug fixes and tests to validate bug fixes.

The intent is to keep QCBOR 2.0.0 a super set of 1.x.x. 
The intent is also to not add new features to QCBOR 1.x.x.

## Manifesto

* Maximal set of CBOR features with mininum object code
* Implement everything in RFC 8949 and some other CBOR RFCs
* Very small object code for very simple protocols
* Rich feature set to support complex CBOR protocol stacks 
* Small simple memory use model without malloc()
* Clear, fully documented public interface
* Commercial quality test coverage and secure coding 
* Minimal dependency — C99 and a few standard library functions
* Works out of the box without configuration
* #ifdefs only optimize and disable features for constrained environments

## Standards

* [RFC8949](https://tools.ietf.org/html/rfc8949) The CBOR Standard. (Nearly everything
except full (complex) duplicate detection))
* [RFC7049](https://tools.ietf.org/html/rfc7049) The previous CBOR standard.
Replaced by RFC 8949.
* [RFC8742](https://tools.ietf.org/html/rfc8742) CBOR Sequences
* [RFC8943](https://tools.ietf.org/html/rfc8943) CBOR Dates
* [dCBOR](https://www.ietf.org/archive/id/draft-mcnally-deterministic-cbor-11.html) "dCBOR, deterministic encoding"

## Dependency
* C99 or C++11
* <stdint.h>, <stddef.h>, <stdbool.h> and <string.h>
* <math.h>, but it can be excluded.

## Documentation

Full API documentation is at https://www.securitytheory.com/qcbor-docs/

## Building, Releases and Packages

See doc/Building.md

## Comparison to TinyCBOR

TinyCBOR is a popular widely used implementation. Like QCBOR,
it is a solid, well-maintained commercial quality implementation. This
section is for folks trying to understand the difference in
the approach between QCBOR and TinyCBOR.

TinyCBOR's API is more minimalist and closer to the CBOR
encoding mechanics than QCBOR's. QCBOR's API is at a somewhat higher
level of abstraction.

QCBOR really does implement just about everything described in
RFC 8949.  TinyCBOR implements a smaller part of the standard.

No detailed code size comparison has been made, but in a spot check
that encodes and decodes a single integer shows QCBOR about 25%
larger.  QCBOR encoding is actually smaller, but QCBOR decoding is
larger. This includes the code to call the library, which is about the
same for both libraries, and the code linked from the libraries. QCBOR
is a bit more powerful, so you get value for the extra code brought
in, especially when decoding more complex protocols.

QCBOR tracks encoding and decoding errors internally so the caller
doesn't have to check the return code of every call to an encode or
decode function. In many cases the error check is only needed as the
last step or an encode or decode. TinyCBOR requires an error check on
each call.

QCBOR provides a substantial feature that allows searching for data
items in a map by label. It works for integer and text string labels
(and at some point byte-string labels). This includes detection of
items with duplicate labels. This makes the code for decoding CBOR
simpler, similar to the encoding code and easier to read. TinyCBOR
supports search by string, but no integer, nor duplicate detection.

QCBOR provides explicit support many of the registered CBOR tags. For
example, QCBOR supports big numbers and decimal fractions including
their conversion to floats, uint64_t and such.

Generally, QCBOR supports safe conversion of most CBOR number formats
into number formats supported in C. For example, a data item can be
fetched and converted to a C uint64_t whether the input CBOR is an
unsigned 64-bit integer, signed 64-bit integer, floating-point number,
big number, decimal fraction or a big float. The conversion is
performed with full proper error detection of overflow and underflow.

QCBOR has a special feature for decoding byte-string wrapped CBOR. It
treats this similar to entering an array with one item. This is
particularly use for CBOR protocols like COSE that make use of
byte-string wrapping.  The implementation of these protocols is
simpler and uses less memory.

QCBOR's test suite is written in the same portable C that QCBOR is
where TinyCBOR requires Qt for its test. QCBOR's test suite is
designed to be able to run on small embedded devices the same as
QCBOR.

## Code Status

This is the 2.0 beta release. It has large changes and feature
additions. It's not ready for commericial use yet. The main short
coming is the need for more testing of the newer features. Commercial
release is planned for 2027.

QCBOR 2.0.0 is a large change relative to 1.x with many new 
features and large internal changes in the implementation. With some minor
exceptions, 2.0.0 is compatible with 1.x. QCBOR 2.0.0 has a
mode that will make it exactly compatible with 1.x

The official QCBOR commercial quality release (as of this writing) is
QCBOR 1.7. It is very stable. Only small fixes and features additions have been
made to it over the last years.

Starting in 2026, AI, Claude in particular, is used to generate some
of the changes and many of the test cases as can be seen in the GitHub
history. All AI contributions are thoroughly and completely reviewed.

QCBOR was originally developed by Qualcomm. It was [open sourced
through CAF](https://source.codeaurora.org/quic/QCBOR/QCBOR/) with a
permissive Linux license, September 2018 (thanks Qualcomm!).


## Other Software Using QCBOR

* [t_cose](https://github.com/laurencelundblade/t_cose) implements enough of
[COSE, RFC 8152](https://tools.ietf.org/html/rfc8152) to support
[CBOR Web Token (CWT)](https://tools.ietf.org/html/rfc8392) and
[Entity Attestation Token (EAT)](https://tools.ietf.org/html/draft-ietf-rats-eat-06).
Specifically it supports signing and verification of the COSE_Sign1 message.

* [ctoken](https://github.com/laurencelundblade/ctoken) is an implementation of
EAT and CWT.

## Credits
* Ganesh Kanike for porting to QSEE
* Mark Bapst for sponsorship and release as open source by Qualcomm
* Sachin Sharma for release through CAF
* Tamas Ban for porting to TF-M and 32-bit ARM
* Michael Eckel for Makefile improvements
* Jan Jongboom for indefinite length encoding
* Peter Uiterwijk for error strings and other
* Michael Richarson for CI set up and fixing some compiler warnings
* Máté Tóth-Pál for float-point disabling and other
* Dave Thaler for portability to Windows
* Maksim Hayder for QCBORDecode_GetItemsInMap() security report
* Jujian for finding and reporting some bugs and security issues
* Ernesto Cruz for reporting tag content recursion issue
* Harriet Wang -- CMO, logo design
* Brian Sipos for lots of packaging, CI and release stuff 
* Florian Stosse for bug fixez
* dojut for absolute value sanitizer fix

### Copyright for this README

Copyright (c) 2018-2026, Laurence Lundblade. All rights reserved.
Copyright (c) 2021-2023, Arm Limited. All rights reserved.
