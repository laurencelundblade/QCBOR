@page Numbers Numbers


# Integers {#Integers}

## Integers Quick Start

Integers that fit in an int64_t serve almost all use cases, though
CBOR supports a larger range.

QCBOREncode_AddInt64() and QCBORDecode_GetInt64() encode and decode
an int64_t.

QCBORDecode_VGetNext() works too. If the integer fits in an int64_t,
it is returned as a @ref QCBORItem of type @ref QCBOR_TYPE_INT64.


## A Single Unified Integer Space {#IntegerUnification}

CBOR has a single, unlimited integer space. This is hard to see in
RFC 8949, but it is there, and the CBOR community agrees on it. QCBOR
calls this "integer unification."

It corresponds the integers as defined by mathematics and denoted by Z.

This fits languages like Python and Ruby, which also have a single
integer space, very well. It is messy for C, and so also for QCBOR.

Understanding integer unification requires the distinction between
the data model and serialization. Take the number 5. In the data
model there is only the value 5, but CBOR has several ways to
serialize it, and all of them yield the same value, 5.
Floating-point is not part of this space, so 5 and 5.0 are not the
same value. See draft-ietf-cbor-serialization and @ref Serialization
for a fuller explanation.

CBOR serializes the integer space with major types 0 and 1 and
bignums (tags 2 and 3). This is where it gets messy: CBOR's types
don't map exactly onto C's types, and C has no standard
representation for bignums.


## Offset-of-One for Negative Integers {#OffsetOfOne}

The integer data model has only one zero; there is no negative zero.
CBOR's integer serialization has no negative zero either, unlike CBOR
floating-point, which follows IEEE 754 and has one.

To achieve this, CBOR offsets negative values by one when it
serializes them. QCBOR calls this the offset-of-one. In major type 1,
an argument n represents the value -1 - n:

| Value    | n         | Encoded              |
| :------- | :-------- | :------------------- |
| -1       | 0         | 0x20                 |
| -256     | 255       | 0x38ff               |
| -(2^64)  | (2^64)-1  | 0x3bffffffffffffffff |

When encoding 1 is subtracted. When decoding 1 is added.

QCBOR handles the offset-of-one for you in most APIs. It shows up only
for 65-bit negative integers and negative bignums; see
@ref Negative65BitInts and @ref NegativeBignums.


## 65-Bit Negative Integers {#Negative65BitInts}

Most CPUs and C implementations represent signed integers in two's
complement, and C also has unsigned integers. The argument of CBOR
major types 0 and 1 is at most 64 bits, so this section is about
64-bit integers.

In a way, CBOR integers are 65 bits: a sign bit plus a 64-bit
magnitude. That doesn't match the natural types of most CPUs or of C.

QCBORDecode_VGetNext() returns major types 0 and 1 as follows:

1. A value that fits in an int64_t, from -(2^63) to (2^63)-1, is
   returned as @ref QCBOR_TYPE_INT64.
2. A value that fits in a uint64_t, from 2^63 to (2^64)-1, is
   returned as @ref QCBOR_TYPE_UINT64.
3. What remains is -(2^63)-1 down to -(2^64). These values are
   returned as @ref QCBOR_TYPE_65BIT_NEG_INT: a uint64_t in
   @c val.uint64, with the type indicating that it is negative. The
   offset-of-one is NOT applied, so @c val.uint64 holds n, and the
   value is -1 - n.

For encoding, QCBOREncode_AddUInt64() covers the uint64_t range, and
QCBOREncode_AddNegativeUInt64() takes n for the 65-bit range, the
same form the decoder returns.

Implementations of protocols that only need the range of an int64_t
can treat the other two types as out-of-range errors.
QCBORDecode_GetInt64() does this.

TODO: improve above text

## Bignums

Tags 2 and 3 fill out the rest of the integer space. Note that they
can also encode the same values as major types 0 and 1. They are
discussed in @ref Bignums.


## Integer Unification in RFC 8949

TODO: explain Section 3.4.3

# Floating-Point {#Floating-Point}

## Floating-Point Quick start

There are subtle issues for floating-point numbers that are discussed
in this section, but they aren't a factor for most that just want to
encode and decode IEEE 754 floating-point numbers of the C type
double.

All floating-point features are enabled by default.

To encode a floating-point value, use QCBOREncode_AddDouble().

To decode, use QCBORDecode_VGetNext(), check whether the returned item
has type @ref QCBOR_TYPE_DOUBLE, and access the dfNum member of the
@ref QCBORItem.  Alternatively, call QCBORDecode_GetDouble().

Both `INFINITY` and `NAN` are supported.

QCBOR primarily uses the type `double` in its API because converting
from `float` to `double` never loses precision or range.

If, however, you are using QCBOR in an environment with no support for
floating-point at all, compile QCBOR with `USEFULBUF_DISABLE_ALL_FLOAT`
macro defined. In this configuration, all support is removed including
the use of the types `double` and `float` in the interface.

Now, own to the more subtle issuses.


## Floating-Point Serialization

CBOR floating-point encoding is perhaps the most compact way possible,
especially compared to JSON which uses text strings.  CBOR makes use
of IEEE single and half-precision in encoding when their use doesn't
reduce precision or range.  This is particularly great for values like
0.0, INFINITY, -INFINITY and NaN which encode in 3 bytes instead of 9
if they were encoded as a double.  (CBOR floating-point encodes with a
type byte plus the IEEE 754 representation).

CBOR also allows any size IEEE representation to be used to encode any
value.  For example, 0.0 can be encoded (serialized) with double,
single or half-precision.

When there is no restriction on what IEEE size is used to encode a
particular value it is called "general serialization" as described
draft-cbor-serialization.  The format definitions that make up general
serialization are those for major type 7 in RFC 8949.

The compact serialization is called "ordinary serialization".  It is a
standard defined in draft-cbor-serializaiton.  It requires the use of
the most compact IEEE representation that will preserve the precision
and range of the value being encoded.  Except for NaN handling, it is
the same compact encoding of floats that is part of "preferred
serialization" defined in RFC 8949.

Since orindary serialization has only one way to encode every IEEE
value represented by a double, it is also deterministic for
floating-point values.  For example, it is permitted only to encode
the value 0.0 as half-precision.

All of QCBOR's main methods for encoding float-point will do so using
ordinary serialization.

All of QCBOR's methods of decoding floating-point are able to decode
general serialization.

QCBOREncode_AddDoubleRaw() and QCBOREncode_AddFloatRaw() do not do
preferred serialization.  One reason to them is NaN payloads.  Another
reason would be for a protocol or a receiver that deosn't support
single or half-precision.

Some discussion of half-precision is warranted.  It is fully and
formally defined and standardized in IEEE 754.  It is very useful in
CBOR for the compactness it brings for very commonly encoded values
like 0, 1.0, 2.0, 4.0,...  While It is not commonly supported in
programming environments, most CBOR decoders to support it.  Sample
code to do the conversion from half-precision to single/double
precision is provided in RFC 8949.  It is performed with shifts and
masks.  It doesn't need any special hardware for floating point or any
special support from the compiler.  THus, CBOR's use of half-precision
is interoperable and not a problem.

QCBOR normally accepts floating point with any serialization for any
size.  For example if you call GetDouble() and the value is encoded
with half-precision, it will succeed.  If you want to be sure the
serialization is not general, QCBOR decoding provides an option to
check that the input is serialized according to ordinary
serialization.


## Overview of QCBOR's Floating-Point Features

### Float Encoding

The main means for encoding is QCBOREncode_AddDouble().  It will
produce preferred-plus serialization, the most compact form.  This is wide
spread practice and decodable by all but the most incapable CBOR
libraries.

QCBOREncode_AddFloat() is also available, mostly to avoid a cast from
float to double, should you use float in your code.  It also does
preferred-plus serialization.

QCBOREncode_AddDoubleRaw() and QCBOREncode_AddFloatRaw() always output
the IEEE 754 type they are named for.  They do no processing at all.

CBOR supports a tag (new data type) called a "big float".  There is no
limit to the size of the mantissa and thus no limit to the precision
it can encode.  The exponent is a 64-bit integer, which is not
unimited, but is very large for an exponent.  QCBOR supports this with
QCBOREncode_AddTBigFloat() for a 64-bit mantissa and
QCBOREncode_AddTBigFloatBigMantissa() for an unlimited mantissa.  "bit
floats" are a whole separate data type then regular floats in CBOR.
There is no number space unification or equivalence like there are for
bignums and integers.

TODO: dates?


### Float Decoding {#Floating-Point-Decode}

Most commonly, floats are decoded with QCBORDecode_VGetNext().  This
decodes double, single and half-precision and returns the value as a
double.  QCBORDecode_GetDouble() works same way. NaN and inifinity
are supported. See @ref NaNs.

QCBORDecode_VGetNext() can decode big floats if the tag handler,
QCBORDecode_ExpMantissaTagCB(), for it is installed.  They are
returned in the structure QCBORExpAndMantissa.

QCBORDecode_GetTBigFloat() and QCBORDecode_GetTBigFloatBigMantissa()
can also be used to decode a bignum.

QCBOR supports a number of decode options that do conversions.

QCBORDecode_GetInt64Convert() and
GetIntQCBORDecode_GetInt64ConvertAll() always return a 64-bit signed
integer.  GetInt64Convert() supports the float types double, single
and half-precision.  GetInt64ConvertAll() adds big float support.
This conversion does rounding to the nearest integer.  There are
similar functions for unsigned integer.  Since the floating-point
range is much larger than the 64-bit integer range, this conversion
will often result in QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW.

QCBORDecode_GetDoubleConvert() and GetDoubleConvertAll() always
returns a double. They can convert the basic integer types to double.
They will loose precision for integers larger than 52 bits because a
double has only 52 bits of precission whereas a integer can have 64.
GetDoubleConvertAll() adds conversion for big float and bignums.

QCBORDecode_GetNumberConvertPrecisely() can return both floats and
integers.  It can decode both floats and integers.  It returns
integers when the value can be represented as such without a loss in
conversion.  It never looses precision in a conversion.

There is no comprehensive conversion (yet) to bignums or big
floats, though that might be useful.

The conformace setting QCBOR_DECODE_ONLY_PREFERRED_NUMBERS affects
floats in two ways.  First it will error out if the float was not
encoded in shortest form.  Second, it will error out if a NaN with a
payload is encountered.

The conformance setting QCBOR_DECODE_ONLY_REDUCED_FLOATS will result
in a error integer values encoded as floats are encountered.  This is
part of the dCBOR requirements.


## NaNs {#NaNs}

NaNs have been a subtle, complicated, and controversial issue in the
design of CBOR. For detailed background, see the appendix in
draft-cbor-serialization.

Most protocols don't use NaNs, and they can be generally ignored.  If
decoding a floating-point value yields NAN (see <math.h>), it can be
usually considered an error. That said, QCBOR provides good support
for NaNs.

The simplest case is a quiet NaN. Unlike NaNs with payloads, quiet
NaNs do not carry extra bits. All CBOR serialization types and all
versions of QCBOR support quiet NaNs, which are represented by the
constant NAN from <math.h>.

Complications arise with NaNs that include payloads (sometimes called
non-trivial NaNs). These carry extra bits and are not widely
supported.  The recommendation is not to make use of NaN payloads, but
if you must, read on.

Because NaNs with payloads are rarely used and inconsistently
supported across CBOR libraries and programming languages, QCBOR
discourages their use. Support must be explicitly enabled on a
per-instance basis by setting @ref QCBOR_ENCODE_CONFIG_ALLOW_NAN_PAYLOAD
and @ref QCBOR_DECODE_MODE_ALLOW_NAN_PAYLOADS.

To encode a NaN with a payload, you must first construct it manually.
The C language does not provide standard facilities for this, so it
requires bit-level manipulation using shifts and masks, along with a
solid understanding of IEEE 754 floating-point representation.

In QCBOR v2, use QCBOREncode_AddDoubleRaw() or
QCBOREncode_AddFloatRaw() to encode a float or double containing a NaN
payload. On decoding, QCBORDecode_VGetNext() and
QCBORDecode_GetDouble() will return NaNs with payloads if they have
been allowed.

NaN handling differs slightly between QCBOR versions. QCBOR v1 follows
RFC 8949, particularly its “preferred serialization” rules. QCBOR v2
follows draft-cbor-serialization, including “preferred-plus
serialization.” The distinction primarily affects how NaNs with
payloads are treated.

If you are thinking about NaN payloads, really, really don't.  Try
some meditation or medication. Join a cult. A cult is probably better
than NaN payloads. I've wasted part of my life on NaN payloads. You
should not.

### Protocol Design

It is my opinion that protocols should avoid NaNs.

Instead, use null to indicate that a value is absent or invalid.  This
approach is consistent with how missing or erroneous values are
represented for CBOR integers, and it aligns with JSON, which does not
support NaNs. If a protocol is intended to work across both CBOR and
JSON, null is the more portable and interoperable choice.

Even more so, protocols should avoid non-trivial NaNs. Other protocol
structures can easily be invented to do what they do. Non-trivial NaN
support is poor in most programming languages, unevenly supported in
CBOR libraries, and doesn't work in JSON.


## Compile-Time Floating-Point Configuration

By default, all floating-point functions are enabled and available.
This section describes how to partially or fully disable
floating-point features when needed.

Before detailing the library compile-time options, note that for the
most part, floating-point code won't be linked unless it is called
(assuming compiler/linker dead stripping). QCBOR minimizes internal
dependencies, so this is effective. During encoding, no floating-point
code is linked unless called; during decoding, only a small amount is
linked. It may not be necessary to reconfigure the QCBOR library just
for the sake of code size reduction in statically linked,
dead-stripped applications.

### `#define QCBOR_DISABLE_PREFERRED_FLOAT`

The main purpose of this is to reduce object code. It removes many
floating-point features:

- No preferred serialization encoding of float-point numbers
- Half-precision decoding is disabled -- decoding attempts will fail
- Single-precision values are not converted to double during decoding
- dCBOR number processing via QCBORDecode_GetNumberConvertPrecisely() is unavailable
- Floating-point decode conformance checks for dCBOR and other are unavailable

With this defined, single and double-precision floating-point numbers
can still be encoded and decoded. Some conversion of floating-point to
and from integers, bignums and such is also
supported. Floating-point dates are still supported.

### `#define QCBOR_DISABLE_FLOAT_HW_USE`

The main purpose of this is to remove dependencies, for easier
portability when only minimal floating-point support is needed. The
dependencies removed are:

- `<math.h>` and `<fenv.h>`
- The math library (libm, -lm)

In addition, QCBOR performs no floating-point operations other than
copying values: no arithmetic, no comparisons and no conversions
between floating-point and integer types.

This does not remove use of the types `double` and `float` from QCBOR,
but limits use of them to representing values to be encoded and
decoded.

QCBOR uses its own implementation, based on bit shifts and masks, for
conversion between half, single and double-precision floating-point.
Preferred serialization of floating-point values therefore still works
with this defined (unless @ref QCBOR_DISABLE_PREFERRED_FLOAT is also
defined).

This reduces dependency on floating-point support to a minimum, but
the compiler still needs a way to handle `double` and `float` values.
Some ABIs pass and return them in FPU registers, which requires an FPU.
On Arm targets without an FPU, use the soft-float ABI
(`-mfloat-abi=soft`). Since QCBOR only copies floating-point values,
no soft-float library routines are needed. Use
@ref USEFULBUF_DISABLE_ALL_FLOAT to eliminate all floating-point use.

No functions are removed. The following conversions are disabled and
set the error @ref QCBOR_ERR_HW_FLOAT_DISABLED:

- Floating-point to integer: QCBORDecode_GetInt64Convert(),
  QCBORDecode_GetUInt64Convert(), QCBORDecode_GetInt64ConvertAll(),
  QCBORDecode_GetUInt64ConvertAll() and their InMapN and InMapSZ
  variants, with @ref QCBOR_CONVERT_TYPE_FLOAT on a floating-point
  item.
- Bignums, decimal fractions and big floats to double:
  QCBORDecode_GetDoubleConvertAll() and its InMapN and InMapSZ
  variants.
- Epoch dates (tag 1) whose content is floating-point:
  QCBORDecode_GetTEpochDate() and its InMapN and InMapSZ variants,
  and QCBORDecode_GetNext() when the epoch-date tag decoder is
  installed, for example by QCBORDecode_CompatibilityV1() or
  @ref QCBORDecode_TagDecoderTablev1.

Encoding, decoding of floating-point values, conversion of single to
double, conversion of integers to double,
QCBORDecode_GetNumberConvertPrecisely(), and integer epoch dates and
days are not affected.


#### `#define USEFULBUF_DISABLE_ALL_FLOAT`

The main purpose of this is to completely elimate dependency
on floating-point:

- The type `double` and `float` are not used.
- Decoding functions return @ref QCBOR_ERR_ALL_FLOAT_DISABLED if a floating-point value is encountered
- Encoding functions for floating-point values are unavailable
 
#### Compiler options

Compilers support a number of options that control which float-point
related code is generated. For example, it is usually possible to give
options to the compiler to avoid all floating-point hardware and
instructions, to use software and replacement libraries instead. These
are usually bigger and slower, but these options may still be useful
in getting QCBOR to run in some environments in combination with
`QCBOR_DISABLE_FLOAT_HW_USE`.  In particular, `-mfloat-abi=soft`,
disables use of hardware instructions for the float and double types
in C for some architectures.
 

# Bignums {#Bignums}

## Basics

A bignum is an integer of arbitrary size, limited only by the memory
available to hold it.

Both the QCBOR APIs and the CBOR encoding represent a bignum as a byte
string holding the magnitude, most significant byte first (network
byte order), plus a separate sign. In the QCBOR APIs the sign is a
boolean; in the encoding it is the tag number, 2 for positive and 3
for negative. Negative values are offset by one when encoded; see
@ref NegativeBignums.

CBOR has a unified integer number space. Bignums and the integers
encoded as major types 0 and 1 all belong to it, so the way an integer
is encoded or represented doesn't change its value. For example, the
integer 5 can be encoded as 0x05 (major type 0) or as 0xc24105 (tag 2
bignum). In a QCBOR API it might be an int64_t holding 5 or a one-byte
byte string containing 0x05. In every case the value is 5.
Floating-point values are a separate number space, so 5.0 is not the
same value.

This has two consequences. First, a CBOR-based protocol can't attach
any meaning to whether an integer was encoded as major type 0 or 1 or
as tag 2 or 3. Second, the QCBOR integer and bignum APIs interoperate:
a value encoded with QCBOREncode_AddInt64() can be decoded with
QCBORDecode_GetTBigNumber(), and a bignum that is small enough can be
decoded with QCBORDecode_GetInt64ConvertAll().

The choice of API therefore comes down to the range of values the
application needs. Use the bignum APIs for values that don't fit in
an int64_t or uint64_t. On the wire, though, only values outside
-(2^64) to (2^64)-1 actually need a bignum. The values from -(2^64)
to -(2^63)-1 fit in major type 1 but not in any C integer type; see
the discussion of 65-bit negative numbers in @ref BignumPreferred.

Most protocols use only small integers, so the QCBOR bignum APIs are
rarely needed.


## Offset-of-One for Negative Bignums {#NegativeBignums}

Tag number 2 marks a positive bignum and tag number 3 a negative one.
For tag 2, the byte string is the magnitude (absolute value), so 256
encodes as 0xc2420100.

For tag 3, as for major type 1, a byte string holding n represents
-1 - n. This is the negative number offset-of-one, or offset-of-one
for short. Encoding subtracts one from the magnitude; decoding adds
one.

The bignum decoding APIs that apply the offset-of-one require an
output buffer, because adding one makes the byte string one byte
longer when it is empty or all 0xff bytes. This is unusual in CBOR,
where decoded bytes can usually be returned as a pointer into the
input.

QCBOREncode_AddTBigNumberRaw() and QCBORDecode_GetTBigNumberRaw()
leave the offset-of-one to the caller, which is simple to do when the
bytes go straight to a bignum math library. They are much smaller and
the decoder needs no buffer.

| Value    | Magnitude | Tag 3 content | Encoded     |
| :------- | :-------- | :------------ | :---------- |
| -1       | 0x01      | (empty == 0)  | 0xc340      |
| -256     | 0x0100    | 0xff          | 0xc341ff    |
| -257     | 0x0101    | 0x0100        | 0xc3420100  |
| -65536   | 0x010000  | 0xffff        | 0xc342ffff  |

These examples, and 256 above, don't follow preferred-plus
serialization, which would encode them as integers; see
@ref BignumPreferred.

## Preferred-Plus Serialization {#BignumPreferred}

For integers including bignums, there's no difference between 
the main serializations defined in draft-ietf-cbor-serialization (preferred-plus and deterministic)
and RFC 8949 (preferred and section 4.2.1). They are all deterministic by allowing exactly one encoding of a given integer value:

- Any value in the range of major types 0 and 1, -(2^64) to (2^64)-1,
  is encoded as major type 0 or 1, never as a bignum. This is integer
  unification.
- The argument of major type 0 or 1 is encoded in the shortest form
  that holds it.
- A bignum's byte string has no leading zeros.

The following tables shows examples of the integer unification and
other preferred-plus requirements.

| Value      | Bignum encoding            | Preferred-plus encoding    |
| :--------- | :------------------------- | :------------------------- |
| 5          | 0xc24105                   | 0x05                       |
| 256        | 0xc2420100                 | 0x190100                   |
| -256       | 0xc341ff                   | 0x38ff                     |
| -(2^64)    | 0xc348ffffffffffffffff     | 0x3bffffffffffffffff       |
| 2^64       | 0xc249010000000000000000   | same (needs a bignum)      |
| -(2^64)-1  | 0xc349010000000000000000   | same (needs a bignum)      |

Strictly speaking, integer unification isn't about serialization. It
doesn't change how a bignum or an integer is serialized. Instead it
changes the data model. Normally each CBOR tag is its own data type,
but tags 2 and 3 are folded into the same integer number space as
major types 0 and 1.

Major type 1 can also encode integers that need 65 bits: 64 bits of
magnitude plus a sign. These are the values from -(2^63)-1 down to
-(2^64), and they fit in neither an int64_t nor a uint64_t. Languages
with built-in bignums, such as Python and Ruby, handle them naturally,
but C does not, and CPUs have no instructions for them.

Preferred-plus serialization makes these values unavoidable. Because
everything down to -(2^64) must be encoded as major type 1, an encoder
converting a bignum in this range must produce them and a decoder must
accept them. QCBOR's bignum functions handle them with explicit code
that carries the major type 1 argument (n, where the value is -1 - n)
as a uint64_t plus a sign. The magnitude of -(2^64) is 2^64, which
takes 9 bytes, so a decode output buffer of at least 9 bytes covers
every value in the major type 0 and 1 range.

### Bignums in Decimal Fractions and Big Floats {#BignumMantissas}

The mantissa of a decimal fraction (tag 4) or big float (tag 5) can be
either a major type 0 or 1 integer or a bignum. This comes from the
definitions of those tags, not from integer unification or preferred-plus serialization, though the
effect is similar. A bignum mantissa is always explicitly a tag,
since nothing else in the array can identify it as a bignum.

Integer unification still applies to the mantissa under preferred-plus
serialization. QCBOREncode_AddTDecimalFractionBigMantissa() and
QCBOREncode_AddTBigFloatBigMantissa() write the mantissa as an integer
when it fits in major type 0 or 1. With
@ref QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS set, decoding
rejects a bignum mantissa that would fit.


## Borrowed Bignum Tag Content {#BignumBorrowedContent}

Like QCBOR's other tag encoding and decoding functions, the bignum
functions can operate on borrowed tag content: the tag content without
the tag number (see @ref AreTagsOptional). Borrowing raises two issues
specific to bignums: the sign, and the loss of type information.

### The Sign

Normally the tag number, 2 or 3, carries the sign. With borrowed tag
content there is no tag number, so nothing in the byte string says
whether the value is negative. A protocol that uses borrowed bignum
content must therefore either specify that the sign is always the
same, typically positive, or carry the sign some other way. Either
way, the application supplies the sign to QCBOR.

On encode, QCBOREncode_AddTBigNumber() with
@ref QCBOR_ENCODE_AS_BORROWED uses the sign to decide whether to apply
the offset-of-one, but outputs no tag number.
QCBOREncode_AddTBigNumberNoPreferred() does the same.
QCBOREncode_AddTBigNumberRaw() with @ref QCBOR_ENCODE_AS_BORROWED
ignores the sign, since it applies no offset-of-one.

On decode, QCBORDecode_GetTBigNumber() with
@ref QCBOR_TAG_REQUIREMENT_NOT_A_TAG takes the sign as an input rather
than returning it, so that it knows whether to apply the
offset-of-one. With @ref QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, the sign
is an input that is replaced by the tag's sign if the item turns out
to be tagged. QCBORDecode_GetTBigNumberRaw() handles the sign the same way,
but since it applies no offset-of-one, it only passes the sign through.

A protocol item that uses borrowed content may also be subject to
preferred-plus serialization or RFC 8949 core deterministic encoding.
Integer unification then applies: a value in the range of major types
0 and 1 is encoded as an integer, and anything else as a byte string.
A decoder can tell the two forms apart. In the integer form the major
type carries the sign, so on encode the sign selects major type 0 or
1, and on decode the sign comes from the data rather than from the
caller. Only the byte-string form depends on the protocol's sign. Such
an item should be defined as either an integer or a byte string (CDDL
`int / bstr`), not a byte string only.

If the protocol carries the sign in another item, it should say what
happens when that sign and the major type disagree. If it fixes the
sign as positive, the application should check that a decoded integer
isn't negative.

### Type Information

Some protocols use the type of a data item to convey information or
to tell it apart from its neighbors. For example, a position in an
array might hold either a byte-string hash or a number, with the type
telling the decoder which it is. Or a protocol might use the
difference between an integer and a float to indicate units of
measurement.

Borrowed bignum content gives up most of this. A borrowed bignum is a
bare byte string, or under preferred serialization a bare integer or
byte string. These are two of the most common types, so a borrowed
bignum can't share a position with other byte strings or integers.

Explicit tagging helps only partly. A tag distinguishes a bignum from
a plain byte string, but under preferred serialization a small value
is still a bare integer. In any case, a protocol can't give a bignum a
different meaning from an integer with the same value (see
@ref BigNumbers "Basics").


## Bignums in Protocols {#BignumProtocols}

From a protocol's point of view, a bignum field takes one of four
forms. Two choices decide which: whether the field is explicitly
tagged or uses borrowed tag content, and whether preferred
serialization applies. The protocol design should say explicitly
whether the field is tagged and, for borrowed content, how the sign
is determined. The serialization may also be set by the design, or it
may come from the context the protocol is used in, such as a larger
protocol that requires preferred or deterministic serialization.

The examples use 5, which fits in major type 0, and
-18446744073709551618, which is -(2^64)-2 and has tag content
0x010000000000000001 after the offset-of-one.

### Preferred, Explicitly Tagged

This is probably the most common and straightforward form. Note that
the value appears as a plain integer, with no tag, whenever it fits in
major type 0 or 1.

- 5: `0x05`
- -18446744073709551618: `0xc349010000000000000001`
- Encode: QCBOREncode_AddTBigNumber() with @ref QCBOR_ENCODE_AS_TAG.
- Decode: QCBORDecode_GetTBigNumber() with
  @ref QCBOR_TAG_REQUIREMENT_TAG.

### Preferred, Borrowed

The field is an integer when the value fits in major type 0 or 1, and
a byte string otherwise. The integer form carries its own sign; the
protocol must say how the sign is determined for the byte-string form.

- 5: `0x05`
- -18446744073709551618: `0x49010000000000000001`, negative by the
  protocol's rule
- Encode: QCBOREncode_AddTBigNumber() with
  @ref QCBOR_ENCODE_AS_BORROWED.
- Decode: QCBORDecode_GetTBigNumber() with
  @ref QCBOR_TAG_REQUIREMENT_NOT_A_TAG. The sign is an input for the
  byte-string form.

### Non-Preferred, Explicitly Tagged

The field is always a tagged bignum; major types 0 and 1 never
appear.

- 5: `0xc24105`
- -18446744073709551618: `0xc349010000000000000001`
- Encode: QCBOREncode_AddTBigNumberNoPreferred() with
  @ref QCBOR_ENCODE_AS_TAG, or QCBOREncode_AddTBigNumberRaw() if the
  caller applies the offset-of-one.
- Decode: QCBORDecode_GetTBigNumber(), which also accepts the integer
  form, or QCBORDecode_GetTBigNumberRaw(), which doesn't and leaves
  the offset-of-one to the caller. Either way,
  @ref QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS must not be
  set.

### Non-Preferred, Borrowed

The field is always a byte string, with the sign given by the
protocol.

- 5: `0x4105`
- -18446744073709551618: `0x49010000000000000001`, negative by the
  protocol's rule
- Encode: QCBOREncode_AddTBigNumberNoPreferred() with
  @ref QCBOR_ENCODE_AS_BORROWED, or QCBOREncode_AddTBigNumberRaw() if
  the caller applies the offset-of-one.
- Decode: QCBORDecode_GetTBigNumber(), or
  QCBORDecode_GetTBigNumberRaw() if the caller applies the
  offset-of-one, with @ref QCBOR_TAG_REQUIREMENT_NOT_A_TAG.
  @ref QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS must not be
  set.

The non-preferred encoders can't be used when
@ref QCBOR_ENCODE_CONFIG_ONLY_PREFERRED_BIG_NUMBERS is set; see
@ref BignumAPIs.


## QCBOR APIs {#BignumAPIs}

There are several ways to encode and decode bignums differing in

QCBOR has several ways to encode and decode bignums. They differ in
convenience, object code size and how they handle the offset-of-one
and integer unification. These tables list the QCBOR v2 APIs, which
provide full suport. The more limited and still supported v1 functions 
are covered in @ref BignumV1.

Bignums, decimal fractions and big floats are all tags, so these APIs operate on 
tags. Those with a "T" in their name take a
@c uTagRequirement parameter, so they can either require a tag number
or operate on borrowed tag content. The ConvertAll() functions, such
as QCBORDecode_GetInt64ConvertAll(), don't take this parameter and
require the bignum, decimal fraction or big float to have been encoded
with a tag number.

In the tables, X means yes and a blank means no. The columns are:

- Offset-of-one: the offset-of-one is applied (see @ref NegativeBignums).
  Otherwise the caller works with the raw tag content.
- Unification: integer unification is performed (see
  @ref BignumPreferred). A lowercase x encodes the like there is
  integer unification, but for a different reason; see @ref BignumMantissas.
- Size: a rough indication of how much object code is pulled in.

| Encoding Function                               | Offset-of-one | Unification | Size  |
| :---------------------------------------------- | :-----------: | :---------: | :---- |
| QCBOREncode_AddTBigNumber()                     |       X       |      X      | Large |
| QCBOREncode_AddTBigNumberNoPreferred()          |       X       |             | Large |
| QCBOREncode_AddTBigNumberRaw()                  |               |             | Small |
| QCBOREncode_AddTDecimalFractionBigMantissa()    |       X       |      x      | Large |
| QCBOREncode_AddTDecimalFractionBigMantissaRaw() |               |             | Med   |
| QCBOREncode_AddTBigFloatBigMantissa()           |       X       |      x      | Large |
| QCBOREncode_AddTBigFloatBigMantissaRaw()        |               |             | Med   |

| Decoding Function                                     | Offset-of-one | Unification | Size  |
| :---------------------------------------------------- | :-----------: | :---------: | :---- |
| QCBORDecode_GetTBigNumber()                           |       X       |      X      | Large |
| QCBORDecode_GetTBigNumberRaw()                        |               |             | Med   |
| QCBORDecode_VGetNext() with QCBORDecode_BigNumTagCB() |               |             | Small |
| QCBORDecode_ProcessBigNumber()                        |       X       |      X      | Large |
| QCBORDecode_GetInt64ConvertAll()                      |       X       |      x      | Large |
| QCBORDecode_GetUInt64ConvertAll()                     |       X       |      x      | Large |
| QCBORDecode_GetDoubleConvertAll()                     |       X       |      x      | Large |
| QCBORDecode_GetTDecimalFractionBigMantissa()          |       X       |      x      | Large |
| QCBORDecode_GetTBigFloatBigMantissa()                 |       X       |      x      | Large |
| QCBORDecode_GetTDecimalFractionBigMantissaRaw()       |               |      x      | Large |
| QCBORDecode_GetTBigFloatBigMantissaRaw()              |               |      x      | Large |

QCBOREncode_AddTBigNumber() and QCBORDecode_GetTBigNumber() 
perform the offset-of-one and preferred-plus serialization and are the most
straightforward to use.

Decoding functions that apply the offset-of-one and return a bignum
need an output buffer, because adding one to a negative bignum's tag
content can make it one byte longer (see @ref NegativeBignums).

The Raw() functions,
pass the bignum content through unchanged, leaving the offset-of-one to the caller (see @ref NegativeBignums). 
They also leave integer unification to the caller: the encoder writes
a bignum even when the value fits in major type 0 or 1 and doesn't remove
leading zeros, and the decoder doesn't accept a major type 0 or 1 integer. 
The decoder still performs conformance checking; see @ref BignumConformance.

QCBOREncode_AddTBigNumberNoPreferred() is for protocols that require
tag 2 or 3 for a field whatever its value, a choice RFC 8949 Section
4.2.2 leaves to each protocol. It applies the offset-of-one and
removes leading zeros, but always encodes a bignum, even for values
from -(2^64) to (2^64)-1, and encodes zero as tag 2.
QCBORDecode_GetTBigNumber() decodes such a field, since it accepts
both forms.

The NoPreferred() and Raw() encoders can't be used with
@ref QCBOR_ENCODE_CONFIG_ONLY_PREFERRED_BIG_NUMBERS, which
@ref QCBOR_ENCODE_CONFIG_PREFERRED_PLUS and the stricter modes
include. With it set, they always fail with
@ref QCBOR_ERR_NOT_PREFERRED, whatever the value.

QCBORDecode_VGetNext() returns bignums when QCBORDecode_BigNumTagCB()
is installed for tags 2 and 3, for example by
QCBORDecode_CompatibilityV1(). The item has type
@ref QCBOR_TYPE_POSBIGNUM or @ref QCBOR_TYPE_NEGBIGNUM and holds the
tag content as it appears on the wire, the same as
QCBORDecode_GetTBigNumberRaw() returns. For a negative bignum that is
n, not the magnitude. QCBORDecode_BigNumTagCB() performs the same
conformance checking as the Raw() decoder.

To finish decoding such an item, pass it to
QCBORDecode_ProcessBigNumber(). It applies the offset-of-one, converts
major type 0 and 1 integers to bignum form and, if its
@c bBignumConformance argument is true, rejects bignums that don't
conform to preferred-plus serialization. 
It needs an output buffer; see @ref NegativeBignums.

The ConvertAll() functions convert a bignum to an integer when it
fits, or to a double for QCBORDecode_GetDoubleConvertAll(), rounded if
it has more than 53 significant bits. They also convert decimal
fractions and big floats, including those with bignum mantissas.
QCBORDecode_GetTDecimalFractionBigMantissa() and
QCBORDecode_GetTBigFloatBigMantissa() return the mantissa as a bignum.


### Preferred-Plus Decode Conformance Checking {#BignumConformance}

Decode conformance checking is controlled by several flags, each
covering one aspect of preferred-plus serialization. They apply to all
decoding, not just bignums. Three of them matter for bignums:

- @ref QCBOR_DECODE_MODE_ONLY_SHORTEST_CBOR_ARGUMENT requires every
  argument to be encoded in its shortest form. That covers major type
  0 and 1 integers, but also the tag number and the length of a
  bignum's byte string.
- @ref QCBOR_DECODE_MODE_NO_INDEF_LENGTH rejects a bignum whose byte
  string is indefinite-length.
- @ref QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS applies the
  rules specific to bignums. It reports
  @ref QCBOR_ERR_NOT_PREFERRED_BIGNUM for a bignum with leading zeros,
  an empty bignum, or a bignum whose value fits in major type 0 or 1.
  This applies wherever a bignum is decoded, including by the Raw()
  functions and in the mantissas of decimal fractions and big floats.
  QCBORDecode_ProcessBigNumber() has no decode context, so it takes
  this setting as its @c bBignumConformance argument instead.

@ref QCBOR_DECODE_MODE_PREFERRED_PLUS turns on all of these, along
with the check for shortest-form floating-point values.


## Backwards Compatibility with QCBOR v1 {#BignumV1}

QCBOR v1's bignum functions, QCBOREncode_AddTPositiveBignum(),
QCBOREncode_AddTNegativeBignum() and QCBORDecode_GetBignum(), pass the
tag content through without applying the offset-of-one or integer
unification. They are equivalent to QCBOREncode_AddTBigNumberRaw() and
QCBORDecode_GetTBigNumberRaw(). Likewise, v1's decimal fraction and
big float functions with bignum mantissas correspond to the v2 Raw()
mantissa functions. v1's ConvertAll() functions did apply the
offset-of-one, as v2's do.

v1 also always decoded tags 2 and 3 into a @ref QCBORItem of type
@ref QCBOR_TYPE_POSBIGNUM or @ref QCBOR_TYPE_NEGBIGNUM. This is
equivalent to v2 with QCBORDecode_BigNumTagCB() installed.

The v1 functions are still available in v2, marked deprecated.
QCBORDecode_CompatibilityV1() installs QCBORDecode_BigNumTagCB() for
tags 2 and 3, along with v1's other tag decoders and tag number
handling. With it, v2's bignum decoding behaves as v1's did.
