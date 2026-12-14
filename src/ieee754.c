/* ==========================================================================
 * ieee754.c -- floating-point conversion for half, double & single-precision
 *
 * Copyright (c) 2018-2026, Laurence Lundblade. All rights reserved.
 * Copyright (c) 2021, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in file named "LICENSE"
 *
 * Created on 7/23/18
 * ========================================================================== */

#include "qcbor/qcbor_common.h"

#include "ieee754.h"
#include <string.h> /* For memcpy() */


/*
 * This code has long lines and is easier to read because of
 * them. Some coding guidelines prefer 80 column lines (can they not
 * afford big displays?).
 *
 * This code works solely using shifts and masks and thus has no
 * dependency on any math libraries. It can even work if the CPU
 * doesn't have any floating-point support, though that isn't the most
 * useful thing to do.
 *
 * The memcpy() dependency is only for CopyFloatToUint32() and friends
 * which only is needed to avoid type punning when converting the
 * actual float bits to an unsigned value so the bit shifts and masks
 * can work.
 *
 * The references used to write this code:
 *
 *  IEEE 754-2008, particularly section 3.6 and 6.2.1
 *
 *  https://en.wikipedia.org/wiki/IEEE_754 and subordinate pages
 *
 *  https://stackoverflow.com/questions/19800415/why-does-ieee-754-reserve-so-many-nan-values
 *
 *  https://stackoverflow.com/questions/46073295/implicit-type-promotion-rules
 *
 *  https://stackoverflow.com/questions/589575/what-does-the-c-standard-state-the-size-of-int-long-type-to-be
 */




/* ----- Half Precsion ----------- */
#define HALF_NUM_SIGNIFICAND_BITS (10)
#define HALF_NUM_EXPONENT_BITS    (5)
#define HALF_NUM_SIGN_BITS        (1)

#define HALF_SIGNIFICAND_SHIFT    (0)
#define HALF_EXPONENT_SHIFT       (HALF_NUM_SIGNIFICAND_BITS)
#define HALF_SIGN_SHIFT           (HALF_NUM_SIGNIFICAND_BITS + HALF_NUM_EXPONENT_BITS)

#define HALF_SIGNIFICAND_MASK     (0x3ffU) // The lower 10 bits
#define HALF_EXPONENT_MASK        (0x1fU << HALF_EXPONENT_SHIFT) // 0x7c00 5 bits of exponent
#define HALF_SIGN_MASK            (0x01U << HALF_SIGN_SHIFT) // 0x8000 1 bit of sign
#define HALF_QUIET_NAN_BIT        (0x01U << (HALF_NUM_SIGNIFICAND_BITS-1)) // 0x0200

/* Biased    Biased    Unbiased   Use
 *  0x00       0        -15       0 and subnormal
 *  0x01       1        -14       Smallest normal exponent
 *  0x1e      30         15       Largest normal exponent
 *  0x1F      31         16       NaN and Infinity  */
#define HALF_EXPONENT_BIAS        (15)
#define HALF_EXPONENT_MAX         (HALF_EXPONENT_BIAS)    //  15 Unbiased
#define HALF_EXPONENT_MIN         (-HALF_EXPONENT_BIAS+1) // -14 Unbiased
#define HALF_EXPONENT_ZERO        (-HALF_EXPONENT_BIAS)   // -15 Unbiased
#define HALF_EXPONENT_INF_OR_NAN  (HALF_EXPONENT_BIAS+1)  //  16 Unbiased


/* ------ Single-Precision -------- */
#define SINGLE_NUM_SIGNIFICAND_BITS (23)
#define SINGLE_NUM_EXPONENT_BITS    (8)
#define SINGLE_NUM_SIGN_BITS        (1)

#define SINGLE_SIGNIFICAND_SHIFT    (0)
#define SINGLE_EXPONENT_SHIFT       (SINGLE_NUM_SIGNIFICAND_BITS)
#define SINGLE_SIGN_SHIFT           (SINGLE_NUM_SIGNIFICAND_BITS + SINGLE_NUM_EXPONENT_BITS)

#define SINGLE_SIGNIFICAND_MASK     (0x7fffffU) // The lower 23 bits
#define SINGLE_EXPONENT_MASK        (0xffU << SINGLE_EXPONENT_SHIFT) // 8 bits of exponent
#define SINGLE_SIGN_MASK            (0x01U << SINGLE_SIGN_SHIFT) // 1 bit of sign
#define SINGLE_QUIET_NAN_BIT        (0x01U << (SINGLE_NUM_SIGNIFICAND_BITS-1))

/* Biased  Biased   Unbiased  Use
 *  0x0000     0     -127      0 and subnormal
 *  0x0001     1     -126      Smallest normal exponent
 *  0x7f     127        0      1
 *  0xfe     254      127      Largest normal exponent
 *  0xff     255      128      NaN and Infinity  */
#define SINGLE_EXPONENT_BIAS        (127)
#define SINGLE_EXPONENT_MAX         (SINGLE_EXPONENT_BIAS)
#define SINGLE_EXPONENT_MIN         (-SINGLE_EXPONENT_BIAS+1)
#define SINGLE_EXPONENT_ZERO        (-SINGLE_EXPONENT_BIAS)
#define SINGLE_EXPONENT_INF_OR_NAN  (SINGLE_EXPONENT_BIAS+1)


/* --------- Double-Precision ---------- */
#define DOUBLE_NUM_SIGNIFICAND_BITS (52)
#define DOUBLE_NUM_EXPONENT_BITS    (11)
#define DOUBLE_NUM_SIGN_BITS        (1)

#define DOUBLE_SIGNIFICAND_SHIFT    (0)
#define DOUBLE_EXPONENT_SHIFT       (DOUBLE_NUM_SIGNIFICAND_BITS)
#define DOUBLE_SIGN_SHIFT           (DOUBLE_NUM_SIGNIFICAND_BITS + DOUBLE_NUM_EXPONENT_BITS)

#define DOUBLE_SIGNIFICAND_MASK     (0xfffffffffffffULL) // The lower 52 bits
#define DOUBLE_EXPONENT_MASK        (0x7ffULL << DOUBLE_EXPONENT_SHIFT) // 11 bits of exponent
#define DOUBLE_SIGN_MASK            (0x01ULL << DOUBLE_SIGN_SHIFT) // 1 bit of sign
#define DOUBLE_QUIET_NAN_BIT        (0x01ULL << (DOUBLE_NUM_SIGNIFICAND_BITS-1))


/* Biased      Biased   Unbiased  Use
 * 0x00000000     0     -1023     0 and subnormal
 * 0x00000001     1     -1022     Smallest normal exponent
 * 0x000007fe  2046      1023     Largest normal exponent
 * 0x000007ff  2047      1024     NaN and Infinity  */
#define DOUBLE_EXPONENT_BIAS        (1023)
#define DOUBLE_EXPONENT_MAX         (DOUBLE_EXPONENT_BIAS)
#define DOUBLE_EXPONENT_MIN         (-DOUBLE_EXPONENT_BIAS+1)
#define DOUBLE_EXPONENT_ZERO        (-DOUBLE_EXPONENT_BIAS)
#define DOUBLE_EXPONENT_INF_OR_NAN  (DOUBLE_EXPONENT_BIAS+1)




/*
 * Convenient functions to avoid type punning, compiler warnings and
 * such. The optimizer reduces them to a simple assignment. This is a
 * crusty corner of C. It shouldn't be this hard.
 *
 * These are also in UsefulBuf.h under a different name. They are copied
 * here to avoid a dependency on UsefulBuf.h. There is no object code
 * size impact because these always optimze down to a simple assignment.
 */


static inline uint64_t
CopyDoubleToUint64(double d)
{
   uint64_t u64;
   memcpy(&u64, &d, sizeof(uint64_t));
   return u64;
}


/**
 * @brief Assemble sign, significand and exponent into double-precision bits.
 *
 * @param[in] nIsNegative              0 if positive, 1 if negative.
 * @pararm[in] uDoubleSignificand      Bits of the significand.
 * @param[in] nDoubleUnBiasedExponent  Exponent.
 *
 * This returns the bits for a double-precision float, a binary64 as
 * specified in IEEE754. It uses only integer operations so it is
 * available in all configurations.
 */
static uint64_t
IEEE754_AssembleDoubleBits(int      nIsNegative,
                           uint64_t uDoubleSignificand,
                           int      nDoubleUnBiasedExponent)
{
   uint64_t uDoubleBiasedExponent;

   uDoubleBiasedExponent = (uint64_t)(nDoubleUnBiasedExponent + DOUBLE_EXPONENT_BIAS);

   return uDoubleSignificand |
          (uDoubleBiasedExponent << DOUBLE_EXPONENT_SHIFT) |
          ((uint64_t)nIsNegative << DOUBLE_SIGN_SHIFT);
}


#ifndef QCBOR_DISABLE_PREFERRED_FLOAT

static inline double
CopyUint64ToDouble(uint64_t u64)
{
   double d;
   memcpy(&d, &u64, sizeof(uint64_t));
   return d;
}




/**
 * @brief Assemble sign, significand and exponent into double precision float.
 *
 * @param[in] nIsNegative              0 if positive, 1 if negative.
 * @pararm[in] uDoubleSignificand      Bits of the significand.
 * @param[in] nDoubleUnBiasedExponent  Exponent.
 *
 * This returns a double-precision float, a binary64 as specified in
 * IEEE754.
 */
static double
IEEE754_AssembleDouble(int      nIsNegative,
                       uint64_t uDoubleSignificand,
                       int      nDoubleUnBiasedExponent)
{
   return CopyUint64ToDouble(IEEE754_AssembleDoubleBits(nIsNegative,
                                                        uDoubleSignificand,
                                                        nDoubleUnBiasedExponent));
}


/* Public function; see ieee754.h */
double
IEEE754_HalfToDouble(uint16_t uHalfPrecision)
{
   uint64_t uDoubleSignificand;
   int      nDoubleUnBiasedExponent;
   double   dResult;

   /* Pull out the three parts of the half-precision float. Do most of
    * the work in 64 bits because that is what the end result is. It
    * may give smaller code size and will keep static analyzers
    * happier.
    */
   const uint64_t uHalfSignificand      = uHalfPrecision & HALF_SIGNIFICAND_MASK;
   const uint64_t uHalfBiasedExponent   = (uHalfPrecision & HALF_EXPONENT_MASK) >> HALF_EXPONENT_SHIFT;
   const int      nHalfUnBiasedExponent = (int)uHalfBiasedExponent - HALF_EXPONENT_BIAS;
   const int      nIsNegative           = (uHalfPrecision & HALF_SIGN_MASK) >> HALF_SIGN_SHIFT;

   if(nHalfUnBiasedExponent == HALF_EXPONENT_ZERO) {
      /* 0 or subnormal */
      if(uHalfSignificand) {
         /* --- SUBNORMAL --- */
         /* A half-precision subnormal can always be converted to a
          * normal double-precision float because the ranges line up.
          * The exponent of a subnormal starts out at the min exponent
          * for a normal. As the sub normal significand bits are
          * shifted, left to normalize, the exponent is
          * decremented. Shifting continues until fully normalized.
          */
          nDoubleUnBiasedExponent = HALF_EXPONENT_MIN;
          uDoubleSignificand      = uHalfSignificand;
          do {
             uDoubleSignificand <<= 1;
             nDoubleUnBiasedExponent--;
          } while ((uDoubleSignificand & (1ULL << HALF_NUM_SIGNIFICAND_BITS)) == 0);
          /* A normal has an implied 1 in the most significant
           * position that a subnormal doesn't. */
          uDoubleSignificand -= 1ULL << HALF_NUM_SIGNIFICAND_BITS;
          /* Must shift into place for a double significand */
          uDoubleSignificand <<= DOUBLE_NUM_SIGNIFICAND_BITS - HALF_NUM_SIGNIFICAND_BITS;

          dResult = IEEE754_AssembleDouble(nIsNegative,
                                           uDoubleSignificand,
                                           nDoubleUnBiasedExponent);
      } else {
         /* --- ZERO --- */
         dResult = IEEE754_AssembleDouble(nIsNegative, 0, DOUBLE_EXPONENT_ZERO);
      }
   } else if(nHalfUnBiasedExponent == HALF_EXPONENT_INF_OR_NAN) {
      /* NaN or Inifinity */
      if(uHalfSignificand) {
         /* --- NaN --- */
         /* Half-precision payloads always fit into double precision
          * payloads. They are shifted left the same as a normal
          * number significand.
          */
         uDoubleSignificand = uHalfSignificand << (DOUBLE_NUM_SIGNIFICAND_BITS - HALF_NUM_SIGNIFICAND_BITS);
         dResult = IEEE754_AssembleDouble(nIsNegative,
                                          uDoubleSignificand,
                                          DOUBLE_EXPONENT_INF_OR_NAN);
      } else {
         /* --- INFINITY --- */
         dResult = IEEE754_AssembleDouble(nIsNegative, 0, DOUBLE_EXPONENT_INF_OR_NAN);
      }
   } else {
      /* --- NORMAL NUMBER --- */
      uDoubleSignificand = uHalfSignificand << (DOUBLE_NUM_SIGNIFICAND_BITS - HALF_NUM_SIGNIFICAND_BITS);
      dResult = IEEE754_AssembleDouble(nIsNegative,
                                       uDoubleSignificand,
                                       nHalfUnBiasedExponent);
   }

   return dResult;
}


/* Public function; see ieee754.h */
double
IEEE754_SingleToDouble(const uint32_t uSingle)
{
   int      nDoubleUnBiasedExponent;
   uint64_t uDoubleSignificand;
   double   dResult;

   /* Pull out the three parts of the single-precision float. Do most
    * of the work in 64 bits because that is what the end result
    * is. It may give smaller code size and will keep static analyzers
    * happier.
    */
   const uint64_t uSingleSignificand      = uSingle & SINGLE_SIGNIFICAND_MASK;
   const uint64_t uSingleBiasedExponent   = (uSingle & SINGLE_EXPONENT_MASK) >> SINGLE_EXPONENT_SHIFT;
   const int nSingleUnBiasedExponent      = (int)(uSingleBiasedExponent - SINGLE_EXPONENT_BIAS);
   const int nIsNegative                  = (int)((uSingle & SINGLE_SIGN_MASK) >> SINGLE_SIGN_SHIFT);

   if(nSingleUnBiasedExponent == SINGLE_EXPONENT_ZERO) {
      /* 0 or subnormal */
      if(uSingleSignificand) {
         /* --- SUBNORMAL --- */
         /* A single-precision subnormal can always be converted to a
          * normal double-precision float because the ranges line up.
          * The exponent of a subnormal starts out at the min exponent
          * for a normal. As the sub normal significand bits are
          * shifted, left to normalize, the exponent is
          * decremented. Shifting continues until fully normalized.
          */
         nDoubleUnBiasedExponent = SINGLE_EXPONENT_MIN;
         uDoubleSignificand = uSingleSignificand;
         do {
            uDoubleSignificand <<= 1;
            nDoubleUnBiasedExponent--;
         } while((uDoubleSignificand & (1ULL << SINGLE_NUM_SIGNIFICAND_BITS)) == 0);
         /* A normal has an implied 1 in the most significant position
          * that a subnormal doesn't. */
         uDoubleSignificand -= 1ULL << SINGLE_NUM_SIGNIFICAND_BITS;
         uDoubleSignificand <<= (DOUBLE_NUM_SIGNIFICAND_BITS - SINGLE_NUM_SIGNIFICAND_BITS);

         dResult = IEEE754_AssembleDouble(nIsNegative,
                                          uDoubleSignificand,
                                          nDoubleUnBiasedExponent);
      } else {
         /* --- ZERO --- */
         dResult = IEEE754_AssembleDouble(nIsNegative, 0, DOUBLE_EXPONENT_ZERO);
      }
   } else if(nSingleUnBiasedExponent == SINGLE_EXPONENT_INF_OR_NAN) {
      /* NaN or Inifinity */
      if(uSingleSignificand) {
         /* --- NaN --- */
         /* Single-precision payloads always fit into double precision
          * payloads. They are shifted left the same as a normal
          * number significand.
          */
         uDoubleSignificand = uSingleSignificand << (DOUBLE_NUM_SIGNIFICAND_BITS - SINGLE_NUM_SIGNIFICAND_BITS);
         dResult = IEEE754_AssembleDouble(nIsNegative,
                                          uDoubleSignificand,
                                          DOUBLE_EXPONENT_INF_OR_NAN);
      } else {
         /* --- INFINITY --- */
         dResult = IEEE754_AssembleDouble(nIsNegative, 0, DOUBLE_EXPONENT_INF_OR_NAN);
      }
   } else {
      /* --- NORMAL NUMBER --- */
      uDoubleSignificand = uSingleSignificand << (DOUBLE_NUM_SIGNIFICAND_BITS - SINGLE_NUM_SIGNIFICAND_BITS);
      dResult = IEEE754_AssembleDouble(nIsNegative,
                                       uDoubleSignificand,
                                       nSingleUnBiasedExponent);
   }

   return dResult;
}


/**
 * @brief Assemble sign, significand and exponent into single precision float.
 *
 * @param[in] nIsNegative              0 if positive, 1 if negative
 * @pararm[in] uHalfSignificand      Bits of the significand
 * @param[in] nHalfUnBiasedExponent  Exponent
 *
 * This returns the bits for a single-precision float, a binary32 as
 * specified in IEEE754. It is returned as a uint64_t rather than a
 * uint32_t or a float for convenience of usage.
 */
static uint32_t
IEEE754_AssembleHalf(int      nIsNegative,
                     uint32_t uHalfSignificand,
                     int      nHalfUnBiasedExponent)
{
   uint32_t uHalfUnbiasedExponent;

   uHalfUnbiasedExponent = (uint32_t)(nHalfUnBiasedExponent + HALF_EXPONENT_BIAS);

   return uHalfSignificand |
          (uHalfUnbiasedExponent << HALF_EXPONENT_SHIFT) |
          ((uint32_t)nIsNegative << HALF_SIGN_SHIFT);
}


/*  Public function; see ieee754.h */
IEEE754_union
IEEE754_SingleToHalf(const uint32_t uSingle)
{
   IEEE754_union result;
   int           nExponentDifference;
   int           nShiftAmount;
   uint32_t      uHalfSignificand;
   uint32_t      uSignificandWithImplied1;

   /* Pull the three parts out of the double-precision float Most work
    * is done with uint32_t which helps avoid integer promotions and
    * static analyzer complaints.
    */
   const uint32_t uSingleBiasedExponent   = (uSingle & SINGLE_EXPONENT_MASK) >> SINGLE_EXPONENT_SHIFT;
   const int      nSingleUnbiasedExponent = (int32_t)uSingleBiasedExponent - SINGLE_EXPONENT_BIAS;
   const uint32_t uSingleSignificand      = uSingle & SINGLE_SIGNIFICAND_MASK;
   const int      nIsNegative             = (int)((uSingle & SINGLE_SIGN_MASK) >> SINGLE_SIGN_SHIFT);

   if(nSingleUnbiasedExponent == SINGLE_EXPONENT_ZERO) {
      if(uSingleSignificand == 0) {
         /* --- IS ZERO --- */
         result.uSize  = IEEE754_UNION_IS_HALF;
         result.uValue = IEEE754_AssembleHalf(nIsNegative, 0, HALF_EXPONENT_ZERO);
      } else {
         /* --- IS SINGLE SUBNORMAL --- */
         /* The largest single subnormal is slightly less than the
          * largest single normal which is 2^-149 or
          * 2.2040517676619426e-38.  The smallest half subnormal is
          * 2^-14 or 5.9604644775390625E-8.  There is no overlap so
          * single subnormals can't be converted to halfs of any sort.
          */
         result.uSize   = IEEE754_UNION_IS_SINGLE;
         result.uValue  = uSingle;
      }
   } else if(nSingleUnbiasedExponent == SINGLE_EXPONENT_INF_OR_NAN) {
      if(uSingleSignificand == 0) {
         /* ---- IS INFINITY ---- */
         result.uSize  = IEEE754_UNION_IS_HALF;
         result.uValue = IEEE754_AssembleHalf(nIsNegative, 0, HALF_EXPONENT_INF_OR_NAN);
      } else {
         /* --- NAN --- */
         /* The comment on NaNs in IEEE754_DoubleToSingle() applies here */
         result.uSize  = IEEE754_UNION_IS_HALF;
         result.uValue = IEEE754_AssembleHalf(0,
                                              HALF_QUIET_NAN_BIT,
                                              HALF_EXPONENT_INF_OR_NAN);
      }
   } else {
      /* ---- REGULAR NUMBER ---- */
      /* A regular single can be converted to a regular half if the
       * single's exponent is in the smaller range of a half and if no
       * precision is lost in the significand.
       */
      if(nSingleUnbiasedExponent >= HALF_EXPONENT_MIN &&
         nSingleUnbiasedExponent <= HALF_EXPONENT_MAX &&
        (uSingleSignificand & (SINGLE_SIGNIFICAND_MASK >> HALF_NUM_SIGNIFICAND_BITS)) == 0) {
         uHalfSignificand = uSingleSignificand >> (SINGLE_NUM_SIGNIFICAND_BITS - HALF_NUM_SIGNIFICAND_BITS);

         /* --- CONVERT TO HALF NORMAL --- */
         result.uSize  = IEEE754_UNION_IS_HALF;
         result.uValue = IEEE754_AssembleHalf(nIsNegative,
                                              uHalfSignificand,
                                              nSingleUnbiasedExponent);
      } else {
         /* Unable to convert to a half normal. See if it can be
          * converted to a half subnormal. To do that, the exponent
          * must be in range and no precision can be lost in the
          * signficand.
          *
          * This is more complicated because the number is not
          * normalized.  The signficand must be shifted proportionally
          * to the exponent and 1 must be added in.  See
          * https://en.wikipedia.org/wiki/Single-precision_floating-point_format#Exponent_encoding
          *
          * Exponents -14 to -24 map to a shift of 0 to 10 of the
          * significand.  The largest value of a half subnormal has an
          * exponent of -14. Subnormals are not normalized like
          * normals meaning they lose precision as the numbers get
          * smaller. Normals don't lose precision because the exponent
          * allows all the bits of the significand to be significant.
          */

         /* --- DO NOT CONVERT --- */
         /* This is the default. It is overwritten below only if the
          * value is exactly representable as a half subnormal.
          */
         result.uSize   = IEEE754_UNION_IS_SINGLE;
         result.uValue  = uSingle;

         /* The exponent range is checked before the shift amount is
          * computed. Outside this range nShiftAmount is negative or
          * >= 32, and shifting by that is undefined behavior even
          * if the result is never used.
          */
         if(nSingleUnbiasedExponent < HALF_EXPONENT_MIN &&
            nSingleUnbiasedExponent >= HALF_EXPONENT_MIN - HALF_NUM_SIGNIFICAND_BITS) {
            /* The exponent of the largest possible half-precision
             * subnormal is HALF_EXPONENT_MIN (-14).  Exponents larger
             * than this are normal and handled above. We're going to
             * shift the significand right by at least this amount.
             */
            nExponentDifference = -(nSingleUnbiasedExponent - HALF_EXPONENT_MIN);

            /* In addition to the shift based on the exponent's value,
             * the single significand has to be shifted right to fit into
             * a half-precision significand */
            nShiftAmount = nExponentDifference + (SINGLE_NUM_SIGNIFICAND_BITS - HALF_NUM_SIGNIFICAND_BITS);

            /* Must add 1 in to the possible significand because there is
             * an implied 1 for normal values and not for subnormal
             * values. See equations here:
             * https://en.wikipedia.org/wiki/Single-precision_floating-point_format#Exponent_encoding
             */
            uSignificandWithImplied1 = uSingleSignificand + (1U << SINGLE_NUM_SIGNIFICAND_BITS);
            uHalfSignificand = uSignificandWithImplied1 >> nShiftAmount;

            /* If only zero bits get shifted out, this can be converted
             * to subnormal */
            if(uHalfSignificand << nShiftAmount == uSignificandWithImplied1) {
               /* --- CONVERTABLE TO HALF SUBNORMAL --- */
               result.uSize  = IEEE754_UNION_IS_HALF;
               result.uValue = IEEE754_AssembleHalf(nIsNegative,
                                                    uHalfSignificand,
                                                    HALF_EXPONENT_ZERO);
            }
         }
      }
   }

   return result;
}


/**
 * @brief Assemble sign, significand and exponent into single precision float.
 *
 * @param[in] nIsNegative              0 if positive, 1 if negative.
 * @pararm[in] uSingleSignificand      Bits of the significand.
 * @param[in] nSingleUnBiasedExponent  Exponent.
 *
 * This returns the bits for a single-precision float, a binary32 as
 * specified in IEEE754. It is returned as a uint64_t rather than a
 * uint32_t or a float for convenience of usage.
 */
static uint64_t
IEEE754_AssembleSingle(int      nIsNegative,
                       uint64_t uSingleSignificand,
                       int      nSingleUnBiasedExponent)
{
   uint64_t uSingleBiasedExponent;

   uSingleBiasedExponent = (uint64_t)(nSingleUnBiasedExponent + SINGLE_EXPONENT_BIAS);

   return uSingleSignificand |
          (uSingleBiasedExponent << SINGLE_EXPONENT_SHIFT) |
          ((uint64_t)nIsNegative << SINGLE_SIGN_SHIFT);
}


/**
 * @brief Convert a double-precision float to single-precision.
 *
 * @param[in] d  The value to convert.
 *
 * @returns Either unconverted value or value converted to single-precision.
 *
 * This always succeeds. If the value cannot be converted without the
 * loss of precision, it is not converted.
 *
 * This handles all subnormals.
 */
static IEEE754_union
IEEE754_DoubleToSingle(const double d)
{
   IEEE754_union Result;
   int           nExponentDifference;
   int           nShiftAmount;
   uint64_t      uSingleSignificand;
   uint64_t      uDroppedBits;
   uint64_t      uSignificandWithImplied1;


   /* Pull the three parts out of the double-precision float. Most
    * work is done with uint64_t which helps avoid integer promotions
    * and static analyzer complaints.
    */
   const uint64_t uDouble                 = CopyDoubleToUint64(d);
   const uint64_t uDoubleBiasedExponent   = (uDouble & DOUBLE_EXPONENT_MASK) >> DOUBLE_EXPONENT_SHIFT;
   const int      nDoubleUnbiasedExponent = (int)uDoubleBiasedExponent - DOUBLE_EXPONENT_BIAS;
   const int      nIsNegative             = (int)((uDouble & DOUBLE_SIGN_MASK) >> DOUBLE_SIGN_SHIFT);
   const uint64_t uDoubleSignificand      = uDouble & DOUBLE_SIGNIFICAND_MASK;

   if(nDoubleUnbiasedExponent == DOUBLE_EXPONENT_ZERO) {
      if(uDoubleSignificand == 0) {
         /* --- IS ZERO --- */
         Result.uSize  = IEEE754_UNION_IS_SINGLE;
         Result.uValue = IEEE754_AssembleSingle(nIsNegative,
                                                0,
                                                SINGLE_EXPONENT_ZERO);
      } else {
         /* --- IS DOUBLE SUBNORMAL --- */
         /* The largest double subnormal is slightly less than the
          * largest double normal which is 2^-1022 or
          * 2.2250738585072014e-308.  The smallest single subnormal is
          * 2^-149 or 1.401298464324817e-45.  There is no overlap so
          * double subnormals can't be converted to singles of any
          * sort.
          */
         Result.uSize   = IEEE754_UNION_IS_DOUBLE;
         Result.uValue  = uDouble;
       }
   } else if(nDoubleUnbiasedExponent == DOUBLE_EXPONENT_INF_OR_NAN) {
      if(uDoubleSignificand == 0) {
         /* ---- IS INFINITY ---- */
         Result.uSize  = IEEE754_UNION_IS_SINGLE;
         Result.uValue = IEEE754_AssembleSingle(nIsNegative,
                                                0,
                                                SINGLE_EXPONENT_INF_OR_NAN);
      } else {
         /* --- NaN --- */

         /* This converts all NaNs to single precision regardless of
          * their payload (the bits in the significand).
          *
          * This has been a controversial matter in the CBOR WG.
          * It's generally accepted that for preferred serialization
          * defined in RFC 8949, that NaN payloads are allowed and
          * that they should be converted to shortest length, but this
          * has been overridden by a consensus that they should be
          * all downgraded to quiet NaNs. This consensus is expressed
          * in the up coming CBOR serialization draft and is expected
          * to become a standard. That is what this implementation does.
          * Previous versions of QCBOR aligned with RFC 8949 preferred
          * serialization.
          */
         Result.uSize  = IEEE754_UNION_IS_SINGLE;
         Result.uValue = IEEE754_AssembleSingle(0,
                                                SINGLE_QUIET_NAN_BIT,
                                                SINGLE_EXPONENT_INF_OR_NAN);
      }
   } else {
      /* ---- REGULAR NUMBER ---- */
      /* A regular double can be converted to a regular single if the
       * double's exponent is in the smaller range of a single and if
       * no precision is lost in the significand.
       */
      uDroppedBits = uDoubleSignificand & (DOUBLE_SIGNIFICAND_MASK >> SINGLE_NUM_SIGNIFICAND_BITS);
      if(nDoubleUnbiasedExponent >= SINGLE_EXPONENT_MIN &&
         nDoubleUnbiasedExponent <= SINGLE_EXPONENT_MAX &&
         uDroppedBits == 0) {
         /* --- IS CONVERTABLE TO SINGLE --- */
         uSingleSignificand = uDoubleSignificand >> (DOUBLE_NUM_SIGNIFICAND_BITS - SINGLE_NUM_SIGNIFICAND_BITS);
         Result.uSize  = IEEE754_UNION_IS_SINGLE;
         Result.uValue = IEEE754_AssembleSingle(nIsNegative,
                                                uSingleSignificand,
                                                nDoubleUnbiasedExponent);
      } else {
         /* Unable to convert to a single normal. See if it can be
          * converted to a single subnormal. To do that, the exponent
          * must be in range and no precision can be lost in the
          * signficand.
          *
          * This is more complicated because the number is not
          * normalized.  The signficand must be shifted proportionally
          * to the exponent and 1 must be added in. See
          * https://en.wikipedia.org/wiki/Single-precision_floating-point_format#Exponent_encoding
          */

         /* --- CAN NOT BE CONVERTED --- */
         /* This is the default. It is overwritten below only if the
          * value is exactly representable as a single subnormal.
          */
         Result.uSize   = IEEE754_UNION_IS_DOUBLE;
         Result.uValue  = uDouble;

         /* The exponent range is checked before the shift amount is
          * computed. Outside this range nShiftAmount is negative or
          * >= 64, and shifting by that is undefined behavior even
          * if the result is never used.
          */
         if(nDoubleUnbiasedExponent < SINGLE_EXPONENT_MIN &&
            nDoubleUnbiasedExponent >= SINGLE_EXPONENT_MIN - SINGLE_NUM_SIGNIFICAND_BITS) {
            nExponentDifference      = -(nDoubleUnbiasedExponent - SINGLE_EXPONENT_MIN);
            nShiftAmount             = nExponentDifference + (DOUBLE_NUM_SIGNIFICAND_BITS - SINGLE_NUM_SIGNIFICAND_BITS);
            uSignificandWithImplied1 = uDoubleSignificand + (1ULL << DOUBLE_NUM_SIGNIFICAND_BITS);
            uSingleSignificand       = uSignificandWithImplied1 >> nShiftAmount;

            /* If only zero bits get shifted out, this can be converted
             * to subnormal */
            if(uSingleSignificand << nShiftAmount == uSignificandWithImplied1) {
               /* --- IS CONVERTABLE TO SINGLE SUBNORMAL --- */
               Result.uSize  = IEEE754_UNION_IS_SINGLE;
               Result.uValue = IEEE754_AssembleSingle(nIsNegative,
                                                      uSingleSignificand,
                                                      SINGLE_EXPONENT_ZERO);
            }
         }
      }
   }

   return Result;
}


/* Public function; see ieee754.h */
IEEE754_union
IEEE754_DoubleToSmaller(const double d)
{
   IEEE754_union result;

   result = IEEE754_DoubleToSingle(d);

   if(result.uSize == IEEE754_UNION_IS_SINGLE) {
      /* Cast to uint32_t is OK, because value was just successfully
       * converted to single. */
      result = IEEE754_SingleToHalf((uint32_t)result.uValue);
   }

   return result;
}




/**
 * @brief Count the bits of preceision in a significand.
 *
 * @param[in] uSignificand   The significand as uint64_t.
 *
 * @return The number of bits set.

 * This returns 64 minus the number of zero bits on the right. It is
 * is the amount of precision in the 64-bit significand passed in.
 * When used for 52 and 23-bit significands, subtract 12 and 41
 * to get their precision.
 *
 * The value returned is for a *normalized* number like the
 * significand of a double. When used for precision for a non-normalized
 * number like a uint64_t, further computation is required.
 *
 * If the significand is 0, then 0 is returned as the precision.
 */
static int
IEEE754_Private_CountPrecisionBits(uint64_t uSignificand)
{
   int      nNonZeroBitsCount;
   uint64_t uMask;

   for(nNonZeroBitsCount = 64; nNonZeroBitsCount > 0; nNonZeroBitsCount--) {
      uMask = 0x01ULL << (64 - nNonZeroBitsCount);
      if(uMask & uSignificand) {
         break;
      }
   }

   return nNonZeroBitsCount;
}


/* Public function; see ieee754.h */
struct IEEE754_ToInt
IEEE754_DoubleToInt(const double d)
{
   int64_t              nPrecisionBits;
   struct IEEE754_ToInt Result;
   uint64_t             uInteger;

   /* Pull the three parts out of the double-precision float. Most
    * work is done with uint64_t which helps avoid integer promotions
    * and static analyzer complaints.
    */
   const uint64_t uDouble                 = CopyDoubleToUint64(d);
   const uint64_t uDoubleBiasedExponent   = (uDouble & DOUBLE_EXPONENT_MASK) >> DOUBLE_EXPONENT_SHIFT;
   /* Cast safe because of mask above; exponents < DOUBLE_EXPONENT_MAX */
   const int      nDoubleUnbiasedExponent = (int)uDoubleBiasedExponent - DOUBLE_EXPONENT_BIAS;
   const uint64_t uDoubleSignificand      = uDouble & DOUBLE_SIGNIFICAND_MASK;
   const uint64_t bIsNegative             = uDouble & DOUBLE_SIGN_MASK;

   if(nDoubleUnbiasedExponent == DOUBLE_EXPONENT_ZERO) {
      if(uDoubleSignificand == 0) {
         /* --- POSITIVE AND NEGATIVE ZERO --- */
         Result.integer.un_signed = 0;
         Result.type              = IEEE754_ToInt_IS_UINT;
      } else {
         /* --- SUBNORMAL --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      }
   } else if(nDoubleUnbiasedExponent == DOUBLE_EXPONENT_INF_OR_NAN) {
      if(uDoubleSignificand != 0) {
         /* --- NAN --- */
         Result.type = IEEE754_ToInt_NaN; /* dCBOR doesn't care about payload */
      } else  {
         /* --- INFINITY --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      }
   } else if(nDoubleUnbiasedExponent < 0) {
      /* --- Exponent out of range --- */
      Result.type = IEEE754_ToInt_NO_CONVERSION;
   } else if(nDoubleUnbiasedExponent >= 64) {
      if(nDoubleUnbiasedExponent == 64 && uDoubleSignificand == 0 && bIsNegative) {
         /* Very special case for -18446744073709551616.0 */
         Result.integer.un_signed = 0; /* No negative 0, use it to indicate 2^64 */
         Result.type              = IEEE754_ToInt_IS_65BIT_NEG;
      } else {
         /* --- Exponent out of range --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      }
   } else {
      /* Conversion only fails when the input is too large or is not a
       * whole number, never because of lack of precision because
       * 64-bit integers always have more precision than the 52-bits
       * of a double.
       */
      nPrecisionBits = IEEE754_Private_CountPrecisionBits(uDoubleSignificand) -
                               (64-DOUBLE_NUM_SIGNIFICAND_BITS);

      if(nPrecisionBits && nPrecisionBits > nDoubleUnbiasedExponent) {
         /* --- Not a whole number --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      } else {
         /* --- CONVERTABLE WHOLE NUMBER --- */
         /* Add in the one that is implied in normal floats */
         uInteger = uDoubleSignificand + (1ULL << DOUBLE_NUM_SIGNIFICAND_BITS);
         /* Factor in the exponent */
         if(nDoubleUnbiasedExponent < DOUBLE_NUM_SIGNIFICAND_BITS) {
            /* Numbers less than 2^52 with up to 52 significant bits */
            uInteger >>= DOUBLE_NUM_SIGNIFICAND_BITS - nDoubleUnbiasedExponent;
         } else {
            /* Numbers greater than 2^52 with at most 52 significant bits */
            uInteger <<= nDoubleUnbiasedExponent - DOUBLE_NUM_SIGNIFICAND_BITS;
         }
         if(bIsNegative) {
            /* Cast safe because exponent range check above */
            if(nDoubleUnbiasedExponent == 63) {
               Result.integer.un_signed = uInteger;
               Result.type              = IEEE754_ToInt_IS_65BIT_NEG;
            } else {
               Result.integer.is_signed = -((int64_t)uInteger);
               Result.type              = IEEE754_ToInt_IS_INT;
            }
         } else {
            Result.integer.un_signed = uInteger;
            Result.type              = IEEE754_ToInt_IS_UINT;
         }
      }
   }

   return Result;
}


/* Public function; see ieee754.h */
struct IEEE754_ToInt
IEEE754_SingleToInt(const uint32_t uSingle)
{
   int                  nPrecisionBits;
   struct IEEE754_ToInt Result;
   uint64_t             uInteger;

   /* Pull the three parts out of the single-precision float. Most
    * work is done with uint32_t which helps avoid integer promotions
    * and static analyzer complaints.
    */
   const uint32_t uSingleBiasedExponent   = (uSingle & SINGLE_EXPONENT_MASK) >> SINGLE_EXPONENT_SHIFT;
   /* Cast safe because of mask above; exponents < SINGLE_EXPONENT_MAX */
   const int      nSingleUnbiasedExponent = (int)uSingleBiasedExponent - SINGLE_EXPONENT_BIAS;
   const uint32_t uSingleleSignificand    = uSingle & SINGLE_SIGNIFICAND_MASK;
   const uint64_t bIsNegative             = uSingle & SINGLE_SIGN_MASK;


   if(nSingleUnbiasedExponent == SINGLE_EXPONENT_ZERO) {
      if(uSingleleSignificand == 0 && !(uSingle & SINGLE_SIGN_MASK)) {
         /* --- POSITIVE AND NEGATIVE ZERO --- */
         Result.integer.un_signed = 0;
         Result.type              = IEEE754_ToInt_IS_UINT;
      } else {
         /* --- Subnormal --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      }
   } else if(nSingleUnbiasedExponent == SINGLE_EXPONENT_INF_OR_NAN) {
      /* --- NAN or INFINITY --- */
      if(uSingleleSignificand != 0) {
         Result.type = IEEE754_ToInt_NaN; /* dCBOR doesn't care about payload */
      } else  {
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      }
   } else if(nSingleUnbiasedExponent < 0) {
      /* --- Exponent out of range --- */
       Result.type = IEEE754_ToInt_NO_CONVERSION;
   } else if(nSingleUnbiasedExponent >= 64) {
      if(nSingleUnbiasedExponent == 64 && uSingleleSignificand == 0 && bIsNegative) {
         /* Very special case for -18446744073709551616.0 */
         Result.integer.un_signed = 0; /* No negative 0, use it to indicate 2^64 */
         Result.type              = IEEE754_ToInt_IS_65BIT_NEG;
      } else {
         /* --- Exponent out of range --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      }
    } else {
      /* Conversion only fails when the input is too large or is not a
       * whole number, never because of lack of precision because
       * 64-bit integers always have more precision than the 23 bits
       * of a single.
       */
       nPrecisionBits = IEEE754_Private_CountPrecisionBits(uSingleleSignificand) -
                           (64 - SINGLE_NUM_SIGNIFICAND_BITS);

      if(nPrecisionBits && nPrecisionBits > nSingleUnbiasedExponent) {
         /* --- Not a whole number --- */
         Result.type = IEEE754_ToInt_NO_CONVERSION;
      } else {
         /* --- CONVERTABLE WHOLE NUMBER --- */
         /* Add in the one that is implied in normal floats */
         uInteger = uSingleleSignificand + (1ULL << SINGLE_NUM_SIGNIFICAND_BITS);
         /* Factor in the exponent */
         if(nSingleUnbiasedExponent < SINGLE_NUM_SIGNIFICAND_BITS) {
            /* Numbers less than 2^23 with up to 23 significant bits */
            uInteger >>= SINGLE_NUM_SIGNIFICAND_BITS - nSingleUnbiasedExponent;
         } else {
            /* Numbers greater than 2^23 with at most 23 significant bits*/
            uInteger <<= nSingleUnbiasedExponent - SINGLE_NUM_SIGNIFICAND_BITS;
         }
         if(bIsNegative) {
            /* Cast safe because exponent range check above */
            if(nSingleUnbiasedExponent == 63) {
               Result.integer.un_signed = uInteger;
               Result.type              = IEEE754_ToInt_IS_65BIT_NEG;
            } else {
               Result.integer.is_signed = -((int64_t)uInteger);
               Result.type              = IEEE754_ToInt_IS_INT;
            }
         } else {
            Result.integer.un_signed = uInteger;
            Result.type              = IEEE754_ToInt_IS_UINT;
         }
      }
   }

   return Result;
}


#endif /* ! QCBOR_DISABLE_PREFERRED_FLOAT */




/* Public function; see ieee754.h */
uint64_t
IEEE754_UintToDouble(uint64_t uInt, const int nIsNegative, int *pbIsExact)
{
   int      nDoubleUnbiasedExponent;
   uint64_t uDoubleSignificand;
   uint64_t uRoundedAway;

   /* The number of low bits of a normalized uint64_t that don't fit
    * in a double's significand: 64 - 53 = 11. */
   #define ROUNDED_AWAY_BITS (63 - DOUBLE_NUM_SIGNIFICAND_BITS)
   #define ROUNDED_AWAY_MASK ((1ULL << ROUNDED_AWAY_BITS) - 1)
   #define ROUNDED_AWAY_HALF (1ULL << (ROUNDED_AWAY_BITS - 1))

   if(pbIsExact != NULL) {
      *pbIsExact = 1;
   }

   if(uInt == 0) {
      /* --- ZERO --- */
      return IEEE754_AssembleDoubleBits(nIsNegative, 0, DOUBLE_EXPONENT_ZERO);
   }

   /* Figure out the exponent and normalize. This is done by shifting
    * out all leading zero bits and counting them. If none are shifted
    * out, the exponent is 63. */
   nDoubleUnbiasedExponent = 63;
   while(!(uInt & 0x8000000000000000ULL)) {
      uInt <<= 1;
      nDoubleUnbiasedExponent--;
   }

   /* The top 53 bits, including the leading 1 that IEEE 754 leaves
    * implied, become the significand. The low 11 bits are rounded
    * away. They are all zero for any value up to 2^53. */
   uDoubleSignificand = uInt >> ROUNDED_AWAY_BITS;
   uRoundedAway       = uInt & ROUNDED_AWAY_MASK;

   if(uRoundedAway != 0) {
      if(pbIsExact != NULL) {
         *pbIsExact = 0;
      }
      /* Round to nearest. Ties (exactly half) go to the even
       * significand. This is the IEEE 754 default and what a cast
       * gives in the default rounding mode. Doing it here makes it
       * the same on all platforms and needs no floating-point
       * hardware or library. */
      if(uRoundedAway > ROUNDED_AWAY_HALF ||
         (uRoundedAway == ROUNDED_AWAY_HALF && (uDoubleSignificand & 1))) {
         uDoubleSignificand++;
         if(uDoubleSignificand == 1ULL << (DOUBLE_NUM_SIGNIFICAND_BITS + 1)) {
            /* Rounding up carried into a new bit; for example
             * UINT64_MAX rounds up to 2^64. */
            uDoubleSignificand >>= 1;
            nDoubleUnbiasedExponent++;
         }
      }
   }

   #undef ROUNDED_AWAY_BITS
   #undef ROUNDED_AWAY_MASK
   #undef ROUNDED_AWAY_HALF

   /* Remove the leading 1 which is implied in IEEE 754 */
   return IEEE754_AssembleDoubleBits(nIsNegative,
                                     uDoubleSignificand & DOUBLE_SIGNIFICAND_MASK,
                                     nDoubleUnbiasedExponent);
}





/* Public function; see ieee754.h */
int
IEEE754_DoubleIsNonTrivialNaN(const double d)
{
   const uint64_t uDouble                 = CopyDoubleToUint64(d);
   const uint64_t uDoubleBiasedExponent   = (uDouble & DOUBLE_EXPONENT_MASK) >> DOUBLE_EXPONENT_SHIFT;
   /* Cast safe because of mask above; exponents < DOUBLE_EXPONENT_MAX */
   const int64_t  nDoubleUnbiasedExponent = (int64_t)uDoubleBiasedExponent - DOUBLE_EXPONENT_BIAS;
   const uint64_t uDoubleSignificand      = uDouble & DOUBLE_SIGNIFICAND_MASK;
   const uint64_t bIsNegative             = uDouble & DOUBLE_SIGN_MASK;

   if(nDoubleUnbiasedExponent != DOUBLE_EXPONENT_INF_OR_NAN) {
      return 0; /* Definitely not a NaN */
   }
   if(uDoubleSignificand == 0) {
      /* It is infinity, so not a NaN */
      return 0;
   }
   /* It's known to be a NaN */
   if(bIsNegative) {
      /* A sign bit is a form of payload */
      return 1;
   }
   if(uDoubleSignificand != DOUBLE_QUIET_NAN_BIT) {
      /* Not a quite NaN so it has a payload */
      return 1;
   }
   return 0;
}


/* Public function; see ieee754.h */
int
IEEE754_SingleIsNonTrivialNaN(const uint32_t uSingle)
{
   const uint32_t uSingleBiasedExponent   = (uSingle & SINGLE_EXPONENT_MASK) >> SINGLE_EXPONENT_SHIFT;
   /* Cast safe because of mask above; exponents < SINGLE_EXPONENT_MAX */
   const int32_t  nSingleUnbiasedExponent = (int32_t)uSingleBiasedExponent - SINGLE_EXPONENT_BIAS;
   const uint32_t uSingleSignificand      = uSingle & SINGLE_SIGNIFICAND_MASK;
   const uint32_t bIsNegative             = uSingle & SINGLE_SIGN_MASK;

   if(nSingleUnbiasedExponent != SINGLE_EXPONENT_INF_OR_NAN) {
      return 0; /* Definitely not a NaN */
   }
   if(uSingleSignificand == 0) {
      /* It is infinity, so not a NaN */
      return 0;
   }
   /* It's known to be a NaN */
   if(bIsNegative) {
      /* A sign bit is a form of payload */
      return 1;
   }
   if(uSingleSignificand != SINGLE_QUIET_NAN_BIT) {
      /* Not a quite NaN so it has a payload */
      return 1;
   }

   return 0;
}

