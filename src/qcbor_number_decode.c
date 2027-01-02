/* ==========================================================================
 * qcbor_number_decode.c -- Number decoding beyond the basic ints and floats
 *
 * Copyright (c) 2016-2018, The Linux Foundation.
 * Copyright (c) 2018-2026, Laurence Lundblade.
 * Copyright (c) 2021, Arm Limited.
 * All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in README.md
 *
 * Forked from qcbor_decode.c on 11/14/24.
 * ========================================================================== */


#include "qcbor/qcbor_number_decode.h"
#include "qcbor/qcbor_spiffy_decode.h"
#include "qcbor/qcbor_tag_decode.h"
#include "ieee754.h"

#ifndef QCBOR_DISABLE_FLOAT_HW_USE

#include <math.h> /* llround(), llroudf(), round(), roundf(), pow(), exp2() */

#endif /* ! QCBOR_DISABLE_FLOAT_HW_USE */


/* Order of stuff here is
 *  Simple conversions between ints and floats
 *  Complicated conversions involving big numbers, mantissa and exponent
 *  Big number decoding
 *  Mantissa and exponent decoding
 */


#if (defined(__GNUC__) && !defined(__clang__))
/*
 * This is how the -Wmaybe-uninitialized compiler warning is
 * handled. It can’t be ignored because some version of gcc enable it
 * with -Wall which is a common and useful gcc warning option. It also
 * can’t be ignored because it is the goal of QCBOR to compile clean
 * out of the box in all environments.
 *
 * The big problem with -Wmaybe-uninitialized is that it generates
 * false positives. It complains things are uninitialized when they
 * are not. This is because it is not a thorough static analyzer. This
 * is why “maybe” is in its name. The problem is it is just not
 * thorough enough to understand all the code (and someone saw fit to
 * put it in gcc and worse to enable it with -Wall).
 *
 * One solution would be to change the code so -Wmaybe-uninitialized
 * doesn’t get confused, for example adding an unnecessary extra
 * initialization to zero. (If variables were truly uninitialized, the
 * correct path is to understand the code thoroughly and set them to
 * the correct value at the correct time; in essence this is already
 * done; -Wmaybe-uninitialized just can’t tell). This path is not
 * taken because it makes the code bigger and is kind of the tail
 * wagging the dog.
 *
 * The solution here is to just use a pragma to disable it for the
 * whole file. Disabling it for each line makes the code fairly ugly
 * requiring #pragma to push, pop and ignore. Another reason is the
 * warnings issues vary by version of gcc and which optimization
 * optimizations are selected. Another reason is that compilers other
 * than gcc don’t have -Wmaybe-uninitialized.
 *
 * One may ask how to be sure these warnings are false positives and
 * not real issues. 1) The code has been read carefully to check. 2)
 * Testing is pretty thorough. 3) This code has been run through
 * thorough high-quality static analyzers.
 *
 * In particularly, most of the warnings are about
 * Item.Item->uDataType being uninitialized. QCBORDecode_GetNext()
 * *always* sets this value and test case confirm
 * this. -Wmaybe-uninitialized just can't tell.
 *
 * https://stackoverflow.com/questions/5080848/disable-gcc-may-be-used-uninitialized-on-a-particular-variable
 */
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif


struct NumberConvertCheckEntry {
   uint8_t uQCBORType;
   uint8_t uConvertTypes; /* uint8_t, not enum, to keep table size down */
};


static const struct NumberConvertCheckEntry QCBOR_Private_NumberConvertCheckTable[] = {
   { QCBOR_TYPE_INT64, QCBOR_CONVERT_TYPE_XINT64},
   { QCBOR_TYPE_UINT64, QCBOR_CONVERT_TYPE_XINT64},
   { QCBOR_TYPE_65BIT_NEG_INT, QCBOR_CONVERT_TYPE_XINT64},
   { QCBOR_TYPE_FLOAT, QCBOR_CONVERT_TYPE_FLOAT},
   { QCBOR_TYPE_DOUBLE, QCBOR_CONVERT_TYPE_FLOAT},
   { QCBOR_TYPE_POSBIGNUM, QCBOR_CONVERT_TYPE_BIG_NUM},
   { QCBOR_TYPE_NEGBIGNUM, QCBOR_CONVERT_TYPE_BIG_NUM},
   { QCBOR_TYPE_DECIMAL_FRACTION, QCBOR_CONVERT_TYPE_DECIMAL_FRACTION},
   { QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM, QCBOR_CONVERT_TYPE_DECIMAL_FRACTION},
   { QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM, QCBOR_CONVERT_TYPE_DECIMAL_FRACTION},
   { QCBOR_TYPE_DECIMAL_FRACTION_POS_U64, QCBOR_CONVERT_TYPE_DECIMAL_FRACTION},
   { QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64, QCBOR_CONVERT_TYPE_DECIMAL_FRACTION},
   { QCBOR_TYPE_BIGFLOAT, QCBOR_CONVERT_TYPE_BIGFLOAT},
   { QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA, QCBOR_CONVERT_TYPE_BIGFLOAT},
   { QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA, QCBOR_CONVERT_TYPE_BIGFLOAT},
   { QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA, QCBOR_CONVERT_TYPE_BIGFLOAT},
   { QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA, QCBOR_CONVERT_TYPE_BIGFLOAT},
   { QCBOR_TYPE_NONE, 0},
};


/**
 * @return non zero if @p uDataType may be converted given @p uConvertTypes.
 */
static unsigned
QCBOR_Private_NumberConvertAllowed(const uint8_t uDataType, const uint32_t uConvertTypes)
{
   const struct NumberConvertCheckEntry *pEntry;

   for(pEntry = QCBOR_Private_NumberConvertCheckTable; pEntry->uQCBORType != QCBOR_TYPE_NONE;  pEntry++) {
      if(pEntry->uQCBORType == uDataType) {
         return uConvertTypes & pEntry->uConvertTypes;
      }
   }

   return 0;
}




/**
 * @brief Convert integers and floats to an int64_t.
 *
 * @param[in] pItem   The item to convert.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pnValue  The resulting converted value.
 *
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Conversion, possible, but not requested
 *                                    in uConvertTypes.
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Of a type that can't be converted
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW  Conversion result is too large
 *                                               or too small.
 * @retval QCBOR_ERR_FLOAT_EXCEPTION  Trying to convert a floating-point
 *                                    value that is out of range or
 *                                    not convertable (e.g., NAN, infinity).
 * @retval QCBOR_ERR_HW_FLOAT_DISABLED   QCBOR_DISABLE_FLOAT_HW_USE is on.
 * @retval QCBOR_ERR_ALL_FLOAT_DISABLED  USEFULBUF_DISABLE_ALL_FLOAT is on.
 */
static QCBORError
QCBOR_Private_ConvertInt64(const QCBORItem                    *pItem,
                           const enum QCBORDecodeNumberConvert uConvertTypes,
                           int64_t                            *pnValue)
{
   if(!QCBOR_Private_NumberConvertAllowed(pItem->uDataType, uConvertTypes)) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   switch(pItem->uDataType) {
#ifndef QCBOR_DISABLE_FLOAT_HW_USE
      case QCBOR_TYPE_FLOAT:
         /* This one test does all the checking. Every comparison with NaN
          * is false, so NaN fails it, and both infinities are out of
          * range. -2^63 and 2^63 are exact in float and double, and no
          * value near them can round across them. */
         if(!(pItem->val.fnum >= -0x1p63f && pItem->val.fnum < 0x1p63f)) {
            return QCBOR_ERR_FLOAT_EXCEPTION;
         }

         /* https://pubs.opengroup.org/onlinepubs/009695399/functions/llround.html
          * http://www.cplusplus.com/reference/cmath/llround/ */
         *pnValue = llroundf(pItem->val.fnum);
         break;

      case QCBOR_TYPE_DOUBLE:
         /* See comments above for QCBOR_TYPE_FLOAT */
         if(!(pItem->val.dfnum >= -0x1p63 && pItem->val.dfnum < 0x1p63)) {
            return QCBOR_ERR_FLOAT_EXCEPTION;
         }
         *pnValue = llround(pItem->val.dfnum);
         break;

#else /* ! QCBOR_DISABLE_FLOAT_HW_USE */
      case QCBOR_TYPE_FLOAT:
      case QCBOR_TYPE_DOUBLE:
         return FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS);
#endif /* ! QCBOR_DISABLE_FLOAT_HW_USE */

      case QCBOR_TYPE_INT64:
         *pnValue = pItem->val.int64;
         break;

      case QCBOR_TYPE_UINT64:
         /* Anything decoded to uint64_t can't convert to int64_t */
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;

      case QCBOR_TYPE_65BIT_NEG_INT:
         /* This type occurs if the value won't fit into int64_t
          * so this is always an error. */
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;

      default:
         return  QCBOR_ERR_UNEXPECTED_TYPE;
   }
   return QCBOR_SUCCESS;
}


/**
 * @brief Almost-public method to decode a number and convert to int64_t (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pnValue       Result of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetInt64Convert().
 */
void
QCBORDecode_Private_GetInt64Convert(QCBORDecodeContext                *pMe,
                                    const enum QCBORDecodeNumberConvert uConvertTypes,
                                    int64_t                           *pnValue,
                                    QCBORItem                         *pItem)
{
   QCBORDecode_VGetNext(pMe, pItem);
   if(pMe->uLastError) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertInt64(pItem,
                                                         uConvertTypes,
                                                         pnValue);
}

/**
 * @brief Almost-public method to decode a number and convert to int64_t (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] nLabel         Label to find in map.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pnValue       Result of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetInt64ConvertInMapN().
 */
void
QCBORDecode_Private_GetInt64ConvertInMapN(QCBORDecodeContext *pMe,
                                          const int64_t       nLabel,
                                          const enum QCBORDecodeNumberConvert uConvertTypes,
                                          int64_t            *pnValue,
                                          QCBORItem          *pItem)
{
   QCBORDecode_GetItemInMapN(pMe, nLabel, QCBOR_TYPE_ANY, pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertInt64(pItem,
                                                         uConvertTypes,
                                                         pnValue);
}

/**
 * @brief Almost-public method to decode a number and convert to int64_t (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] szLabel        Label to find in map.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pnValue       Result of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetInt64ConvertInMapSZ().
 */
void
QCBORDecode_Private_GetInt64ConvertInMapSZ(QCBORDecodeContext *pMe,
                                           const char         *szLabel,
                                           const enum QCBORDecodeNumberConvert uConvertTypes,
                                           int64_t             *pnValue,
                                           QCBORItem           *pItem)
{
   QCBORDecode_GetItemInMapSZ(pMe, szLabel, QCBOR_TYPE_ANY, pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertInt64(pItem,
                                                         uConvertTypes,
                                                         pnValue);
}


/**
 * @brief Convert integers and floats to a uint64_t.
 *
 * @param[in] pItem   The item to convert.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] puValue  The resulting converted value.
 *
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Conversion, possible, but not requested
 *                                    in uConvertTypes.
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Of a type that can't be converted.
 * @retval QCBOR_ERR_FLOAT_EXCEPTION  Trying to convert a floating-point
 *                                    value that is out of range or
 *                                    not convertable (e.g., NAN, infinity).
 * @retval QCBOR_ERR_NUMBER_SIGN_CONVERSION  Trying to convert a negative
 *                                           integer.
 * @retval QCBOR_ERR_HW_FLOAT_DISABLED   QCBOR_DISABLE_FLOAT_HW_USE is on.
 * @retval QCBOR_ERR_ALL_FLOAT_DISABLED  USEFULBUF_DISABLE_ALL_FLOAT is on.
 */
static QCBORError
QCBOR_Private_ConvertUInt64(const QCBORItem                    *pItem,
                            const enum QCBORDecodeNumberConvert uConvertTypes,
                            uint64_t                           *puValue)
{
   if(!QCBOR_Private_NumberConvertAllowed(pItem->uDataType, uConvertTypes)) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   switch(pItem->uDataType) {

#ifndef QCBOR_DISABLE_FLOAT_HW_USE
      case QCBOR_TYPE_FLOAT: {
         /* llround() can't be used; it stops at INT64_MAX.
          * Round first so -0.4 becomes -0.0 and converts to 0. */
         const float fRounded = roundf(pItem->val.fnum);
         /* This one test does all the checking. NaN fails every
          * comparison, -0.0 >= 0 is true, and 2^64 is exact. */
         if(!(fRounded >= 0 && fRounded < 0x1p64f)) {
            return QCBOR_ERR_FLOAT_EXCEPTION;
         }
         *puValue = (uint64_t)fRounded;
         break;
      }

      case QCBOR_TYPE_DOUBLE: {
         /* See comments above for QCBOR_TYPE_FLOAT */
         const double dRounded = round(pItem->val.dfnum);
         if(!(dRounded >= 0 && dRounded < 0x1p64)) {
            return QCBOR_ERR_FLOAT_EXCEPTION;
         }
         *puValue = (uint64_t)dRounded;
         break;
      }
#else /* ! QCBOR_DISABLE_FLOAT_HW_USE */
      case QCBOR_TYPE_FLOAT:
      case QCBOR_TYPE_DOUBLE:
         return FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS);
#endif /* ! QCBOR_DISABLE_FLOAT_HW_USE */

      case QCBOR_TYPE_INT64:
         if(pItem->val.int64 >= 0) {
            *puValue = (uint64_t)pItem->val.int64;
         } else {
            return QCBOR_ERR_NUMBER_SIGN_CONVERSION;
         }
         break;

      case QCBOR_TYPE_UINT64:
         *puValue = pItem->val.uint64;
         break;

      case QCBOR_TYPE_65BIT_NEG_INT:
         return QCBOR_ERR_NUMBER_SIGN_CONVERSION;

      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   return QCBOR_SUCCESS;
}


/**
 * @brief Almost-public method to decode a number and convert to uint64_t (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] puValue       Result of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetUInt64Convert().
 */
void
QCBORDecode_Private_GetUInt64Convert(QCBORDecodeContext                 *pMe,
                                     const enum QCBORDecodeNumberConvert uConvertTypes,
                                     uint64_t                           *puValue,
                                     QCBORItem                          *pItem)
{
   QCBORDecode_VGetNext(pMe, pItem);
   if(pMe->uLastError) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertUInt64(pItem,
                                                          uConvertTypes,
                                                          puValue);
}


/**
 * @brief Almost-public method to decode a number and convert to uint64_t (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] nLabel         Label to find in map.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] puValue       Result of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetUInt64ConvertInMapN().
 */
void
QCBORDecode_Private_GetUInt64ConvertInMapN(QCBORDecodeContext *pMe,
                                           const int64_t       nLabel,
                                           const enum QCBORDecodeNumberConvert uConvertTypes,
                                           uint64_t            *puValue,
                                           QCBORItem          *pItem)
{
   QCBORDecode_GetItemInMapN(pMe, nLabel, QCBOR_TYPE_ANY, pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertUInt64(pItem,
                                                          uConvertTypes,
                                                          puValue);
}


/**
 * @brief Almost-public method to decode a number and convert to uint64_t (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] szLabel         Label to find in map.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] puValue       Result of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetUInt64ConvertInMapSZ().
 */
void
QCBORDecode_Private_GetUInt64ConvertInMapSZ(QCBORDecodeContext *pMe,
                                            const char         *szLabel,
                                            const enum QCBORDecodeNumberConvert uConvertTypes,
                                            uint64_t           *puValue,
                                            QCBORItem          *pItem)
{
   QCBORDecode_GetItemInMapSZ(pMe, szLabel, QCBOR_TYPE_ANY, pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertUInt64(pItem,
                                                          uConvertTypes,
                                                          puValue);
}


#ifndef USEFULBUF_DISABLE_ALL_FLOAT
/**
 * @brief Basic conversions to a double.
 *
 * @param[in] pItem          The item to convert
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pdValue       The value converted to a double
 *
 * This does the conversions that don't need much object code,
 * the conversions from int, uint and float to double.
 *
 * See QCBOR_Private_DoubleConvertAll() for the full set
 * of conversions.
 */
static QCBORError
QCBOR_Private_ConvertDouble(const QCBORItem                    *pItem,
                            const enum QCBORDecodeNumberConvert uConvertTypes,
                            double                             *pdValue)
{
   uint64_t uDoubleBits;

   if(!QCBOR_Private_NumberConvertAllowed(pItem->uDataType, uConvertTypes)) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   switch(pItem->uDataType) {
      case QCBOR_TYPE_FLOAT:
#ifndef QCBOR_DISABLE_PREFERRED_FLOAT
         *pdValue = IEEE754_SingleToDouble( UsefulBufUtil_CopyFloatToUint32(pItem->val.fnum));
#else /* ! QCBOR_DISABLE_PREFERRED_FLOAT */
         return QCBOR_ERR_PREFERRED_FLOAT_DISABLED;
#endif /* ! QCBOR_DISABLE_PREFERRED_FLOAT */
         break;

      case QCBOR_TYPE_DOUBLE:
         *pdValue = pItem->val.dfnum;
         break;

      /* Integers are converted by IEEE754_UintToDouble() rather than
       * a cast. It rounds to the nearest double, ties to even, using
       * only integer operations. The result is the same on every
       * platform, isn't affected by the floating-point rounding mode
       * and needs no floating-point hardware or library, so it works
       * when QCBOR_DISABLE_FLOAT_HW_USE is defined. On CPUs without
       * an FPU it is also much smaller than the runtime library code
       * a cast brings in. */
      case QCBOR_TYPE_INT64:
         if(pItem->val.int64 < 0) {
            /* Negating as uint64_t is correct even for INT64_MIN */
            uDoubleBits = IEEE754_UintToDouble((uint64_t)0 - (uint64_t)pItem->val.int64, 1, NULL);
         } else {
            uDoubleBits = IEEE754_UintToDouble((uint64_t)pItem->val.int64, 0, NULL);
         }
         *pdValue = UsefulBufUtil_CopyUint64ToDouble(uDoubleBits);
         break;

      case QCBOR_TYPE_UINT64:
         uDoubleBits = IEEE754_UintToDouble(pItem->val.uint64, 0, NULL);
         *pdValue = UsefulBufUtil_CopyUint64ToDouble(uDoubleBits);
         break;

      case QCBOR_TYPE_65BIT_NEG_INT:
         /* The value is -1 - uint64, so the magnitude is uint64 + 1.
          * Adding the 1 as an integer means there is only one
          * rounding. Only UINT64_MAX overflows; its value, -2^64,
          * is exact. */
         if(pItem->val.uint64 == UINT64_MAX) {
            *pdValue = -18446744073709551616.0;
         } else {
            uDoubleBits = IEEE754_UintToDouble(pItem->val.uint64 + 1, 1, NULL);
            *pdValue = UsefulBufUtil_CopyUint64ToDouble(uDoubleBits);
         }
         break;

      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   return QCBOR_SUCCESS;
}


/**
 * @brief  Almost-public method to decode a number and convert to double (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] uConvertTypes  Bit mask list of conversion options
 * @param[out] pdValue       The output of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetDoubleConvert().
 */
void
QCBORDecode_Private_GetDoubleConvert(QCBORDecodeContext                 *pMe,
                                     const enum QCBORDecodeNumberConvert uConvertTypes,
                                     double                             *pdValue,
                                     QCBORItem                          *pItem)
{
   QCBORDecode_VGetNext(pMe, pItem);
   if(pMe->uLastError) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertDouble(pItem,
                                                          uConvertTypes,
                                                          pdValue);
}


/**
 * @brief  Almost-public method to decode a number and convert to double (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] nLabel         Label to find in map.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pdValue       The output of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetDoubleConvertInMapN().
 */
void
QCBORDecode_Private_GetDoubleConvertInMapN(QCBORDecodeContext *pMe,
                                           const int64_t       nLabel,
                                           const enum QCBORDecodeNumberConvert uConvertTypes,
                                           double             *pdValue,
                                           QCBORItem          *pItem)
{
   QCBORDecode_GetItemInMapN(pMe, nLabel, QCBOR_TYPE_ANY, pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertDouble(pItem,
                                                          uConvertTypes,
                                                          pdValue);
}


/**
 * @brief  Almost-public method to decode a number and convert to double (semi-private).
 *
 * @param[in] pMe            The decode context.
 * @param[in] szLabel        Label to find in map.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[out] pdValue       The output of the conversion.
 * @param[in,out] pItem      Temporary space to store Item, returned item.
 *
 * See QCBORDecode_GetDoubleConvertInMapSZ().
 */
void
QCBORDecode_Private_GetDoubleConvertInMapSZ(QCBORDecodeContext *pMe,
                                            const char         *szLabel,
                                            const enum QCBORDecodeNumberConvert uConvertTypes,
                                            double             *pdValue,
                                            QCBORItem          *pItem)
{
   QCBORDecode_GetItemInMapSZ(pMe, szLabel, QCBOR_TYPE_ANY, pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_ConvertDouble(pItem,
                                                          uConvertTypes,
                                                          pdValue);
}


#ifndef QCBOR_DISABLE_PREFERRED_FLOAT
/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetNumberConvertPrecisely(QCBORDecodeContext *pMe,
                                      QCBORItem          *pNumber)
{
   QCBORItem            Item;
   struct IEEE754_ToInt ToInt;
   uint64_t             uDoubleBits;
   int                  bIsExact;

   QCBORDecode_VGetNext(pMe, &Item);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      pNumber->uDataType = QCBOR_TYPE_NONE;
      return;
   }

   switch(Item.uDataType) {
      case QCBOR_TYPE_INT64:
      case QCBOR_TYPE_UINT64:
         *pNumber = Item;
         break;

      case QCBOR_TYPE_DOUBLE:
         ToInt = IEEE754_DoubleToInt(Item.val.dfnum);
         if(ToInt.type == IEEE754_ToInt_IS_INT) {
            pNumber->uDataType = QCBOR_TYPE_INT64;
            pNumber->val.int64 = ToInt.integer.is_signed;
         } else if(ToInt.type == IEEE754_ToInt_IS_UINT) {
            if(ToInt.integer.un_signed <= INT64_MAX) {
               /* Do the same as base QCBOR integer decoding */
               pNumber->uDataType = QCBOR_TYPE_INT64;
               pNumber->val.int64 = (int64_t)ToInt.integer.un_signed;
            } else {
               pNumber->uDataType = QCBOR_TYPE_UINT64;
               pNumber->val.uint64 = ToInt.integer.un_signed;
            }
         } else {
            *pNumber = Item;
         }
         break;

      case QCBOR_TYPE_65BIT_NEG_INT:
         if(Item.val.uint64 == UINT64_MAX) {
            /* The value -18446744073709551616 is encoded as an
             * unsigned 18446744073709551615. It's a whole number that
             * needs to be returned as a double. It can't be passed
             * to IEEE754_UintToDouble() because 18446744073709551616
             * doesn't fit into a uint64_t. You can't get it by adding
             * 1 to 18446744073709551615.
             */
            pNumber->val.dfnum = -18446744073709551616.0;
            pNumber->uDataType = QCBOR_TYPE_DOUBLE;
         } else {
            uDoubleBits = IEEE754_UintToDouble(Item.val.uint64 + 1, 1, &bIsExact);
            if(bIsExact) {
               pNumber->val.dfnum = UsefulBufUtil_CopyUint64ToDouble(uDoubleBits);
               pNumber->uDataType = QCBOR_TYPE_DOUBLE;
            } else {
               /* Not representable precisely as a double */
               *pNumber = Item;
            }
         }
         break;

         /* QCBOR_TYPE_FLOAT never occurs because all encoded floats are
          * converted to double. When QCBOR_DISABLE_PREFERRED_FLOAT is
          * defined floats are not converted, but this function is
          * also disabled. If some how a QCBOR_TYPE_FLOAT ends up
          * here, it will just error out in the default case. */

      default:
         pMe->uLastError = QCBOR_ERR_UNEXPECTED_TYPE;
         pNumber->uDataType = QCBOR_TYPE_NONE;
         break;
   }
}

#endif /* ! QCBOR_DISABLE_PREFERRED_FLOAT */
#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT */



static uint64_t
QCBOR_Private_AbsoluteValue64(int64_t nMantissa)
{
   if(nMantissa >= 0) {
      /* Positive case is straightforward */
      return (uint64_t)nMantissa;
   } else if(nMantissa != INT64_MIN) {
      /* The common negative case. See next. */
      return (uint64_t)-nMantissa;
   } else {
      /* int64_t and uint64_t are always two's complement per the
       * C standard (and since QCBOR uses these it only works with
       * two's complement, which is pretty much universal these
       * days). The range of a negative two's complement integer is
       * one more that than a positive, so the simple code above might
       * not work all the time because you can't simply negate the
       * value INT64_MIN because it can't be represented in an
       * int64_t. -INT64_MIN can however be represented in a
       * uint64_t. Some compilers seem to recognize this case for the
       * above code and put the correct value in uMantissa, however
       * they are not required to do this by the C standard. This next
       * line does however work for all compilers.
       *
       * This does assume two's complement where -INT64_MIN ==
       * INT64_MAX + 1 (which wouldn't be true for one's complement or
       * sign and magnitude (but we know we're using two's complement
       * because int64_t requires it)).
       *
       * See these, particularly the detailed commentary:
       * https://stackoverflow.com/questions/54915742/does-c99-mandate-a-int64-t-type-be-available-always
       * https://stackoverflow.com/questions/37301078/is-negating-int-min-undefined-behaviour
       */
      return (uint64_t)INT64_MAX+1;
   }
}


#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA

/**
 * @brief Prototype for conversion of exponent and mantissa to unsigned integer.
 *
 * @param[in] uMantissa    The mantissa.
 * @param[in] nExponent    The exponent.
 * @param[out] puResult  The resulting integer.
 *
 * Concrete implementations of this are for exponent base 10 and 2 supporting
 * decimal fractions and big floats.
 */
typedef QCBORError (*fExponentiator)(uint64_t uMantissa, int64_t nExponent, uint64_t *puResult);


/**
 * @brief  Base 10 exponentiate a mantissa and exponent into an unsigned 64-bit integer.
 *
 * @param[in] uMantissa  The unsigned integer mantissa.
 * @param[in] nExponent  The signed integer exponent.
 * @param[out] puResult  Place to return the unsigned integer result.
 *
 * This computes: mantissa * 10 ^^ exponent as for a decimal fraction. The output is a 64-bit
 * unsigned integer.
 *
 * There are many inputs for which the result will not fit in the
 * 64-bit integer and @ref QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW will
 * be returned.
 */
static QCBORError
QCBOR_Private_Exponentitate10(const uint64_t uMantissa,
                              int64_t        nExponent,
                              uint64_t      *puResult)
{
   uint64_t uResult = uMantissa;

   if(uResult != 0) {
      /* This loop will run a maximum of 19 times because
       * UINT64_MAX < 10 ^^ 19. More than that will cause
       * exit with the overflow error
       */
      for(; nExponent > 0; nExponent--) {
         if(uResult > UINT64_MAX / 10) {
            return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
         }
         uResult = uResult * 10;
      }

      for(; nExponent < 0; nExponent++) {
         uResult = uResult / 10;
         if(uResult == 0) {
            return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
         }
      }
   }
   /* else, mantissa is zero so this returns zero */

   *puResult = uResult;

   return QCBOR_SUCCESS;
}


/**
 * @brief  Base 2 exponentiate a mantissa and exponent into an unsigned 64-bit integer.
 *
 * @param[in] uMantissa  The unsigned integer mantissa.
 * @param[in] nExponent  The signed integer exponent.
 * @param[out] puResult  Place to return the unsigned integer result.
 *
 * This computes: mantissa * 2 ^^ exponent as for a big float. The
 * output is a 64-bit unsigned integer.
 *
 * There are many inputs for which the result will not fit in the
 * 64-bit integer and @ref QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW will
 * be returned.
 */
static QCBORError
QCBOR_Private_Exponentitate2(const uint64_t uMantissa,
                             int64_t        nExponent,
                             uint64_t      *puResult)
{
   uint64_t uResult;

   uResult = uMantissa;

   /* This loop will run a maximum of 64 times because INT64_MAX <
    * 2^31. More than that will cause exit with the overflow error
    */
   while(nExponent > 0) {
      if(uResult > UINT64_MAX >> 1) {
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
      }
      uResult = uResult << 1;
      nExponent--;
   }

   while(nExponent < 0 ) {
      if(uResult == 0) {
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
      }
      uResult = uResult >> 1;
      nExponent++;
   }

   *puResult = uResult;

   return QCBOR_SUCCESS;
}




/**
 * @brief Exponentiate a signed mantissa and signed exponent to produce a signed result.
 *
 * @param[in] nMantissa  Signed integer mantissa.
 * @param[in] nExponent  Signed integer exponent.
 * @param[out] pnResult  Place to put the signed integer result.
 * @param[in] pfExp      Exponentiation function.
 *
 * @returns Error code
 *
 * @c pfExp performs exponentiation on and unsigned mantissa and
 * produces an unsigned result. This converts the mantissa from signed
 * and converts the result to signed. The exponentiation function is
 * either for base 2 or base 10 (and could be other if needed).
 */
static QCBORError
QCBOR_Private_ExponentiateNN(const int64_t  nMantissa,
                             const int64_t  nExponent,
                             int64_t       *pnResult,
                             fExponentiator pfExp)
{
   uint64_t uResult;
   uint64_t uMantissa;

   /* Take the absolute value and put it into an unsigned. */
   uMantissa = QCBOR_Private_AbsoluteValue64(nMantissa);

   /* Call the exponentiator passed for either base 2 or base 10.
    * Here is where most of the overflow errors are caught. */
   QCBORError uReturn = (*pfExp)(uMantissa, nExponent, &uResult);
   if(uReturn) {
      return uReturn;
   }

   /* Convert back to the sign of the original mantissa */
   if(nMantissa >= 0) {
      if(uResult > INT64_MAX) {
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
      }
      *pnResult = (int64_t)uResult;
   } else {
      /* (uint64_t)INT64_MAX+1 is used to represent the absolute value
       * of INT64_MIN. This assumes two's compliment representation
       * where INT64_MIN is one increment farther from 0 than
       * INT64_MAX.  Trying to write -INT64_MIN doesn't work to get
       * this because the compiler makes it an int64_t which can't
       * represent -INT64_MIN. Also see above.
       */
      if(uResult > (uint64_t)INT64_MAX+1) {
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
      }
      *pnResult = -(int64_t)uResult;
   }

   return QCBOR_SUCCESS;
}


/**
 * @brief Exponentiate an unsigned mantissa and signed exponent to produce an unsigned result.
 *
 * @param[in] nMantissa  Signed integer mantissa.
 * @param[in] nExponent  Signed integer exponent.
 * @param[out] puResult  Place to put the signed integer result.
 * @param[in] pfExp      Exponentiation function.
 *
 * @returns Error code
 *
 * @c pfExp performs exponentiation on and unsigned mantissa and
 * produces an unsigned result. This errors out if the mantissa
 * is negative because the output is unsigned.
 */
static QCBORError
QCBOR_Private_ExponentitateNU(const int64_t  nMantissa,
                              const int64_t  nExponent,
                              uint64_t      *puResult,
                              fExponentiator pfExp)
{
   if(nMantissa < 0) {
      return QCBOR_ERR_NUMBER_SIGN_CONVERSION;
   }

   /* Cast to unsigned is OK because of check for negative.
    * Cast to unsigned is OK because UINT64_MAX > INT64_MAX.
    * Exponentiation is straight forward
    */
   return (*pfExp)((uint64_t)nMantissa, nExponent, puResult);
}


/**
 * @brief Exponentiate an usnigned mantissa and unsigned exponent to produce an unsigned result.
 *
 * @param[in] uMantissa  Unsigned integer mantissa.
 * @param[in] nExponent  Unsigned integer exponent.
 * @param[out] puResult  Place to put the unsigned integer result.
 * @param[in] pfExp      Exponentiation function.
 *
 * @returns Error code
 *
 * @c pfExp performs exponentiation on and unsigned mantissa and
 * produces an unsigned result so this is just a wrapper that does
 * nothing (and is likely inlined).
 */
static QCBORError
QCBOR_Private_ExponentitateUU(const uint64_t uMantissa,
                              const int64_t  nExponent,
                              uint64_t      *puResult,
                              fExponentiator pfExp)
{
   return (*pfExp)(uMantissa, nExponent, puResult);
}

#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */




/**
 * @brief Convert a CBOR big number to a uint64_t.
 *
 * @param[in] BigNumber  Bytes of the big number to convert.
 * @param[in] uMax       Maximum value allowed for the result.
 * @param[out] pResult   Place to put the unsigned integer result.
 *
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW   When the bignumber is
 *                                                too large to fit
 * @retval QCBOR_SUCCESS                          The conversion succeeded.
 *
 * Many values will overflow because a big number can represent a much
 * larger range than uint64_t.
 */
static QCBORError
QCBORDecode_Private_BigNumberToUInt(const UsefulBufC BigNumber,
                                    const uint64_t   uMax,
                                    uint64_t        *pResult)
{
   uint64_t uResult;
   size_t   uLen;

   const uint8_t *pByte = BigNumber.ptr;

   uResult = 0;
   for(uLen = BigNumber.len; uLen > 0; uLen--) {
      if(uResult > (uMax >> 8)) {
         return QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
      }
      uResult = (uResult << 8) + *pByte++;
   }

   *pResult = uResult;
   return QCBOR_SUCCESS;
}


/**
 * @brief Convert a CBOR postive big number to a uint64_t.
 *
 * @param[in] BigNumber  Bytes of the big number to convert.
 * @param[out] pResult   Place to put the unsigned integer result.
 *
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW   When the bignumber is
 *                                                too large to fit
 * @retval QCBOR_SUCCESS                          The conversion succeeded.
 *
 * Many values will overflow because a big num can represent a much
 * larger range than uint64_t.
 */
static QCBORError
QCBORDecode_Private_PositiveBigNumberToUInt(const UsefulBufC BigNumber,
                                            uint64_t        *pResult)
{
   return QCBORDecode_Private_BigNumberToUInt(BigNumber, UINT64_MAX, pResult);
}


/**
 * @brief Convert a CBOR positive big number to an int64_t.
 *
 * @param[in] BigNumber  Bytes of the big number to convert.
 * @param[out] pResult   Place to put the signed integer result.
 *
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW   When the bignumber is
 *                                                too large to fit
 * @retval QCBOR_SUCCESS                          The conversion succeeded.
 *
 * Many values will overflow because a big num can represent a much
 * larger range than int64_t.
 */
static QCBORError
QCBORDecode_Private_PositiveBigNumberToInt(const UsefulBufC BigNumber,
                                           int64_t         *pResult)
{
   uint64_t    uResult;
   QCBORError  uError;

   uError = QCBORDecode_Private_BigNumberToUInt(BigNumber, INT64_MAX, &uResult);
   if(uError != QCBOR_SUCCESS) {
      return uError;
   }
   /* Cast safe because QCBORDecode_Private_BigNumberToUInt() limits to INT64_MAX */
   *pResult = (int64_t)uResult;
   return QCBOR_SUCCESS;
}


/**
 * @brief Convert a CBOR negative big number to an int64_t.
 *
 * @param[in] BigNumber  Bytes of the big number to convert.
 * @param[out] pnResult  Place to put the signed integer result.
 *
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW   When the bignumber is
 *                                                too large to fit
 * @retval QCBOR_SUCCESS                          The conversion succeeded.
 *
 * Many values will overflow because a big num can represent a much
 * larger range than int64_t.
 */
static QCBORError
QCBORDecode_Private_NegativeBigNumberToInt(const UsefulBufC BigNumber,
                                           int64_t         *pnResult)
{
   uint64_t    uResult;
   QCBORError  uError;

   /* The negative integer furthest from zero for a C int64_t is
    * INT64_MIN which is expressed as -INT64_MAX - 1. The value of a
    * negative number in CBOR is computed as -n - 1 where n is the
    * encoded integer, where n is what is in the variable BigNum. When
    * converting BigNum to a uint64_t, the maximum value is thus
    * INT64_MAX, so that when it -n - 1 is applied to it the result
    * will never be further from 0 than INT64_MIN.
    *
    *   -n - 1 <= INT64_MIN.
    *   -n - 1 <= -INT64_MAX - 1
    *    n     <= INT64_MAX.
    */
   uError = QCBORDecode_Private_BigNumberToUInt(BigNumber, INT64_MAX, &uResult);
   if(uError != QCBOR_SUCCESS) {
      return uError;
   }

   /* Now apply -n - 1. The cast is safe because
    * ConvertBigNumToUnsigned() is limited to INT64_MAX which does fit
    * is the largest positive integer that an int64_t can
    * represent. */
   *pnResult =  -(int64_t)uResult - 1;

   return QCBOR_SUCCESS;
}


/**
 * @brief Convert an integer to a big number.
 *
 * @param[in] uInt    The integer to convert.
 * @param[in] Buffer  The buffer to output the big number to; must be
 *                    at least 8 bytes.
 *
 * @returns  The big number, or NULLUsefulBufC if the buffer is too small.
 *
 * The result is the shortest big-endian byte string that represents
 * @c uInt, with no leading zero bytes. Zero is represented as a single
 * 0x00 byte rather than an empty string.
 */
static UsefulBufC
QCBORDecode_Private_UIntToBigNumber(uint64_t uInt, const UsefulBuf Buffer)
{
   UsefulOutBuf UOB;
   int          nShift;

   UsefulOutBuf_Init(&UOB, Buffer);

   /* Find the most significant non-zero byte. nShift ends up < 0
    * when uInt is zero. */
   for(nShift = 56; nShift >= 0; nShift -= 8) {
      if((uInt >> nShift) & 0xffULL) {
         break;
      }
   }

   if(nShift < 0) {
      /* Zero is one 0x00 byte, not an empty string */
      UsefulOutBuf_AppendByte(&UOB, 0x00);
   } else {
      /* All bytes from there down, trailing zero bytes included */
      for(; nShift >= 0; nShift -= 8) {
         UsefulOutBuf_AppendByte(&UOB, (uint8_t)((uInt >> nShift) & 0xffULL));
      }
   }

   return UsefulOutBuf_OutUBuf(&UOB);
}


#ifndef QCBOR_DISABLE_FLOAT_HW_USE
/**
 * @brief Convert a big number to double-precision float.
 *
 * @param[in] BigNumber   The big number to convert.
 *
 * @returns  The double value.
 *
 * This will always succeed. It will lose precision for larger
 * numbers. If the big number is too large to fit (more than
 * 1.7976931348623157E+308) infinity will be returned. NaN is never
 * returned.
 */
static double
QCBORDecode_Private_BigNumberToDouble(const UsefulBufC BigNumber)
{
   double dResult;
   size_t uLen;

   const uint8_t *pByte = BigNumber.ptr;

   dResult = 0.0;
   /* This will overflow and become the float value INFINITY if the number
    * is too large to fit. */
   for(uLen = BigNumber.len; uLen > 0; uLen--){
      dResult = (dResult * 256.0) + (double)*pByte++;
   }

   return dResult;
}
#endif /* ! QCBOR_DISABLE_FLOAT_HW_USE */



/**
 * @brief Convert many number types to an int64_t.
 *
 * @param[in] pItem               The item to convert.
 * @param[in] uConvertTypes       See @ref QCBORDecodeNumberConvert.
 * @param[in] bBignumConformance  Check preferred serialization conformance.
 * @param[out] pnValue            The resulting converted value.
 *
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Conversion, possible, but not requested
 *                                    in uConvertTypes.
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Of a type that can't be converted
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW  Conversion result is too large
 *                                               or too small.
 */
static QCBORError
QCBOR_Private_Int64ConvertAll(const QCBORItem                    *pItem,
                              const enum QCBORDecodeNumberConvert uConvertTypes,
                              const bool                          bBignumConformance,
                              int64_t                            *pnValue)
{
   QCBORError uErr;
#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
   int64_t    nMantissa;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

   if(!QCBOR_Private_NumberConvertAllowed(pItem->uDataType, uConvertTypes)) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   switch(pItem->uDataType) {

      case QCBOR_TYPE_POSBIGNUM:
         if(bBignumConformance) {
            uErr = QCBOR_Private_BigNumConformance(pItem->val.bigNum);
            if(uErr != QCBOR_SUCCESS) {
               goto Done;
            }
         }
         uErr = QCBORDecode_Private_PositiveBigNumberToInt(pItem->val.bigNum, pnValue);
         break;

      case QCBOR_TYPE_NEGBIGNUM:
         if(bBignumConformance) {
            uErr = QCBOR_Private_BigNumConformance(pItem->val.bigNum);
            if(uErr != QCBOR_SUCCESS) {
               goto Done;
            }
         }
         uErr = QCBORDecode_Private_NegativeBigNumberToInt(pItem->val.bigNum, pnValue);
         break;

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
      case QCBOR_TYPE_DECIMAL_FRACTION:
         uErr = QCBOR_Private_ExponentiateNN(pItem->val.expAndMantissa.Mantissa.nInt,
                               pItem->val.expAndMantissa.nExponent,
                               pnValue,
                              &QCBOR_Private_Exponentitate10);
         break;

      case QCBOR_TYPE_BIGFLOAT:
         uErr = QCBOR_Private_ExponentiateNN(pItem->val.expAndMantissa.Mantissa.nInt,
                               pItem->val.expAndMantissa.nExponent,
                               pnValue,
                               QCBOR_Private_Exponentitate2);
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM:
         uErr = QCBORDecode_Private_PositiveBigNumberToInt(pItem->val.expAndMantissa.Mantissa.bigNum, &nMantissa);
         if(uErr == QCBOR_SUCCESS) {
            uErr = QCBOR_Private_ExponentiateNN(nMantissa,
                                                pItem->val.expAndMantissa.nExponent,
                                                pnValue,
                                                QCBOR_Private_Exponentitate10);
         }
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM:
         uErr = QCBORDecode_Private_NegativeBigNumberToInt(pItem->val.expAndMantissa.Mantissa.bigNum, &nMantissa);
         if(uErr == QCBOR_SUCCESS) {
            uErr = QCBOR_Private_ExponentiateNN(nMantissa,
                                                pItem->val.expAndMantissa.nExponent,
                                                pnValue,
                                                QCBOR_Private_Exponentitate10);
         }
         break;

      case QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA:
         uErr = QCBORDecode_Private_PositiveBigNumberToInt(pItem->val.expAndMantissa.Mantissa.bigNum, &nMantissa);
         if(uErr == QCBOR_SUCCESS) {
            uErr = QCBOR_Private_ExponentiateNN(nMantissa,
                                                pItem->val.expAndMantissa.nExponent,
                                                pnValue,
                                                QCBOR_Private_Exponentitate2);
         }
         break;

      case QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA:
         uErr = QCBORDecode_Private_NegativeBigNumberToInt(pItem->val.expAndMantissa.Mantissa.bigNum, &nMantissa);
         if(uErr == QCBOR_SUCCESS) {
            uErr = QCBOR_Private_ExponentiateNN(nMantissa,
                                                pItem->val.expAndMantissa.nExponent,
                                                pnValue,
                                                QCBOR_Private_Exponentitate2);
         }
         break;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

      default:
         uErr = QCBOR_ERR_UNEXPECTED_TYPE;
   }

Done:
   return uErr;
}


#ifndef QCBOR_DISABLE_TAGS
/**
 * @brief Decode the tag content of a number.
 *
 * @param[in] pMe         The decode context.
 * @param[in] uTagNumber  The tag number just consumed for @c pItem, or
 *                        @ref CBOR_TAG_INVALID64 if it has none.
 * @param[in,out] pItem   The tag content to decode.
 *
 * This handles explicitly tagged big numbers, decimal fractions and
 * big floats that have not been handled by an installed tag content
 * decoder. It is used by the ConvertAll() functions so they work
 * whether or not the relevant tag content decoders are installed.
 *
 * @c uTagNumber must come from QCBORDecode_VGetNextTagNumber() or an
 * InMap variant, and @c pItem must be the item fetched right after
 * it. For decimal fractions and big floats, the array's elements are
 * read next with QCBORDecode_GetNext(), so nothing may be decoded in
 * between.
 *
 * This is a pass-through if @c uTagNumber is @ref CBOR_TAG_INVALID64.
 * Otherwise it sets @ref QCBOR_ERR_UNEXPECTED_TAG_NUMBER if the tag
 * number isn't for a convertible number. When
 * QCBOR_DISABLE_EXP_AND_MANTISSA is defined, decimal fractions and big
 * floats are passed through and the conversion reports
 * @ref QCBOR_ERR_UNEXPECTED_TYPE.
 */
static void
QCBORDecode_Private_VDecodeNumberTag(QCBORDecodeContext *pMe,
                                    const uint64_t       uTagNumber,
                                    QCBORItem           *pItem)
{
   QCBORError uErr;

   if(QCBORDecode_GetError(pMe) != QCBOR_SUCCESS) {
      return;
   }

   switch(uTagNumber) {
      case CBOR_TAG_INVALID64:
         /* No tag number. A plain number or one already decoded. */
         return;

      case CBOR_TAG_POS_BIGNUM:
      case CBOR_TAG_NEG_BIGNUM:
         uErr = QCBORDecode_BigNumTagCB(pMe, NULL, uTagNumber, pItem);
         break;

      case CBOR_TAG_DECIMAL_FRACTION:
      case CBOR_TAG_BIGFLOAT:
#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
         uErr = QCBORDecode_ExpMantissaTagCB(pMe, NULL, uTagNumber, pItem);
         break;
#else /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */
         /* Not supported. The item is left as an array, so the
          * conversion reports QCBOR_ERR_UNEXPECTED_TYPE. */
         return;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

      default:
         uErr = QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
         break;
   }

   QCBORDecode_SetError(pMe, uErr);
}
#endif /* ! QCBOR_DISABLE_TAGS */


/**
 * @brief Get the next item for the number ConvertAll() functions.
 */
static void
QCBORDecode_Private_VGetNextNumber(QCBORDecodeContext *pMe, QCBORItem *pItem)
{
#ifndef QCBOR_DISABLE_TAGS
   uint64_t uTagNumber;

   /* This may or may not return a tag number. It's not an error
    * either way, but it is an error if the tag number is for
    * a tag that isn't a number. */
   QCBORDecode_VGetNextTagNumber(pMe, &uTagNumber);
   QCBORDecode_VGetNext(pMe, pItem);
   QCBORDecode_Private_VDecodeNumberTag(pMe, uTagNumber, pItem);
#else /* ! QCBOR_DISABLE_TAGS */
   QCBORDecode_VGetNext(pMe, pItem);
#endif /* ! QCBOR_DISABLE_TAGS */
}


/**
 * @brief Get an item by integer label for the ConvertAll() functions.
 */
static void
QCBORDecode_Private_GetNumberInMapN(QCBORDecodeContext *pMe,
                                    const int64_t       nLabel,
                                    QCBORItem          *pItem)
{
#ifndef QCBOR_DISABLE_TAGS
   uint64_t    uTagNumber;
   QCBORError  uErr;

   uTagNumber = CBOR_TAG_INVALID64;
   if(QCBORDecode_GetError(pMe) == QCBOR_SUCCESS) {
      uErr = QCBORDecode_GetNextTagNumberInMapN(pMe, nLabel, &uTagNumber);
      QCBORDecode_SetError(pMe, uErr);
   }
   QCBORDecode_GetItemInMapN(pMe, nLabel, QCBOR_TYPE_ANY, pItem);
   QCBORDecode_Private_VDecodeNumberTag(pMe, uTagNumber, pItem);
#else /* ! QCBOR_DISABLE_TAGS */
   QCBORDecode_GetItemInMapN(pMe, nLabel, QCBOR_TYPE_ANY, pItem);
#endif /* ! QCBOR_DISABLE_TAGS */
}


/**
 * @brief Get an item by string label for the ConvertAll() functions.
 */
static void
QCBORDecode_Private_GetNumberInMapSZ(QCBORDecodeContext *pMe,
                                     const char         *szLabel,
                                     QCBORItem          *pItem)
{
#ifndef QCBOR_DISABLE_TAGS
   uint64_t    uTagNumber;
   QCBORError  uErr;

   uTagNumber = CBOR_TAG_INVALID64;
   if(QCBORDecode_GetError(pMe) == QCBOR_SUCCESS) {
      uErr = QCBORDecode_GetNextTagNumberInMapSZ(pMe, szLabel, &uTagNumber);
      QCBORDecode_SetError(pMe, uErr);
   }
   QCBORDecode_GetItemInMapSZ(pMe, szLabel, QCBOR_TYPE_ANY, pItem);
   QCBORDecode_Private_VDecodeNumberTag(pMe, uTagNumber, pItem);
#else /* ! QCBOR_DISABLE_TAGS */
   QCBORDecode_GetItemInMapSZ(pMe, szLabel, QCBOR_TYPE_ANY, pItem);
#endif /* ! QCBOR_DISABLE_TAGS */
}



/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetInt64ConvertAll(QCBORDecodeContext                  *pMe,
                               const enum QCBORDecodeNumberConvert  uConvertTypes,
                               int64_t                             *pnValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_VGetNextNumber(pMe, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertInt64(&Item, uConvertTypes, pnValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      /* The above conversion succeeded */
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      /* The above conversion failed in a way that code below can't correct */
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_Int64ConvertAll(&Item,
                                                            uConvertTypes,
                                                            bBignumConformance,
                                                            pnValue);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetInt64ConvertAllInMapN(QCBORDecodeContext                  *pMe,
                                     const int64_t                        nLabel,
                                     const enum QCBORDecodeNumberConvert  uConvertTypes,
                                     int64_t                             *pnValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_GetNumberInMapN(pMe, nLabel, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertInt64(&Item, uConvertTypes, pnValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      // The above conversion succeeded
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      // The above conversion failed in a way that code below can't correct
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_Int64ConvertAll(&Item,
                                                            uConvertTypes,
                                                            bBignumConformance,
                                                            pnValue);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetInt64ConvertAllInMapSZ(QCBORDecodeContext                  *pMe,
                                      const char                          *szLabel,
                                      const enum QCBORDecodeNumberConvert  uConvertTypes,
                                      int64_t                             *pnValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_GetNumberInMapSZ(pMe, szLabel, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertInt64(&Item, uConvertTypes, pnValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      // The above conversion succeeded
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      // The above conversion failed in a way that code below can't correct
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_Int64ConvertAll(&Item,
                                                            uConvertTypes,
                                                            bBignumConformance,
                                                            pnValue);
}




/**
 * @brief Convert many number types to an unt64_t.
 *
 * @param[in] pItem   The item to convert.
 * @param[in] uConvertTypes  See @ref QCBORDecodeNumberConvert.
 * @param[in] bBignumConformance  Check preferred serialization conformance.
 * @param[out] puValue  The resulting converted value.
 *
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Conversion, possible, but not requested
 *                                    in uConvertTypes.
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Of a type that can't be converted
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW  Conversion result is too large
 *                                               or too small.
 */
static QCBORError
QCBOR_Private_UInt64ConvertAll(const QCBORItem                     *pItem,
                               const enum QCBORDecodeNumberConvert  uConvertTypes,
                               const bool                           bBignumConformance,
                               uint64_t                            *puValue)
{
   QCBORError uErr;
#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
   uint64_t   uMantissa;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

   if(!QCBOR_Private_NumberConvertAllowed(pItem->uDataType, uConvertTypes)) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   switch(pItem->uDataType) { /* -Wmaybe-uninitialized falsly warns here */

      case QCBOR_TYPE_POSBIGNUM:
         if(bBignumConformance) {
            uErr = QCBOR_Private_BigNumConformance(pItem->val.bigNum);
            if(uErr != QCBOR_SUCCESS) {
               return uErr;
            }
         }
         return QCBORDecode_Private_PositiveBigNumberToUInt(pItem->val.bigNum, puValue);
         break;

      case QCBOR_TYPE_NEGBIGNUM:
         if(bBignumConformance) {
            uErr = QCBOR_Private_BigNumConformance(pItem->val.bigNum);
            if(uErr != QCBOR_SUCCESS) {
               return uErr;
            }
         }
         return QCBOR_ERR_NUMBER_SIGN_CONVERSION;
         break;

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA

      case QCBOR_TYPE_DECIMAL_FRACTION:
         return QCBOR_Private_ExponentitateNU(pItem->val.expAndMantissa.Mantissa.nInt,
                                pItem->val.expAndMantissa.nExponent,
                                puValue,
                                QCBOR_Private_Exponentitate10);
         break;

      case QCBOR_TYPE_BIGFLOAT:
         return QCBOR_Private_ExponentitateNU(pItem->val.expAndMantissa.Mantissa.nInt,
                                pItem->val.expAndMantissa.nExponent,
                                puValue,
                                QCBOR_Private_Exponentitate2);
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM:
         uErr = QCBORDecode_Private_PositiveBigNumberToUInt(pItem->val.expAndMantissa.Mantissa.bigNum, &uMantissa);
         if(uErr != QCBOR_SUCCESS) {
            return uErr;
         }
         return QCBOR_Private_ExponentitateUU(uMantissa,
                                              pItem->val.expAndMantissa.nExponent,
                                              puValue,
                                              QCBOR_Private_Exponentitate10);

         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM:
         return QCBOR_ERR_NUMBER_SIGN_CONVERSION;
         break;

      case QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA:
         uErr = QCBORDecode_Private_PositiveBigNumberToUInt(pItem->val.expAndMantissa.Mantissa.bigNum,
                                                              &uMantissa);
         if(uErr != QCBOR_SUCCESS) {
            return uErr;
         }
         return QCBOR_Private_ExponentitateUU(uMantissa,
                                              pItem->val.expAndMantissa.nExponent,
                                              puValue,
                                              QCBOR_Private_Exponentitate2);
         break;

      case QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA:
         return QCBOR_ERR_NUMBER_SIGN_CONVERSION;

#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */
      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetUInt64ConvertAll(QCBORDecodeContext                  *pMe,
                                const enum QCBORDecodeNumberConvert  uConvertTypes,
                                uint64_t                            *puValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_VGetNextNumber(pMe, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertUInt64(&Item, uConvertTypes, puValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      /* The above conversion succeeded */
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      /* The above conversion failed in a way that code below can't correct */
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_UInt64ConvertAll(&Item,
                                                             uConvertTypes,
                                                             bBignumConformance,
                                                             puValue);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetUInt64ConvertAllInMapN(QCBORDecodeContext                 *pMe,
                                      const int64_t                       nLabel,
                                      const enum QCBORDecodeNumberConvert uConvertTypes,
                                      uint64_t                           *puValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_GetNumberInMapN(pMe, nLabel, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertUInt64(&Item, uConvertTypes, puValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      /* The above conversion succeeded */
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      /* The above conversion failed in a way that code below can't correct */
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_UInt64ConvertAll(&Item,
                                                             uConvertTypes,
                                                             bBignumConformance,
                                                             puValue);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetUInt64ConvertAllInMapSZ(QCBORDecodeContext                 *pMe,
                                       const char                         *szLabel,
                                       const enum QCBORDecodeNumberConvert uConvertTypes,
                                       uint64_t                           *puValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;\

   QCBORDecode_Private_GetNumberInMapSZ(pMe, szLabel, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertUInt64(&Item, uConvertTypes, puValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      /* The above conversion succeeded */
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      /* The above conversion failed in a way that code below can't correct */
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_UInt64ConvertAll(&Item,
                                                             uConvertTypes,
                                                             bBignumConformance,
                                                             puValue);
}



#ifndef USEFULBUF_DISABLE_ALL_FLOAT

/**
 * @brief Convert many number types to a double.
 *
 * @param[in] pItem               The item to convert.
 * @param[in] uConvertTypes       See @ref QCBORDecodeNumberConvert.
 * @param[in] bBignumConformance  Check preferred serialization conformance.
 * @param[out] pdValue            The resulting converted value.
 *
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Conversion, possible, but not requested
 *                                    in uConvertTypes.
 * @retval QCBOR_ERR_UNEXPECTED_TYPE  Of a type that can't be converted
 * @retval QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW  Conversion result is too large
 *                                               or too small.
 */
static QCBORError
QCBOR_Private_DoubleConvertAll(const QCBORItem                    *pItem,
                               const enum QCBORDecodeNumberConvert uConvertTypes,
                               const bool                          bBignumConformance,
                               double                             *pdValue)
{
   if(!QCBOR_Private_NumberConvertAllowed(pItem->uDataType, uConvertTypes)) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

#ifndef QCBOR_DISABLE_FLOAT_HW_USE
   QCBORError  uErr;
#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
   double      dMantissa ;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

   /*
    * What Every Computer Scientist Should Know About Floating-Point Arithmetic
    * https://docs.oracle.com/cd/E19957-01/806-3568/ncg_goldberg.html
    */
   switch(pItem->uDataType) {

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
      case QCBOR_TYPE_DECIMAL_FRACTION:
         *pdValue = (double)pItem->val.expAndMantissa.Mantissa.nInt *
                        pow(10.0, (double)pItem->val.expAndMantissa.nExponent);
         break;

      case QCBOR_TYPE_BIGFLOAT:
         *pdValue = (double)pItem->val.expAndMantissa.Mantissa.nInt *
                              exp2((double)pItem->val.expAndMantissa.nExponent);
         break;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

      case QCBOR_TYPE_POSBIGNUM:
         if(bBignumConformance) {
            uErr = QCBOR_Private_BigNumConformance(pItem->val.bigNum);
            if(uErr != QCBOR_SUCCESS) {
               return uErr;
            }
         }
         *pdValue = QCBORDecode_Private_BigNumberToDouble(pItem->val.bigNum);
         break;

      case QCBOR_TYPE_NEGBIGNUM:
         if(bBignumConformance) {
            uErr = QCBOR_Private_BigNumConformance(pItem->val.bigNum);
            if(uErr != QCBOR_SUCCESS) {
               return uErr;
            }
         }
         *pdValue = -1-QCBORDecode_Private_BigNumberToDouble(pItem->val.bigNum);
         break;

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
      case QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM:
         dMantissa = QCBORDecode_Private_BigNumberToDouble(pItem->val.expAndMantissa.Mantissa.bigNum);
         *pdValue = dMantissa * pow(10, (double)pItem->val.expAndMantissa.nExponent);
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM:
         /* Must subtract 1 for CBOR negative integer offset */
         dMantissa = -1-QCBORDecode_Private_BigNumberToDouble(pItem->val.expAndMantissa.Mantissa.bigNum);
         *pdValue = dMantissa * pow(10, (double)pItem->val.expAndMantissa.nExponent);
         break;

      case QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA:
         dMantissa = QCBORDecode_Private_BigNumberToDouble(pItem->val.expAndMantissa.Mantissa.bigNum);
            *pdValue = dMantissa * exp2((double)pItem->val.expAndMantissa.nExponent);
         break;

      case QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA:
         dMantissa = -1-QCBORDecode_Private_BigNumberToDouble(pItem->val.expAndMantissa.Mantissa.bigNum);
            *pdValue = dMantissa * exp2((double)pItem->val.expAndMantissa.nExponent);

         break;
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   return QCBOR_SUCCESS;

#else /* ! QCBOR_DISABLE_FLOAT_HW_USE */
   (void)pdValue;
   (void)bBignumConformance;
   return QCBOR_ERR_HW_FLOAT_DISABLED;
#endif /* ! QCBOR_DISABLE_FLOAT_HW_USE */

}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetDoubleConvertAll(QCBORDecodeContext                 *pMe,
                                const enum QCBORDecodeNumberConvert uConvertTypes,
                                double                             *pdValue)
{

   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_VGetNextNumber(pMe, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertDouble(&Item, uConvertTypes, pdValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      // The above conversion succeeded
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      // The above conversion failed in a way that code below can't correct
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_DoubleConvertAll(&Item,
                                                             uConvertTypes,
                                                             bBignumConformance,
                                                             pdValue);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetDoubleConvertAllInMapN(QCBORDecodeContext                 *pMe,
                                      const int64_t                       nLabel,
                                      const enum QCBORDecodeNumberConvert uConvertTypes,
                                      double                             *pdValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_GetNumberInMapN(pMe, nLabel, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertDouble(&Item, uConvertTypes, pdValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      // The above conversion succeeded
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      // The above conversion failed in a way that code below can't correct
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_DoubleConvertAll(&Item,
                                                             uConvertTypes,
                                                             bBignumConformance,
                                                             pdValue);
}

/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetDoubleConvertAllInMapSZ(QCBORDecodeContext                 *pMe,
                                       const char                         *szLabel,
                                       const enum QCBORDecodeNumberConvert uConvertTypes,
                                       double                             *pdValue)
{
   QCBORItem Item;

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   QCBORDecode_Private_GetNumberInMapSZ(pMe, szLabel, &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      pMe->uLastError = (uint8_t)QCBOR_Private_ConvertDouble(&Item, uConvertTypes, pdValue);
   }

   if(pMe->uLastError == QCBOR_SUCCESS) {
      // The above conversion succeeded
      return;
   }

   if(pMe->uLastError != QCBOR_ERR_UNEXPECTED_TYPE) {
      // The above conversion failed in a way that code below can't correct
      return;
   }

   pMe->uLastError = (uint8_t)QCBOR_Private_DoubleConvertAll(&Item,
                                                             uConvertTypes,
                                                             bBignumConformance,
                                                             pdValue);
}

#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT */



/* Add one to the big number and put the result in a new UsefulBufC
 * from storage in UsefulBuf.
 *
 * Leading zeros must be removed before calling this.
 *
 * Code Reviewers: THIS FUNCTION DOES POINTER MATH
 */
static UsefulBufC
QCBORDecode_BigNumberCopyPlusOne(UsefulBufC BigNumber, UsefulBuf BigNumberBuf)
{
   uint8_t        uCarry;
   uint8_t        uSourceValue;
   const uint8_t *pSource;
   uint8_t       *pDest;
   ptrdiff_t      uDestBytesLeft;

   /* Start adding at the LSB */
   pSource = &((const uint8_t *)BigNumber.ptr)[BigNumber.len-1];
   pDest   = &((uint8_t *)BigNumberBuf.ptr)[BigNumberBuf.len-1];

   uCarry = 1; /* Gets set back to zero if add the next line doesn't wrap */
   *pDest = *pSource + 1;
   while(1) {
      /* Wrap around from 0xff to 0 is a defined operation for
       * unsigned addition in C.*/
      if(*pDest != 0) {
         /*  The add operation didn't wrap so no more carry. This
          * funciton only adds one, so when there is no more carry,
          * carrying is over to the end.
          */
         uCarry = 0;
      }

      uDestBytesLeft = pDest - (uint8_t *)BigNumberBuf.ptr;
      if(pSource <= (const uint8_t *)BigNumber.ptr && uCarry == 0) {
         break; /* Successful exit */
      }
      if(pSource > (const uint8_t *)BigNumber.ptr) {
         uSourceValue = *--pSource;
      } else {
         /* All source bytes processed, but not the last carry */
         uSourceValue = 0;
      }

      pDest--;
      if(uDestBytesLeft < 0) {
         return NULLUsefulBufC; /* Not enough space in destination buffer */
      }

      *pDest = uSourceValue + uCarry;
   }

   return (UsefulBufC){pDest, BigNumberBuf.len - (size_t)uDestBytesLeft};
}


/* This returns 1 when uNum is 0 */
static size_t
QCBORDecode_Private_CountNonZeroBytes(uint64_t uNum)
{
   size_t uCount = 0;
   do {
      uCount++;
      uNum >>= 8;
   } while(uNum);

   return uCount;
}


/* Public function, see qcbor/qcbor_number_decode.h */
QCBORError
QCBORDecode_ProcessBigNumber(const QCBORItem Item,
                             const bool      bBignumConformance,
                             const UsefulBuf BigNumberBuf,
                             UsefulBufC     *pBigNumber,
                             bool           *pbIsNegative)
{
   size_t      uLen;
   int         uType;
   bool        bIsNegative;
   UsefulBufC  BigNumber;
   uint64_t    uIntTmp;
   QCBORError  uErr;

   /* This is a not-cbor-encoded big number that represents the most
    * negative number encodable as a type 1 integer, -18446744073709551616.
    */
   const uint8_t TwoToThe64[] =
                        {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

   /* --- Figure out type and sign --- */
   uType = Item.uDataType;
   bIsNegative = false;
   switch(uType) {
      case QCBOR_TYPE_POSBIGNUM:
         break;

      case QCBOR_TYPE_NEGBIGNUM:
         bIsNegative = true;
         break;

      case QCBOR_TYPE_BYTE_STRING:
         bIsNegative = *pbIsNegative;
         if(bIsNegative) {
            uType = QCBOR_TYPE_NEGBIGNUM;
         } else {
            uType = QCBOR_TYPE_POSBIGNUM;
         }
         break;

      case QCBOR_TYPE_INT64:
         if(Item.val.int64 < 0) {
            bIsNegative = true;
         }
         break;

      case QCBOR_TYPE_UINT64:
         break;

      case QCBOR_TYPE_65BIT_NEG_INT:
         bIsNegative = true;
         break;

      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   BigNumber = NULLUsefulBufC;
   if(uType == QCBOR_TYPE_POSBIGNUM || uType == QCBOR_TYPE_NEGBIGNUM) {
      /* --- Check conformance --- */
      if(bBignumConformance) {
         uErr = QCBOR_Private_BigNumConformance(Item.val.bigNum);
         if(uErr != QCBOR_SUCCESS) {
            return uErr;
         }
      }

      /* --- Remove leading zeros and process empty string --- */
      static const uint8_t Zero[] = {0x00};
      BigNumber = UsefulBuf_SkipLeading(Item.val.bigNum, 0);
      if(BigNumber.len == 0) {
         BigNumber = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(Zero);
      }
   }

   /* --- Compute the output length ---- */
   switch(uType) {
      case QCBOR_TYPE_POSBIGNUM:
         uLen = BigNumber.len;
         break;

      case QCBOR_TYPE_NEGBIGNUM:
         uLen = BigNumber.len;
         if(UsefulBuf_IsValue(BigNumber, 0xff) == SIZE_MAX) {
            /* 0xfffff... -- subtracting one, will increase the length! */
            uLen++;
         }
         break;

      case QCBOR_TYPE_INT64:
         uLen = QCBORDecode_Private_CountNonZeroBytes(QCBOR_Private_AbsoluteValue64(Item.val.int64));
         break;

      case QCBOR_TYPE_UINT64:
         uLen = QCBORDecode_Private_CountNonZeroBytes(Item.val.uint64);
         break;

      case QCBOR_TYPE_65BIT_NEG_INT:
         uLen = Item.val.uint64 == UINT64_MAX ? 9 : QCBORDecode_Private_CountNonZeroBytes(Item.val.uint64);
         break;

      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   /* --- Return length, if that is the request --- */
   *pBigNumber = (UsefulBufC){NULL, uLen};
   if(BigNumberBuf.ptr == NULL) {
      /* Caller is just asking for the size */
      return QCBOR_SUCCESS;
   }

   /* --- Make sure buffer is long enough --- */
   if(BigNumberBuf.len < uLen) {
      return QCBOR_ERR_BUFFER_TOO_SMALL;
   }

   /* --- Make it a big number --- */
   *pbIsNegative = bIsNegative;
   switch(uType) {
      case QCBOR_TYPE_POSBIGNUM:
         *pBigNumber = UsefulBuf_Copy(BigNumberBuf, BigNumber);
         break;

      case QCBOR_TYPE_NEGBIGNUM:
         /* The messy one. Take the stuff in the buffer and copy it to
          * the new buffer, adding one to it. This might be one byte
          * bigger than the original because of the carry from adding
          * one.*/
         *pBigNumber = QCBORDecode_BigNumberCopyPlusOne(BigNumber, BigNumberBuf);
         break;

      case QCBOR_TYPE_INT64:
         /* Offset-of-one for negatives previously made on Item.val.int64 */
         uIntTmp = QCBOR_Private_AbsoluteValue64(Item.val.int64);
         *pBigNumber = QCBORDecode_Private_UIntToBigNumber(uIntTmp, BigNumberBuf);
         break;

      case QCBOR_TYPE_UINT64:
         *pBigNumber = QCBORDecode_Private_UIntToBigNumber(Item.val.uint64, BigNumberBuf);
         break;

      case QCBOR_TYPE_65BIT_NEG_INT:
         /* Offset of 1 for negative numbers NOT already performed */
         if(Item.val.uint64 == UINT64_MAX) {
            /* The one value that can't be done with a computation
             * because it would overflow a uint64_t */
            *pBigNumber = UsefulBuf_Copy(BigNumberBuf, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(TwoToThe64));
         } else {
            /* +1 because negative big numbers are encoded one less than actual */
            *pBigNumber = QCBORDecode_Private_UIntToBigNumber(Item.val.uint64 + 1, BigNumberBuf);
         }
         break;

      default:
         return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   return QCBOR_SUCCESS;
}


static const uint64_t QCBORDecode_Private_BigNumberTagNumbers[] = {
   CBOR_TAG_POS_BIGNUM,
   CBOR_TAG_NEG_BIGNUM,
   CBOR_TAG_POS_BIGNUM, /* Intentional dup for QCBORDecode_Private_BigNumberTagList() */
   CBOR_TAG_INVALID64};

static const uint8_t QCBORDecode_Private_BigNumberTypes[] = {
   QCBOR_TYPE_POSBIGNUM,
   QCBOR_TYPE_NEGBIGNUM,
   QCBOR_TYPE_NONE};

/**
 * @brief Pick the tag numbers of interest for a big number.
 *
 * @param[in] uTagRequirement  See @ref QCBORDecodeTagReq.
 * @param[in] pbIsNegative     The caller's sign for borrowed content.
 *
 * @returns The list of tag numbers of interest to pass to
 *          QCBORDecode_Private_ProcessTagItem().
 *
 * Borrowed tag content is decoded as the first tag number in the
 * list of tag numbers of interest. QCBORDecode_Private_BigNumberTagNumbers
 * has @ref CBOR_TAG_POS_BIGNUM at both the beginning and the end. If
 * the pointer is to the beginning, positive is the default for
 * borrowed content. If it is to the second entry, negative is the
 * default. Either way both tag numbers are in the list, so an
 * explicitly tagged big number gets the sign of its tag number.
 *
 * When a tag is required, @c *pbIsNegative is only an output and the
 * caller may not have set it, so it is not read. The additional tags
 * flag is masked off so it doesn't hide a requirement for a tag.
 */
static const uint64_t *
QCBORDecode_Private_BigNumberTagList(const enum QCBORDecodeTagReq uTagRequirement,
                                     const bool                  *pbIsNegative)
{
   const uint64_t *puTagsOfInterest = QCBORDecode_Private_BigNumberTagNumbers;

   if(((int)uTagRequirement & ~QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS) != QCBOR_TAG_REQUIREMENT_TAG &&
      *pbIsNegative) {
      puTagsOfInterest++;
   }

   return puTagsOfInterest;
}


/**
 * @brief Common processing for a bignum tag returned raw.
 *
 * @param[in] uTagRequirement   See @ref QCBORDecodeTagReq.
 * @param[in] pItem             The item expected to be a big number.
 * @param[out] pBignumber       The returned big number.
 * @param[in,out] pbIsNegative  The sign of the big number. An input
 *                              for borrowed content unless a tag is
 *                              required. Always an output.
 *
 * Common processing for the bignum tag returned raw. Mostly make sure
 * the tag content is correct and copy forward any further other tag
 * numbers.
 */
static void
QCBORDecode_Private_BigNumberRawMain(QCBORDecodeContext          *pMe,
                                     const enum QCBORDecodeTagReq uTagRequirement,
                                     QCBORItem                   *pItem,
                                     UsefulBufC                  *pBignumber,
                                     bool                        *pbIsNegative,
                                     size_t                       uOffset)
{
   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagRequirement,
                                      QCBORDecode_Private_BigNumberTypes,
                                      QCBORDecode_Private_BigNumberTagList(uTagRequirement,
                                                                           pbIsNegative),
                                      QCBORDecode_BigNumTagCB,
                                      NULL,
                                      uOffset,
                                      pItem);
   if(pMe->uLastError) {
      return;
   }

   if(pItem->uDataType == QCBOR_TYPE_POSBIGNUM) {
      *pbIsNegative = false;
   } else if(pItem->uDataType == QCBOR_TYPE_NEGBIGNUM) {
      *pbIsNegative = true;
   }
   *pBignumber = pItem->val.bigNum;
}


/* This is called when the input for a bignum is an integer. It is
 * really just about tag number processing -- making sure there are no
 * tag numbers on the integer unless they are explicitly allowed.
 *
 * An integer is OK whether uTagReq is for a tag, not a tag or
 * optional, so only the additional tags flag is checked here.
 */
static QCBORError
QCBORDecode_Private_CheckBigNumberInteger(QCBORDecodeContext          *pMe,
                                          const enum QCBORDecodeTagReq uTagReq,
                                          const size_t                 uOffset,
                                          QCBORItem                   *pItem)
{
#ifndef QCBOR_DISABLE_TAGS
   if(!(pMe->uDecodeMode & QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS)) {
      /* v2 tag processing mode */
      if(uTagReq & QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS) {
         /* Caller's mistake: this flag is only for v1 mode */
         return QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED;
      }
      /* Error out if there are tag numbers the caller didn't consume */
      return QCBORDecode_Private_GetItemChecks(pMe, QCBOR_SUCCESS, uOffset, pItem);

   } else {
      /* QCBOR v1 mode */
      if(uTagReq & QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS) {
         /* v1 caller doesn't care about additional tags */
         return QCBOR_SUCCESS;
      }
      if(pItem->auTagNumbers[0] != CBOR_TAG_INVALID16) {
         /* Error out if there are additional tags (v1) */
         return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
      }
      return QCBOR_SUCCESS;
   }

#else /* ! QCBOR_DISABLE_TAGS */
   /* There can't be any tag numbers when tags are disabled */
   (void)pMe;
   (void)uTagReq;
   (void)uOffset;
   (void)pItem;

   return QCBOR_SUCCESS;
#endif /* ! QCBOR_DISABLE_TAGS */
}


static void
QCBORDecode_Private_BigNumberMain(QCBORDecodeContext          *pMe,
                                  const enum QCBORDecodeTagReq uTagRequirement,
                                  QCBORItem                   *pItem,
                                  const size_t                 uOffset,
                                  UsefulBuf                    BigNumberBuf,
                                  UsefulBufC                  *pBigNumber,
                                  bool                        *pbIsNegative)
{
   bool  bBignumConformance;

   if(pMe->uLastError) {
      return;
   }

   if(pItem->uDataType == QCBOR_TYPE_INT64 ||
      pItem->uDataType == QCBOR_TYPE_UINT64 ||
      pItem->uDataType == QCBOR_TYPE_65BIT_NEG_INT) {
      /* A major type 0/1 integer in place of a tagged bignum. This is
       * the preferred serialization and is always accepted. */
      pMe->uLastError = (uint8_t)QCBORDecode_Private_CheckBigNumberInteger(pMe,
                                                                           uTagRequirement,
                                                                           uOffset,
                                                                           pItem);
   } else {
      /* Must be a bignum (an error if not). Don't know if it is
       * explicitly tagged or borrowed yet, but get ready for borrowed
       * by making the default tag number match the caller's sign. */
      QCBORDecode_Private_ProcessTagItem(pMe,
                                         uTagRequirement,
                                         QCBORDecode_Private_BigNumberTypes,
                                         QCBORDecode_Private_BigNumberTagList(uTagRequirement,
                                                                              pbIsNegative),
                                         QCBORDecode_BigNumTagCB,
                                         NULL,
                                         uOffset,
                                         pItem);
   }

   if(pMe->uLastError) {
      return;
   }

   bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   pMe->uLastError = (uint8_t)QCBORDecode_ProcessBigNumber(*pItem,
                                                           bBignumConformance,
                                                           BigNumberBuf,
                                                           pBigNumber,
                                                           pbIsNegative);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigNumber(QCBORDecodeContext          *pMe,
                          const enum QCBORDecodeTagReq uTagRequirement,
                          UsefulBuf                    BigNumberBuf,
                          UsefulBufC                  *pBigNumber,
                          bool                        *pbIsNegative)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_BigNumberMain(pMe, uTagRequirement, &Item, uOffset, BigNumberBuf, pBigNumber, pbIsNegative);
}

/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigNumberInMapN(QCBORDecodeContext          *pMe,
                                const int64_t                nLabel,
                                const enum QCBORDecodeTagReq uTagRequirement,
                                UsefulBuf                    BigNumberBuf,
                                UsefulBufC                  *pBigNumber,
                                bool                        *pbIsNegative)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_BigNumberMain(pMe,
                                     uTagRequirement,
                                    &Item,
                                     uOffset,
                                     BigNumberBuf,
                                     pBigNumber,
                                     pbIsNegative);
}

/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigNumberInMapSZ(QCBORDecodeContext          *pMe,
                                 const char                  *szLabel,
                                 const enum QCBORDecodeTagReq uTagRequirement,
                                 UsefulBuf                    BigNumberBuf,
                                 UsefulBufC                  *pBigNumber,
                                 bool                        *pbIsNegative)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_BigNumberMain(pMe,
                                     uTagRequirement,
                                    &Item,
                                     uOffset,
                                     BigNumberBuf,
                                     pBigNumber,
                                     pbIsNegative);
}




/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigNumberRaw(QCBORDecodeContext          *pMe,
                             const enum QCBORDecodeTagReq uTagRequirement,
                             UsefulBufC                  *pBignumber,
                             bool                        *pbIsNegative)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_BigNumberRawMain(pMe,
                                        uTagRequirement,
                                       &Item,
                                        pBignumber,
                                        pbIsNegative,
                                        uOffset);
}

/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigNumberRawInMapN(QCBORDecodeContext          *pMe,
                                   const int64_t                nLabel,
                                   const enum QCBORDecodeTagReq uTagRequirement,
                                   UsefulBufC                  *pBigNumber,
                                   bool                        *pbIsNegative)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_BigNumberRawMain(pMe,
                                        uTagRequirement,
                                       &Item,
                                        pBigNumber,
                                        pbIsNegative,
                                        uOffset);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigNumberRawInMapSZ(QCBORDecodeContext          *pMe,
                                    const char                  *szLabel,
                                    const enum QCBORDecodeTagReq uTagRequirement,
                                    UsefulBufC                  *pBigNumber,
                                    bool                        *pbIsNegative)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_BigNumberRawMain(pMe,
                                        uTagRequirement,
                                       &Item,
                                        pBigNumber,
                                        pbIsNegative,
                                        uOffset);
}




#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA

static const uint8_t QCBORDecode_Private_DecimalFractionTypes[] = {
   QCBOR_TYPE_DECIMAL_FRACTION,
   QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM,
   QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM,
   QCBOR_TYPE_DECIMAL_FRACTION_POS_U64,
   QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64,
   QCBOR_TYPE_NONE};

static const uint8_t QCBORDecode_Private_BigFloatTypes[] = {
   QCBOR_TYPE_BIGFLOAT,
   QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA,
   QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA,
   QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA,
   QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA,
   QCBOR_TYPE_NONE};

/**
 * @brief Common processor for exponent and int64_t mantissa.
 *
 * @param[in] pMe          The decode context.
 * @param[in] uTagRequirement  Whether tag number must be present or not.
 * @param[in] uTagNumber   The tag number for which content is expected.
 * @param[in] uOffset   Cursor offset for  tag number consumption checking.
 * @param[in] pItem        The data item to process.
 * @param[out] pnMantissa  The returned mantissa as an int64_t.
 * @param[out] pnExponent  The returned exponent as an int64_t.
 *
 * This handles exponent and mantissa for base 2 and 10. This
 * is limited to a mantissa that is an int64_t. See also
 * QCBORDecode_Private_ProcessExpMantissaBig().
 *
 * On output, the item is always a fully decoded decimal fraction or
 * big float.
 *
 * This errors out if the input tag and type aren't as required.
 *
 * This always provides the correctly offset mantissa, even when the
 * input CBOR is a negative big number. This works the
 * same in QCBOR v1 and v2.
 */
static void
QCBORDecode_Private_ExpIntMantissaMain(QCBORDecodeContext          *pMe,
                                       const enum QCBORDecodeTagReq uTagReq,
                                       const uint64_t               uTagNumber,
                                       const size_t                 uOffset,
                                       QCBORItem                   *pItem,
                                       int64_t                     *pnMantissa,
                                       int64_t                     *pnExponent)
{
   QCBORError     uErr;
   const uint8_t *qTypes;
   uint64_t       auTagNumbers[2];

   if(pMe->uLastError) {
      return;
   }

   if(uTagNumber == CBOR_TAG_BIGFLOAT) {
      qTypes = QCBORDecode_Private_BigFloatTypes;
   } else {
      qTypes = QCBORDecode_Private_DecimalFractionTypes;
   }

   auTagNumbers[0] = uTagNumber;
   auTagNumbers[1] = CBOR_TAG_INVALID64;

   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagReq,
                                      qTypes,
                                      auTagNumbers,
                                      QCBORDecode_ExpMantissaTagCB,
                                      NULL,
                                      uOffset,
                                      pItem);

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   uErr = QCBOR_SUCCESS;
   switch (pItem->uDataType) {

      case QCBOR_TYPE_DECIMAL_FRACTION:
      case QCBOR_TYPE_BIGFLOAT:
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         *pnMantissa = pItem->val.expAndMantissa.Mantissa.nInt;
         break;

#ifndef QCBOR_DISABLE_TAGS
      /* If tags are disabled, mantissas can never be big nums */
      case QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM:
      case QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA:
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         uErr = QCBORDecode_Private_PositiveBigNumberToInt(pItem->val.expAndMantissa.Mantissa.bigNum, pnMantissa);
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM:
      case QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA:
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         uErr = QCBORDecode_Private_NegativeBigNumberToInt(pItem->val.expAndMantissa.Mantissa.bigNum, pnMantissa);
         break;
#endif /* ! QCBOR_DISABLE_TAGS */

      case QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA:
      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64:
      case QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA:
      case QCBOR_TYPE_DECIMAL_FRACTION_POS_U64:
         uErr = QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW;
         break;

      default:
         uErr = QCBOR_ERR_UNEXPECTED_TYPE;
   }

   pMe->uLastError = (uint8_t)uErr;
}

static void
QCBORDecode_Private_ExpBigMantissaRawMain(QCBORDecodeContext  *pMe,
                                          const enum QCBORDecodeTagReq uTagReq,
                                          const uint64_t       uTagNumber,
                                          const size_t         uOffset,
                                          QCBORItem           *pItem,
                                          const UsefulBuf      BufferForMantissa,
                                          UsefulBufC          *pMantissa,
                                          bool                *pbIsNegative,
                                          int64_t             *pnExponent)
{
   QCBORError     uErr;
   uint64_t       uMantissa;
   const uint8_t *qTypes;
   uint64_t       auTagNumbers[2];

   if(pMe->uLastError) {
      return;
   }

   if(uTagNumber == CBOR_TAG_BIGFLOAT) {
      qTypes = QCBORDecode_Private_BigFloatTypes;
   } else {
      qTypes = QCBORDecode_Private_DecimalFractionTypes;
   }


   auTagNumbers[0] = uTagNumber;
   auTagNumbers[1] = CBOR_TAG_INVALID64;
   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagReq,
                                      qTypes,
                                      auTagNumbers,
                                      QCBORDecode_ExpMantissaTagCB,
                                      NULL,
                                      uOffset,
                                      pItem);

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   uErr = QCBOR_SUCCESS;

   switch (pItem->uDataType) {

      case QCBOR_TYPE_DECIMAL_FRACTION:
      case QCBOR_TYPE_BIGFLOAT:
         if(pItem->val.expAndMantissa.Mantissa.nInt >= 0) {
            uMantissa = (uint64_t)pItem->val.expAndMantissa.Mantissa.nInt;
            *pbIsNegative = false;
         } else {
            if(pItem->val.expAndMantissa.Mantissa.nInt != INT64_MIN) {
               uMantissa = (uint64_t)-pItem->val.expAndMantissa.Mantissa.nInt;
            } else {
               /* Can't negate like above when int64_t is INT64_MIN because it
                * will overflow. See ExponentNN() */
               uMantissa = (uint64_t)INT64_MAX+1;
            }
            *pbIsNegative = true;
            /* Reverse the offset by 1 for type 1 negative value to be
             * consistent with bignum case below which don't offset
             * because it requires big number arithmetic. This is a
             * bug fix for QCBOR v1.5.
             *
             * In v1.5 and v1.6 this decrement was outside this
             * conditional and very incorrectly applied to positive
             * values. Fixed in v1.7 and v2.0.
             */
            uMantissa--;
         }

         *pMantissa = QCBORDecode_Private_UIntToBigNumber(uMantissa, BufferForMantissa);
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64:
      case QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA:
         *pMantissa = QCBORDecode_Private_UIntToBigNumber(pItem->val.expAndMantissa.Mantissa.uInt, BufferForMantissa);
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         *pbIsNegative = true;
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_POS_U64:
      case QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA:
         *pMantissa = QCBORDecode_Private_UIntToBigNumber(pItem->val.expAndMantissa.Mantissa.uInt, BufferForMantissa);
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         *pbIsNegative = false;
         break;

#ifndef QCBOR_DISABLE_TAGS
      /* If tags are disabled, mantissas can never be bignums */
      case QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM:
      case QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA:
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         *pMantissa = pItem->val.expAndMantissa.Mantissa.bigNum;
         *pbIsNegative = false;
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM:
      case QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA:
         *pnExponent = pItem->val.expAndMantissa.nExponent;
         *pMantissa = pItem->val.expAndMantissa.Mantissa.bigNum;
         *pbIsNegative = true;
         break;
#endif /* ! QCBOR_DISABLE_TAGS */

      default:
         uErr = QCBOR_ERR_UNEXPECTED_TYPE;
   }

   pMe->uLastError = (uint8_t)uErr;
}


/**
 * @brief Decode exponent and mantissa into a big number with negative offset of 1.
 *
 * @param[in] pMe                The decode context.
 * @param[in] uTagRequirement  See @ref QCBORDecodeTagReq.
 * @param[in] pItem              Item to decode and convert.
 * @param[in] BufferForMantissa  Buffer to output mantissa into.
 * @param[out] pMantissa         The output mantissa.
 * @param[out] pbIsNegative      The sign of the output.
 * @param[out] pnExponent        The mantissa of the output.
 *
 * This is the common processing of a decimal fraction or a big float
 * into a big number. This will decode and consume all the CBOR items
 * that make up the decimal fraction or big float.
 *
 * This performs the subtraction of 1 from the negative value so the
 * caller doesn't need to. This links more object code than QCBORDecode_Private_ProcessExpMantissaBig().
 */
static void
QCBORDecode_Private_ExpBigMantissaMain(QCBORDecodeContext          *pMe,
                                       const enum QCBORDecodeTagReq uTagReq,
                                       const uint64_t               uTagNumber,
                                       const size_t                 uOffset,
                                       QCBORItem                   *pItem,
                                       const UsefulBuf              BufferForMantissa,
                                       UsefulBufC                  *pMantissa,
                                       bool                        *pbIsNegative,
                                       int64_t                     *pnExponent)
{
   QCBORError     uErr;
   QCBORItem      TempMantissa;
   const uint8_t *qTypes;
   uint64_t       auTagNumbers[2];

   const bool bBignumConformance = pMe->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS;

   if(pMe->uLastError) {
      return;
   }

   if(uTagNumber == CBOR_TAG_BIGFLOAT) {
      qTypes = QCBORDecode_Private_BigFloatTypes;
   } else {
      qTypes = QCBORDecode_Private_DecimalFractionTypes;
   }

   auTagNumbers[0] = uTagNumber;
   auTagNumbers[1] = CBOR_TAG_INVALID64;

   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagReq,
                                      qTypes,
                                      auTagNumbers,
                                      QCBORDecode_ExpMantissaTagCB,
                                      NULL,
                                      uOffset,
                                      pItem);

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   memset(&TempMantissa, 0, sizeof(TempMantissa));

   switch (pItem->uDataType) {

      case QCBOR_TYPE_DECIMAL_FRACTION:
      case QCBOR_TYPE_BIGFLOAT:
         TempMantissa.uDataType = QCBOR_TYPE_INT64;
         TempMantissa.val.int64 = pItem->val.expAndMantissa.Mantissa.nInt;
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_POS_U64:
      case QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA:
         TempMantissa.uDataType = QCBOR_TYPE_UINT64;
         TempMantissa.val.uint64 = pItem->val.expAndMantissa.Mantissa.uInt;
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64:
      case QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA:
         TempMantissa.uDataType = QCBOR_TYPE_65BIT_NEG_INT;
         TempMantissa.val.uint64 = pItem->val.expAndMantissa.Mantissa.uInt;
         break;

#ifndef QCBOR_DISABLE_TAGS
         /* If tags are disabled, mantissas can never be big nums */
      case QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM:
      case QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA:
         TempMantissa.uDataType = QCBOR_TYPE_BYTE_STRING;
         TempMantissa.val.bigNum = pItem->val.expAndMantissa.Mantissa.bigNum;
         *pbIsNegative = false;
         break;

      case QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM:
      case QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA:
         TempMantissa.uDataType = QCBOR_TYPE_BYTE_STRING;
         TempMantissa.val.bigNum = pItem->val.expAndMantissa.Mantissa.bigNum;
         *pbIsNegative = true;
         break;
#endif /* ! QCBOR_DISABLE_TAGS */
   }

   *pnExponent = pItem->val.expAndMantissa.nExponent;
   uErr = QCBORDecode_ProcessBigNumber(TempMantissa,
                                       bBignumConformance,
                                       BufferForMantissa,
                                       pMantissa,
                                       pbIsNegative);

   pMe->uLastError = (uint8_t)uErr;
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFraction(QCBORDecodeContext          *pMe,
                                const enum QCBORDecodeTagReq uTagRequirement,
                                int64_t                     *pnMantissa,
                                int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ExpIntMantissaMain(pMe,
                                          uTagRequirement,
                                          CBOR_TAG_DECIMAL_FRACTION,
                                          uOffset,
                                         &Item,
                                          pnMantissa,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionInMapN(QCBORDecodeContext          *pMe,
                                      const int64_t                nLabel,
                                      const enum QCBORDecodeTagReq uTagReq,
                                      int64_t                     *pnMantissa,
                                      int64_t                     *pnExponent)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpIntMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_DECIMAL_FRACTION,
                                          uOffset,
                                         &Item,
                                          pnMantissa,
                                          pnExponent);

}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionInMapSZ(QCBORDecodeContext          *pMe,
                                       const char                  *szLabel,
                                       const enum QCBORDecodeTagReq uTagReq,
                                       int64_t                     *pnMantissa,
                                       int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpIntMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_DECIMAL_FRACTION,
                                          uOffset,
                                         &Item,
                                          pnMantissa,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionBigMantissa(QCBORDecodeContext          *pMe,
                                           const enum QCBORDecodeTagReq uTagReq,
                                           const UsefulBuf              MantissaBuffer,
                                           UsefulBufC                  *pMantissa,
                                           bool                        *pbMantissaIsNegative,
                                           int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_DECIMAL_FRACTION,
                                          uOffset,
                                         &Item,
                                          MantissaBuffer,
                                          pMantissa,
                                          pbMantissaIsNegative,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionBigMantissaInMapN(QCBORDecodeContext *pMe,
                                                 const int64_t       nLabel,
                                                 const enum QCBORDecodeTagReq uTagReq,
                                                 const UsefulBuf     BufferForMantissa,
                                                 UsefulBufC         *pMantissa,
                                                 bool               *pbIsNegative,
                                                 int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_DECIMAL_FRACTION,
                                          uOffset,
                                         &Item,
                                          BufferForMantissa,
                                          pMantissa,
                                          pbIsNegative,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionBigMantissaInMapSZ(QCBORDecodeContext *pMe,
                                                  const char         *szLabel,
                                                  const enum QCBORDecodeTagReq uTagReq,
                                                  const UsefulBuf     BufferForMantissa,
                                                  UsefulBufC         *pMantissa,
                                                  bool               *pbIsNegative,
                                                  int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_DECIMAL_FRACTION,
                                          uOffset,
                                         &Item,
                                          BufferForMantissa,
                                          pMantissa,
                                          pbIsNegative,
                                          pnExponent);
}

/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionBigMantissaRaw(QCBORDecodeContext *pMe,
                                              const enum QCBORDecodeTagReq uTagReq,
                                              const UsefulBuf     MantissaBuffer,
                                              UsefulBufC         *pMantissa,
                                              bool               *pbMantissaIsNegative,
                                              int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaRawMain(pMe,
                                             uTagReq,
                                             CBOR_TAG_DECIMAL_FRACTION,
                                             uOffset,
                                            &Item,
                                             MantissaBuffer,
                                             pMantissa,
                                             pbMantissaIsNegative,
                                             pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionBigMantissaRawInMapN(QCBORDecodeContext          *pMe,
                                                    const int64_t                nLabel,
                                                    const enum QCBORDecodeTagReq uTagReq,
                                                    const UsefulBuf              BufferForMantissa,
                                                    UsefulBufC                  *pMantissa,
                                                    bool                        *pbIsNegative,
                                                    int64_t                     *pnExponent)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaRawMain(pMe,
                                             uTagReq,
                                             CBOR_TAG_DECIMAL_FRACTION,
                                             uOffset,
                                            &Item,
                                             BufferForMantissa,
                                             pMantissa,
                                             pbIsNegative,
                                             pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTDecimalFractionBigMantissaRawInMapSZ(QCBORDecodeContext *pMe,
                                                     const char         *szLabel,
                                                     const enum QCBORDecodeTagReq uTagReq,
                                                     const UsefulBuf     BufferForMantissa,
                                                     UsefulBufC         *pMantissa,
                                                     bool               *pbIsNegative,
                                                     int64_t            *pnExponent)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaRawMain(pMe,
                                             uTagReq,
                                             CBOR_TAG_DECIMAL_FRACTION,
                                             uOffset,
                                            &Item,
                                             BufferForMantissa,
                                             pMantissa,
                                             pbIsNegative,
                                             pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloat(QCBORDecodeContext          *pMe,
                         const enum QCBORDecodeTagReq uTagRequirement,
                         int64_t                     *pnMantissa,
                         int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ExpIntMantissaMain(pMe,
                                          uTagRequirement,
                                          CBOR_TAG_BIGFLOAT,
                                          uOffset,
                                         &Item,
                                          pnMantissa,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatInMapN(QCBORDecodeContext          *pMe,
                               const int64_t                nLabel,
                               const enum QCBORDecodeTagReq uTagRequirement,
                               int64_t                     *pnMantissa,
                               int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpIntMantissaMain(pMe,
                                          uTagRequirement,
                                          CBOR_TAG_BIGFLOAT,
                                          uOffset,
                                         &Item,
                                          pnMantissa,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatInMapSZ(QCBORDecodeContext          *pMe,
                                const char                  *szLabel,
                                const enum QCBORDecodeTagReq uTagRequirement,
                                int64_t                     *pnMantissa,
                                int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpIntMantissaMain(pMe,
                                          uTagRequirement,
                                          CBOR_TAG_BIGFLOAT,
                                          uOffset,
                                         &Item,
                                          pnMantissa,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatBigMantissa(QCBORDecodeContext          *pMe,
                                    const enum QCBORDecodeTagReq uTagReq,
                                    const UsefulBuf     MantissaBuffer,
                                    UsefulBufC         *pMantissa,
                                    bool               *pbMantissaIsNegative,
                                    int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_BIGFLOAT,
                                          uOffset,
                                         &Item,
                                          MantissaBuffer,
                                          pMantissa,
                                          pbMantissaIsNegative,
                                          pnExponent);
}



/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatBigMantissaInMapN(QCBORDecodeContext *pMe,
                                          const int64_t       nLabel,
                                          const enum QCBORDecodeTagReq uTagReq,
                                          const UsefulBuf     BufferForMantissa,
                                          UsefulBufC         *pMantissa,
                                          bool               *pbIsNegative,
                                          int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_BIGFLOAT,
                                          uOffset,
                                         &Item,
                                          BufferForMantissa,
                                          pMantissa,
                                          pbIsNegative,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatBigMantissaInMapSZ(QCBORDecodeContext          *pMe,
                                           const char                  *szLabel,
                                           const enum QCBORDecodeTagReq uTagReq,
                                           const UsefulBuf              BufferForMantissa,
                                           UsefulBufC                  *pMantissa,
                                           bool                        *pbIsNegative,
                                           int64_t                     *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaMain(pMe,
                                          uTagReq,
                                          CBOR_TAG_BIGFLOAT,
                                          uOffset,
                                         &Item,
                                          BufferForMantissa,
                                          pMantissa,
                                          pbIsNegative,
                                          pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatBigMantissaRaw(QCBORDecodeContext *pMe,
                                       const enum QCBORDecodeTagReq uTagReq,
                                       const UsefulBuf     MantissaBuffer,
                                       UsefulBufC         *pMantissa,
                                       bool               *pbMantissaIsNegative,
                                       int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaRawMain(pMe,
                                             uTagReq,
                                             CBOR_TAG_BIGFLOAT,
                                             uOffset,
                                            &Item,
                                             MantissaBuffer,
                                             pMantissa,
                                             pbMantissaIsNegative,
                                             pnExponent);
}

/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatBigMantissaRawInMapN(QCBORDecodeContext *pMe,
                                             const int64_t       nLabel,
                                             const enum QCBORDecodeTagReq uTagReq,
                                             const UsefulBuf     BufferForMantissa,
                                             UsefulBufC         *pMantissa,
                                             bool               *pbIsNegative,
                                             int64_t            *pnExponent)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe, nLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaRawMain(pMe,
                                             uTagReq,
                                             CBOR_TAG_BIGFLOAT,
                                             uOffset,
                                            &Item,
                                             BufferForMantissa,
                                             pMantissa,
                                             pbIsNegative,
                                             pnExponent);
}


/* Public function, see qcbor/qcbor_number_decode.h */
void
QCBORDecode_GetTBigFloatBigMantissaRawInMapSZ(QCBORDecodeContext          *pMe,
                                              const char                  *szLabel,
                                              const enum QCBORDecodeTagReq uTagReq,
                                              const UsefulBuf              BufferForMantissa,
                                              UsefulBufC                  *pMantissa,
                                              bool                        *pbIsNegative,
                                              int64_t                     *pnExponent)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe, szLabel, QCBOR_TYPE_ANY, &Item, &uOffset);
   QCBORDecode_Private_ExpBigMantissaRawMain(pMe,
                                             uTagReq,
                                             CBOR_TAG_BIGFLOAT,
                                             uOffset,
                                            &Item,
                                             BufferForMantissa,
                                             pMantissa,
                                             pbIsNegative,
                                             pnExponent);
}

#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */
