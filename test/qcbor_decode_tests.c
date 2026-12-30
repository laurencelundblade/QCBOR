/*==============================================================================
 * Copyright (c) 2016-2018, The Linux Foundation.
 * Copyright (c) 2018-2026, Laurence Lundblade.
 * Copyright (c) 2021, Arm Limited.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials provided
      with the distribution.
    * Neither the name of The Linux Foundation nor the names of its
      contributors, nor the name "Laurence Lundblade" may be used to
      endorse or promote products derived from this software without
      specific prior written permission.

THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 =============================================================================*/

#include "qcbor_decode_tests.h"
#include "qcbor/qcbor_encode.h"
#include "qcbor/qcbor_main_decode.h"
#include "qcbor/qcbor_spiffy_decode.h"
#include "qcbor/qcbor_number_decode.h"
#include "qcbor/qcbor_tag_decode.h"
#include <string.h>
#include <math.h> // for fabs()
#include "not_well_formed_cbor.h"

// Handy macro to compare a UsefulBuf to a C string
#define UsefulBufCompareToSZ(x, y) \
   UsefulBuf_Compare(x, UsefulBuf_FromSZ(y))

#ifdef  PRINT_FUNCTIONS_FOR_DEBUGGING
#include <stdio.h>

static void PrintUsefulBufC(const char *szLabel, UsefulBufC Buf)
{
   if(szLabel) {
      printf("%s ", szLabel);
   }

   size_t i;
   for(i = 0; i < Buf.len; i++) {
      uint8_t Z = ((uint8_t *)Buf.ptr)[i];
      printf("%02x ", Z);
   }
   printf("\n");

   fflush(stdout);
}
#endif /* PRINT_FUNCTIONS_FOR_DEBUGGING */


/* Make a test results code that includes three components. Return code
 * is xxxyyyzzz where zz is the error code, yy is the test number and
 * zz is check being performed
 */
static int32_t
MakeTestResultCode(uint32_t   uTestCase,
                   uint32_t   uTestNumber,
                   QCBORError uErrorCode)
{
   uint32_t uCode = (uTestCase * 1000000) +
                    (uTestNumber * 1000) +
                    (uint32_t)uErrorCode;
   return (int32_t)uCode;
}


/* One big buffer that is used by all the tests to encode into
 * Putting it in uninitialized data is better than using a lot
 * of stack. The tests should run on small devices too.
 * Get65ItemsTest() is the test that needs the most and determines
 * BIG_BUF_SIZE.
 */
#define BIG_BUF_SIZE (sizeof(QCBORItem) * (QCBOR_DECODE_MAX_GET_ITEMS + 2))
static uint8_t spBigBuf[BIG_BUF_SIZE];

/*
   [
      -18446744073709551616,
      -18446744073709551615,
      -9223372036854775808,
      -4294967297,
      -4294967296,
      -4294967295,
      -4294967294,
      -2147483648,
      -2147483647,
      -65538,
      -65537,
      -65536,
      -65535,
      -65534,
      -257,
      -256,
      -255,
      -254,
      -25,
      -24,
      -23,
      -1,
      0,
      0,
      1,
      22,
      23,
      24,
      25,
      26,
      254,
      255,
      256,
      257,
      65534,
      65535,
      65536,
      65537,
      65538,
      2147483647,
      2147483647,
      2147483648,
      2147483649,
      4294967294,
      4294967295,
      4294967296,
      4294967297,
      9223372036854775807,
      18446744073709551615
    ]
 */

static const uint8_t spExpectedEncodedInts[] = {
   0x98, 0x31, 0x3b, 0xff, 0xff, 0xff, 0xff, 0xff,
   0xff, 0xff, 0xff, 0x3b, 0xFf, 0xff, 0xff, 0xff, 0xff,
   0xff, 0xff, 0xfe, 0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff,
   0xff, 0xff, 0xff, 0x3b, 0x00, 0x00, 0x00, 0x01,
   0x00, 0x00, 0x00, 0x00, 0x3a, 0xff, 0xff, 0xff,
   0xff, 0x3a, 0xff, 0xff, 0xff, 0xfe, 0x3a, 0xff,
   0xff, 0xff, 0xfd, 0x3a, 0x7f, 0xff, 0xff, 0xff,
   0x3a, 0x7f, 0xff, 0xff, 0xfe, 0x3a, 0x00, 0x01,
   0x00, 0x01, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x39,
   0xff, 0xff, 0x39, 0xff, 0xfe, 0x39, 0xff, 0xfd,
   0x39, 0x01, 0x00, 0x38, 0xff, 0x38, 0xfe, 0x38,
   0xfd, 0x38, 0x18, 0x37, 0x36, 0x20, 0x00, 0x00,
   0x01, 0x16, 0x17, 0x18, 0x18, 0x18, 0x19, 0x18,
   0x1a, 0x18, 0xfe, 0x18, 0xff, 0x19, 0x01, 0x00,
   0x19, 0x01, 0x01, 0x19, 0xff, 0xfe, 0x19, 0xff,
   0xff, 0x1a, 0x00, 0x01, 0x00, 0x00, 0x1a, 0x00,
   0x01, 0x00, 0x01, 0x1a, 0x00, 0x01, 0x00, 0x02,
   0x1a, 0x7f, 0xff, 0xff, 0xff, 0x1a, 0x7f, 0xff,
   0xff, 0xff, 0x1a, 0x80, 0x00, 0x00, 0x00, 0x1a,
   0x80, 0x00, 0x00, 0x01, 0x1a, 0xff, 0xff, 0xff,
   0xfe, 0x1a, 0xff, 0xff, 0xff, 0xff, 0x1b, 0x00,
   0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x1b,
   0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
   0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
   0xff, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
   0xff, 0xff};


// return CBOR error or -1 if type of value doesn't match

static int32_t IntegerValuesParseTestInternal(QCBORDecodeContext *pDCtx)
{
   QCBORItem  Item;
   QCBORError nCBORError;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_ARRAY)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_65BIT_NEG_INT ||
      Item.val.uint64 != 0xffffffffffffffffULL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_65BIT_NEG_INT ||
      Item.val.uint64 != 0xfffffffffffffffeULL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -9223372036854775807LL - 1)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -4294967297LL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -4294967296LL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -4294967295LL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -4294967294LL)
      return -1;


   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -2147483648LL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -2147483647LL)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -65538)
      return  -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -65537)
      return  -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -65536)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -65535)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -65534)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -257)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -256)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -255)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -254)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -25)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -24)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -23)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != -1)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 0)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 0)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 1)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 22)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 23)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 24)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 25)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 26)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 254)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 255)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 256)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 257)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 65534)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 65535)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 65536)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 65537)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 65538)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 2147483647LL)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 2147483647LL)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 2147483648LL)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 2147483649LL)
      return  -1;

   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 4294967294LL)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 4294967295LL)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 4294967296LL)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 4294967297LL)
      return  -1;



   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 9223372036854775807LL)
      return  -1;


   if((   nCBORError = QCBORDecode_GetNext(pDCtx, &Item)))
      return (int32_t)nCBORError;
   if(Item.uDataType != QCBOR_TYPE_UINT64 ||
      Item.val.uint64 != 18446744073709551615ULL)
      return  -1;


   if(QCBORDecode_Finish(pDCtx) != QCBOR_SUCCESS) {
      return -1;
   }

   return 0;
}



/*
   Tests the decoding of lots of different integers sizes
   and values.
 */
int32_t IntegerValuesParseTest(void)
{
   int nReturn;
   QCBORDecodeContext DCtx;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedEncodedInts),
                    QCBOR_DECODE_MODE_NORMAL);

   // The really big test of all successes
   nReturn = IntegerValuesParseTestInternal(&DCtx);
   if(nReturn) {
      return nReturn;
   }

   return(nReturn);
}


/*
   Creates a simple CBOR array and returns it in *pEncoded. The array is
   malloced and needs to be freed. This is used by several tests.

   Two of the inputs can be set. Two other items in the array are fixed.

 */

static uint8_t spSimpleArrayBuffer[50];

static int32_t CreateSimpleArray(int nInt1, int nInt2, uint8_t **pEncoded, size_t *pEncodedLen)
{
   QCBOREncodeContext ECtx;
   int nReturn = -1;

   *pEncoded = NULL;
   *pEncodedLen = INT32_MAX;

   // loop runs CBOR encoding twice. First with no buffer to
   // calculate the length so buffer can be allocated correctly,
   // and last with the buffer to do the actual encoding
   do {
      QCBOREncode_Init(&ECtx, (UsefulBuf){*pEncoded, *pEncodedLen});
      QCBOREncode_OpenArray(&ECtx);
      QCBOREncode_AddInt64(&ECtx, nInt1);
      QCBOREncode_AddInt64(&ECtx, nInt2);
      QCBOREncode_AddBytes(&ECtx, ((UsefulBufC) {"galactic", 8}));
      QCBOREncode_AddBytes(&ECtx, ((UsefulBufC) {"haven token", 11}));
      QCBOREncode_CloseArray(&ECtx);

      if(QCBOREncode_FinishGetSize(&ECtx, pEncodedLen))
         goto Done;

      if(*pEncoded != NULL) {
         nReturn = 0;
         goto Done;
      }

      // Use static buffer to avoid dependency on malloc()
      if(*pEncodedLen > sizeof(spSimpleArrayBuffer)) {
         goto Done;
      }
      *pEncoded = spSimpleArrayBuffer;

   } while(1);

Done:
   return nReturn;
}


/*
 Some basic CBOR with map and array used in a lot of tests.
 The map labels are all strings

   {
      "first integer": 42,
      "an array of two strings": [
         "string1", "string2"
      ],
      "map in a map": {
         "bytes 1": h'78787878',
         "bytes 2": h'79797979',
         "another int": 98,
         "text 2": "lies, damn lies and statistics"
      }
   }
 */
static const uint8_t pValidMapEncoded[] = {
   0xa3, 0x6d, 0x66, 0x69, 0x72, 0x73, 0x74, 0x20,
   0x69, 0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x18,
   0x2a, 0x77, 0x61, 0x6e, 0x20, 0x61, 0x72, 0x72,
   0x61, 0x79, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x77,
   0x6f, 0x20, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x73, 0x82, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e,
   0x67, 0x31, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e,
   0x67, 0x32, 0x6c, 0x6d, 0x61, 0x70, 0x20, 0x69,
   0x6e, 0x20, 0x61, 0x20, 0x6d, 0x61, 0x70, 0xa4,
   0x67, 0x62, 0x79, 0x74, 0x65, 0x73, 0x20, 0x31,
   0x44, 0x78, 0x78, 0x78, 0x78, 0x67, 0x62, 0x79,
   0x74, 0x65, 0x73, 0x20, 0x32, 0x44, 0x79, 0x79,
   0x79, 0x79, 0x6b, 0x61, 0x6e, 0x6f, 0x74, 0x68,
   0x65, 0x72, 0x20, 0x69, 0x6e, 0x74, 0x18, 0x62,
   0x66, 0x74, 0x65, 0x78, 0x74, 0x20, 0x32, 0x78,
   0x1e, 0x6c, 0x69, 0x65, 0x73, 0x2c, 0x20, 0x64,
   0x61, 0x6d, 0x6e, 0x20, 0x6c, 0x69, 0x65, 0x73,
   0x20, 0x61, 0x6e, 0x64, 0x20, 0x73, 0x74, 0x61,
   0x74, 0x69, 0x73, 0x74, 0x69, 0x63, 0x73 };


#if !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS) && !defined(QCBOR_DISABLE_NON_INTEGER_LABELS)
// Same as above, but with indefinite lengths.
static const uint8_t pValidMapIndefEncoded[] = {
   0xbf, 0x6d, 0x66, 0x69, 0x72, 0x73, 0x74, 0x20,
   0x69, 0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x18,
   0x2a, 0x77, 0x61, 0x6e, 0x20, 0x61, 0x72, 0x72,
   0x61, 0x79, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x77,
   0x6f, 0x20, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x73, 0x9f, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e,
   0x67, 0x31, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e,
   0x67, 0x32, 0xff, 0x6c, 0x6d, 0x61, 0x70, 0x20,
   0x69, 0x6e, 0x20, 0x61, 0x20, 0x6d, 0x61, 0x70,
   0xbf, 0x67, 0x62, 0x79, 0x74, 0x65, 0x73, 0x20,
   0x31, 0x44, 0x78, 0x78, 0x78, 0x78, 0x67, 0x62,
   0x79, 0x74, 0x65, 0x73, 0x20, 0x32, 0x44, 0x79,
   0x79, 0x79, 0x79, 0x6b, 0x61, 0x6e, 0x6f, 0x74,
   0x68, 0x65, 0x72, 0x20, 0x69, 0x6e, 0x74, 0x18,
   0x62, 0x66, 0x74, 0x65, 0x78, 0x74, 0x20, 0x32,
   0x78, 0x1e, 0x6c, 0x69, 0x65, 0x73, 0x2c, 0x20,
   0x64, 0x61, 0x6d, 0x6e, 0x20, 0x6c, 0x69, 0x65,
   0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x73, 0x74,
   0x61, 0x74, 0x69, 0x73, 0x74, 0x69, 0x63, 0x73,
   0xff, 0xff};
#endif /* !QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS && ! QCBOR_DISABLE_NON_INTEGER_LABELS */


static int32_t ParseOrderedArray(const uint8_t *pEncoded,
                                 size_t nLen,
                                 int64_t *pInt1,
                                 int64_t *pInt2,
                                 const uint8_t **pBuf3,
                                 size_t *pBuf3Len,
                                 const uint8_t **pBuf4,
                                 size_t *pBuf4Len)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   int                nReturn = -1; // assume error until success

   QCBORDecode_Init(&DCtx,
                    (UsefulBufC){pEncoded, nLen},
                    QCBOR_DECODE_MODE_NORMAL);

   // Make sure the first thing is a map
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY) {
      goto Done;
   }

   // First integer
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_INT64) {
      goto Done;
   }
   *pInt1 = Item.val.int64;

   // Second integer
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_INT64) {
      goto Done;
   }
   *pInt2 = Item.val.int64;

   // First string
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING) {
      goto Done;
   }
   *pBuf3 = Item.val.string.ptr;
   *pBuf3Len = Item.val.string.len;

   // Second string
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING) {
      goto Done;
   }
   *pBuf4 = Item.val.string.ptr;
   *pBuf4Len = Item.val.string.len;

   nReturn = 0;

Done:
   return(nReturn);
}




int32_t SimpleArrayTest(void)
{
   uint8_t *pEncoded;
   size_t  nEncodedLen;

   int64_t i1=0, i2=0;
   size_t i3=0, i4=0;
   const uint8_t *s3= (uint8_t *)"";
   const uint8_t *s4= (uint8_t *)"";


   if(CreateSimpleArray(23, 6000, &pEncoded, &nEncodedLen) < 0) {
      return(-1);
   }

   ParseOrderedArray(pEncoded, nEncodedLen, &i1, &i2, &s3, &i3, &s4, &i4);

   if(i1 != 23 ||
      i2 != 6000 ||
      i3 != 8 ||
      i4 != 11 ||
      memcmp("galactic", s3, 8) !=0 ||
      memcmp("haven token", s4, 11) !=0) {
      return(-1);
   }

   return(0);
}


/*
 [
    0,
    [],
    [
       [],
       [
          0
       ],
       {},
       {
          1: {},
          2: {},
          3: []
       }
    ]
 ]
 */
static uint8_t sEmpties[] = {
   0x83, 0x00, 0x80, 0x84, 0x80, 0x81, 0x00, 0xa0,
   0xa3, 0x01, 0xa0, 0x02, 0xa0, 0x03, 0x80};

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
/* Same as above, but with indefinte lengths */
static const uint8_t sEmptiesIndef[] = {
0x9F,
   0x00,
   0x9F,
      0xFF,
   0x9F,
      0x9F,
         0xFF,
      0x9F,
         0x00,
         0xFF,
      0xBF,
         0xFF,
      0xBF,
         0x01,
         0xBF,
            0xFF,
         0x02,
         0xBF,
            0xFF,
         0x03,
         0x9F,
            0xFF,
         0xFF,
      0xFF,
   0xFF};
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */


static int32_t CheckEmpties(UsefulBufC input, bool bCheckCounts)
{
   QCBORDecodeContext DCtx;
   QCBORItem Item;

   QCBORDecode_Init(&DCtx,
                    input,
                    QCBOR_DECODE_MODE_NORMAL);

   // Array with 3 items
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.uNestingLevel != 0 ||
      Item.uNextNestLevel != 1 ||
      (bCheckCounts && Item.val.uCount != 3)) {
      return -1;
   }

   // An integer 0
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.uNestingLevel != 1 ||
      Item.uNextNestLevel != 1 ||
      Item.val.uint64 != 0) {
      return -2;
   }

   // An empty array
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.uNestingLevel != 1 ||
      Item.uNextNestLevel != 1 ||
      (bCheckCounts && Item.val.uCount != 0)) {
      return -3;
   }

   // An array with 4 items
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.uNestingLevel != 1 ||
      Item.uNextNestLevel != 2 ||
      (bCheckCounts && Item.val.uCount != 4)) {
      return -4;
   }

   // An empty array
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.uNestingLevel != 2 ||
      Item.uNextNestLevel != 2 ||
      (bCheckCounts && Item.val.uCount != 0)) {
      return -5;
   }

   // An array with 1 item
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.uNestingLevel != 2 ||
      Item.uNextNestLevel != 3 ||
      (bCheckCounts && Item.val.uCount != 1)) {
      return -6;
   }

   // An integer 0
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.uNestingLevel != 3 ||
      Item.uNextNestLevel != 2 ||
      Item.val.uint64 != 0) {
      return -7;
   }

   // An empty map
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.uNestingLevel != 2 ||
      Item.uNextNestLevel != 2 ||
      (bCheckCounts && Item.val.uCount != 0)) {
      return -8;
   }

   // A map with 3 items
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.uNestingLevel != 2 ||
      Item.uNextNestLevel != 3 ||
      (bCheckCounts && Item.val.uCount != 3)) {
      return -9;
   }

   // An empty map
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.uNestingLevel != 3 ||
      Item.uNextNestLevel != 3 ||
      (bCheckCounts && Item.val.uCount != 0)) {
      return -10;
   }

   // An empty map
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.uNestingLevel != 3 ||
      Item.uNextNestLevel != 3 ||
      (bCheckCounts && Item.val.uCount != 0)) {
      return -11;
   }

   // An empty array
   if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.uNestingLevel != 3 ||
      Item.uNextNestLevel != 0 ||
      (bCheckCounts && Item.val.uCount != 0)) {
      return -12;
   }

   if(QCBORDecode_Finish(&DCtx) != QCBOR_SUCCESS) {
      return -13;
   }
   return 0;
}


int32_t EmptyMapsAndArraysTest(void)
{
   int nResult;
   nResult = CheckEmpties(UsefulBuf_FROM_BYTE_ARRAY_LITERAL(sEmpties),
                     true);
   if(nResult) {
      return nResult;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   nResult = CheckEmpties(UsefulBuf_FROM_BYTE_ARRAY_LITERAL(sEmptiesIndef),
                     false);

   if(nResult) {
      return nResult -100;
   }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   return 0;
}


static const uint8_t sEmptyMap[] = {
                              0xA1,     //# map(1)
                              0x02,     //# unsigned(2)
                              0xA0,     //# map(0)
};

int32_t ParseEmptyMapInMapTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem Item;
   int nReturn = 0;
   QCBORError uErr;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(sEmptyMap),
                    QCBOR_DECODE_MODE_NORMAL);

   /* now open the first Map */
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
    if(uErr != QCBOR_SUCCESS ||
       Item.uDataType != QCBOR_TYPE_MAP) {
      nReturn = -3;
      goto done;
    }

   if(QCBORDecode_GetNext(&DCtx, &Item) != 0) {
     nReturn = -1;
     goto done;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP ||
      Item.uNestingLevel != 1 ||
      Item.label.int64 != 2) {
     nReturn = -2;
     goto done;
   }

 done:
   return(nReturn);
}


/* [[[[[[[]]]]]]] */
static const uint8_t spDeepArrays[] = {
   0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x80};

int32_t ParseDeepArrayTest(void)
{
   QCBORDecodeContext  DCtx;
   QCBORItem           Item;
   int                 nReturn;
   int                 i;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDeepArrays),
                    QCBOR_DECODE_MODE_NORMAL);

   nReturn = 0;
   for(i = 0; i < 7; i++) {
      if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
         Item.uDataType != QCBOR_TYPE_ARRAY ||
         Item.uNestingLevel != i) {
         nReturn = -1;
         break;
      }
   }

   return nReturn;
}


int32_t ParseTooDeepArrayTest(void)
{
   QCBORDecodeContext DCtx;
   int                nReturn;
   size_t             i;
   QCBORItem          Item;
   UsefulBufC         TooDeepArrays;

   /* Make some encoded CBOR nested 259 levels deep */
   for(i = 0; i < QCBOR_MAX_MAX_ARRAY_NESTING + 4; i++) {
      spBigBuf[i] = 0x81; /* encoded CBOR for an array of one */
   }
   spBigBuf[i] = 0x80; /* encoded CBOR for array of zero */

   TooDeepArrays.ptr = spBigBuf;
   TooDeepArrays.len = i;

   QCBORDecode_Init(&DCtx, TooDeepArrays, QCBOR_DECODE_MODE_NORMAL);

   nReturn = 0;
   for(i = 0; i < QCBOR_MAX_ARRAY_NESTING; i++) {

      if(QCBORDecode_GetNext(&DCtx, &Item) != 0 ||
         Item.uDataType != QCBOR_TYPE_ARRAY ||
         Item.uNestingLevel != i) {
         nReturn = -1;
         break;
      }
   }

   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_DECODE_NESTING_TOO_DEEP)
      nReturn = -1;

   return nReturn;
}


int32_t ShortBufferParseTest(void)
{
   int nResult = 0;

   for(size_t nNum = sizeof(spExpectedEncodedInts)-1; nNum; nNum--) {
      QCBORDecodeContext DCtx;

      QCBORDecode_Init(&DCtx,
                       (UsefulBufC){spExpectedEncodedInts, nNum},
                       QCBOR_DECODE_MODE_NORMAL);

      const int nErr = IntegerValuesParseTestInternal(&DCtx);

      if(nErr != QCBOR_ERR_HIT_END && nErr != QCBOR_ERR_NO_MORE_ITEMS) {
         nResult = -1;
         goto Done;
      }
   }
Done:
   return nResult;
}



int32_t ShortBufferParseTest2(void)
{
   uint8_t *pEncoded;
   int      nReturn;
   size_t   nEncodedLen;

   int64_t i1, i2;
   size_t i3, i4;
   const uint8_t *s3, *s4;

   nReturn = 0;

   if(CreateSimpleArray(23, 6000, &pEncoded, &nEncodedLen) < 0) {
      return(-1);
   }

   for(nEncodedLen--; nEncodedLen; nEncodedLen--) {
      int nResult = ParseOrderedArray(pEncoded, (uint32_t)nEncodedLen, &i1,
                                      &i2, &s3, &i3, &s4, &i4);
      if(nResult == 0) {
         nReturn = -1;
      }
   }

   return(nReturn);
}


/* This test requires indef strings, HW float and preferred float,... */
#if !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS) && \
    !defined(QCBOR_DISABLE_FLOAT_HW_USE) && \
    !defined(QCBOR_DISABLE_PREFERRED_FLOAT) && \
    !defined(QCBOR_DISABLE_TAGS) && \
    !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS)

static const uint8_t pPerverseLabels[] = {
   0xae,

   0xf5, 0x61, 0x61,

   0xf6, 0x61, 0x62,

   0xf8, 0xff, 0x61, 0x63,

   0xf9, 0x7e, 0x00, 0x61, 0x64,

   0xfa, 0x7f, 0x7f, 0xff, 0xff, 0x61, 0x65,

   0xfb, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x66,

   0xa1, 0x19, 0x03, 0xe8, 0x10, 0x61, 0x67,

   0x81, 0x81, 0x81, 0x80, 0x61, 0x68,

   0xc1, 0x09, 0x61, 0x69,

   0x82, 0x05, 0xa2, 0x01, 0x02, 0x03, 0x04, 0x61, 0x6a,

   0xbf, 0xff, 0x61, 0x6b,

   0x9f, 0x11, 0x12, 0x13, 0xff, 0x61, 0x6c,

   0x7f, 0x62, 0x41, 0x42, 0x62, 0x43, 0x44, 0xff, 0x61, 0x6d,

   0xd9, 0x01, 0x02, 0xbf, 0x7f, 0x61, 0x4a, 0x61, 0x4b, 0xff, 0x00, 0xf4, 0xd7, 0x80 ,0xff, 0x61, 0x6e
};
#endif


#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS


static int
ParseValidMap(QCBORDecodeContext *pDCtx)
{
   QCBORItem Item;
   QCBORError nCBORError;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP ||
      Item.val.uCount != 3)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }

   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 42 ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "first integer")) {
      return -1;
   }

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 2)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string1")) {
      return -1;
   }

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string2")) {
      return -1;
   }

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "map in a map") ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.val.uCount != 4) {
      return -1;
   }

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("bytes 1"))||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "xxxx")) {
      return -1;
   }

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "bytes 2") ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "yyyy")) {
      return -1;
   }

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "another int") ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 98)
      return -1;

   if((nCBORError = QCBORDecode_GetNext(pDCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("text 2"))||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "lies, damn lies and statistics")) {
      return -1;
   }

   return 0;
}

/*
 Decode and thoroughly check a moderately complex
 set of maps. Can be run in QCBOR_DECODE_MODE_NORMAL or in
 QCBOR_DECODE_MODE_MAP_STRINGS_ONLY.
 */
static int32_t ParseMapTest1(QCBORDecodeMode nMode)
{
   QCBORDecodeContext DCtx;

   QCBORDecode_Init(&DCtx,
                    (UsefulBufC){pValidMapEncoded, sizeof(pValidMapEncoded)},
                    nMode);

   return ParseValidMap(&DCtx);
}
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

/* This test requires indef strings, HW float and preferred float,... */
#if !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS) && \
    !defined(QCBOR_DISABLE_FLOAT_HW_USE) && \
    !defined(QCBOR_DISABLE_PREFERRED_FLOAT) && \
    !defined(QCBOR_DISABLE_TAGS) && \
    !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS)

/* Utility to decode a one byte string and match to letter. */
static QCBORError
CheckOneLetterString(QCBORDecodeContext *pDecode, uint8_t letter)
{
   UsefulBufC Text;
   QCBORError uErr;

   QCBORDecode_GetTextString(pDecode, &Text);
   uErr = QCBORDecode_GetError(pDecode);
   if(uErr) {
      return uErr;
   }

   if(Text.len != 1) {
      return QCBOR_ERR_FIRST_USER_DEFINED;
   }

   if(*(const uint8_t *)Text.ptr != letter) {
      return QCBOR_ERR_FIRST_USER_DEFINED;
   }

   return QCBOR_SUCCESS;
}
#endif


/*
 Decode and thoroughly check a moderately complex
 set of maps in the QCBOR_DECODE_MODE_MAP_AS_ARRAY mode.
 */
int32_t ParseMapAsArrayTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uErr;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    QCBOR_DECODE_MODE_MAP_AS_ARRAY);

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return MakeTestResultCode(1, 1, uErr);
   }
   if(Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY ||
      Item.val.uCount != 6) {
      return -1;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      Item.uLabelType != QCBOR_TYPE_NONE ||
      UsefulBufCompareToSZ(Item.val.string, "first integer")) {
      return -2;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 42 ||
      Item.uDataAlloc ||
      Item.uLabelAlloc) {
      return -3;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "an array of two strings") ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING) {
      return -4;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 2) {
      return -5;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.val.string.len != 7 ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBuf_Compare(Item.val.string, UsefulBuf_FromSZ("string1"))) {
      return -6;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBuf_Compare(Item.val.string, UsefulBuf_FromSZ("string2"))) {
      return -7;
   }


   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "map in a map")) {
      return -8;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY ||
      Item.val.uCount != 8) {
      return -9;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      UsefulBufCompareToSZ(Item.val.string, "bytes 1") ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc) {
      return -10;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "xxxx")) {
      return -11;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      UsefulBufCompareToSZ(Item.val.string, "bytes 2") ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc) {
      return -12;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "yyyy")) {
      return -13;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "another int") ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING) {
      return -14;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 98) {
      return -15;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      UsefulBufCompareToSZ(Item.val.string, "text 2") ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc) {
      return -16;
   }

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uErr;
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "lies, damn lies and statistics")) {
      return -17;
   }


   /*
    Test with map that nearly QCBOR_MAX_ITEMS_IN_ARRAY items in a
    map that when interpreted as an array will be too many. Test
    data just has the start of the map, not all the items in the map.
    */
   static const uint8_t pTooLargeMap[] = {0xb9, 0xff, 0xfd};

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pTooLargeMap),
                    QCBOR_DECODE_MODE_MAP_AS_ARRAY);

   if((QCBOR_ERR_ARRAY_DECODE_TOO_LONG != QCBORDecode_GetNext(&DCtx, &Item))) {
      return -50;
   }

   /* This test requires indef strings, HW float and preferred float,... */
#if !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS) && \
    !defined(QCBOR_DISABLE_FLOAT_HW_USE) && \
    !defined(QCBOR_DISABLE_PREFERRED_FLOAT) && \
    !defined(QCBOR_DISABLE_TAGS) && \
    !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS)

   UsefulBufC         Encoded;

   /* Big decode of a map with a wide variety or labels */
   // TODO: test  pPerverseLabels with v2 behavior
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pPerverseLabels),
                    QCBOR_DECODE_MODE_MAP_AS_ARRAY);
   QCBORDecode_CompatibilityV1(&DCtx);
   UsefulBuf_MAKE_STACK_UB(Pool, 100);
   QCBORDecode_SetMemPool(&DCtx, Pool, 0);

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 1, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY) {
      return MakeTestResultCode(10, 2, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 3, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TRUE) {
      return MakeTestResultCode(10, 4, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 5, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'a') {
      return MakeTestResultCode(10, 6, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 7, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_NULL) {
      return MakeTestResultCode(10, 8, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 9, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'b') {
      return MakeTestResultCode(10, 10, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 11, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_UKNOWN_SIMPLE ||
      Item.val.int64 != 255) {
      return MakeTestResultCode(10, 12, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 13, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'c') {
      return MakeTestResultCode(10, 14, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 15, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_DOUBLE ||
      !isnan(Item.val.dfnum)) {
      return MakeTestResultCode(10, 16, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 17, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'd') {
      return MakeTestResultCode(10, 18, 0);
   }


   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 19, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_DOUBLE ||
      Item.val.dfnum != 3.4028234663852886E+38) {
      return MakeTestResultCode(10, 20, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 21, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'e') {
      return MakeTestResultCode(10, 22, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 23, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_DOUBLE ||
      Item.val.dfnum != -INFINITY) {
      return MakeTestResultCode(10, 24, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 25, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'f') {
      return MakeTestResultCode(10, 26, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 26, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY ||
      Item.val.uCount != 2) {
      return MakeTestResultCode(10, 27, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 28, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 1000) {
      return MakeTestResultCode(10, 29, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 30, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 16) {
      return MakeTestResultCode(10, 31, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 32, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'g') {
      return MakeTestResultCode(10, 33, 0);
   }

   for(int i = 0 ; i < 4; i++) {
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr) {
         return MakeTestResultCode(10, 34, uErr);
      }
      if(Item.uLabelType != QCBOR_TYPE_NONE ||
         Item.uDataType != QCBOR_TYPE_ARRAY)  {
         return MakeTestResultCode(10, 35, 0);
      }
      if(i != 3) {
         if(Item.val.uCount != 1) {
            return MakeTestResultCode(10, 35, 0);
         }
      }
   }
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 36, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'h') {
      return MakeTestResultCode(10, 37, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 38, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_DATE_EPOCH) {
      return MakeTestResultCode(10, 39, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 40, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'i') {
      return MakeTestResultCode(10, 41, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 42, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 2) {
      return MakeTestResultCode(10, 31, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 43, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_INT64) {
      return MakeTestResultCode(10, 31, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 44, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY ||
      Item.val.uCount != 4) {
      return MakeTestResultCode(10, 45, 0);
   }

   for(int i = 0 ; i < 4; i++) {
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr) {
         return MakeTestResultCode(10, 46, uErr);
      }
      if(Item.uLabelType != QCBOR_TYPE_NONE ||
         Item.uDataType != QCBOR_TYPE_INT64) {
         return MakeTestResultCode(10, 47, 0);
      }
   }
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 48, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'j') {
      return MakeTestResultCode(10, 49, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 50, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY ||
      Item.val.uCount != UINT16_MAX) {
      return MakeTestResultCode(10, 51, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 52, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'k') {
      return MakeTestResultCode(10, 53, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 54, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != UINT16_MAX) {
      return MakeTestResultCode(10, 55, 0);
   }

   for(int i = 0 ; i < 3; i++) {
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr) {
         return MakeTestResultCode(10, 56, uErr);
      }
      if(Item.uLabelType != QCBOR_TYPE_NONE ||
         Item.uDataType != QCBOR_TYPE_INT64) {
         return MakeTestResultCode(10, 57, 0);
      }
   }
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 58, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'l') {
      return MakeTestResultCode(10, 59, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 60, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.val.string.len != 4) {
      return MakeTestResultCode(10, 61, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 62, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'm') {
      return MakeTestResultCode(10, 63, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 64, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY ||
      Item.val.uCount != UINT16_MAX) {
      return MakeTestResultCode(10, 65, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 66, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.val.string.len != 2) {
      return MakeTestResultCode(10, 67, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 68, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 0) {
      return MakeTestResultCode(10, 69, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 70, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_FALSE) {
      return MakeTestResultCode(10, 71, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 72, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 0) {
      return MakeTestResultCode(10, 73, 0);
   }

   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr) {
      return MakeTestResultCode(10, 74, uErr);
   }
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      ((const char *)Item.val.string.ptr)[0] != 'n') {
      return MakeTestResultCode(10, 75, 0);
   }


   /* Big decode of a map with a wide variety or labels */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pPerverseLabels),
                    QCBOR_DECODE_MODE_MAP_AS_ARRAY);
   QCBORDecode_CompatibilityV1(&DCtx);
   QCBORDecode_SetMemPool(&DCtx, Pool, 0);

   QCBORDecode_EnterArray(&DCtx, &Item);
   bool b;
   QCBORDecode_GetBool(&DCtx, &b);

   uErr = CheckOneLetterString(&DCtx, 'a');
   if(uErr) {
      return MakeTestResultCode(11, 1, uErr);
   }

   QCBORDecode_GetNull(&DCtx);
   uErr = CheckOneLetterString(&DCtx, 'b');
   if(uErr) {
      return MakeTestResultCode(11, 2, uErr);
   }

   QCBORDecode_VGetNext(&DCtx,  &Item);
   uErr = CheckOneLetterString(&DCtx, 'c');
   if(uErr) {
      return MakeTestResultCode(11, 3, uErr);
   }

   double dNum;
   QCBORDecode_GetDouble(&DCtx, &dNum);
   if(!isnan(dNum)) {
      return MakeTestResultCode(11, 4, 0);
   }
   uErr = CheckOneLetterString(&DCtx, 'd');
   if(uErr) {
      return MakeTestResultCode(11, 5, uErr);
   }

   QCBORDecode_GetDouble(&DCtx, &dNum);
   if( dNum != 3.4028234663852886E+38 ) {
      return MakeTestResultCode(11, 6, 0);
   }
   uErr = CheckOneLetterString(&DCtx, 'e');
   if(uErr) {
      return MakeTestResultCode(11, 7, uErr);
   }

   QCBORDecode_GetDouble(&DCtx, &dNum);
   if(dNum != -INFINITY) {
      return MakeTestResultCode(11, 8, 0);
   }
   uErr = CheckOneLetterString(&DCtx, 'f');
   if(uErr) {
      return MakeTestResultCode(11, 9, uErr);
   }

   int64_t nInt;
   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_ExitArray(&DCtx);
   uErr = CheckOneLetterString(&DCtx, 'g');
   if(uErr) {
      return MakeTestResultCode(11, 10, uErr);
   }

   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);
   uErr = CheckOneLetterString(&DCtx, 'h');
   if(uErr) {
      return MakeTestResultCode(11, 11, uErr);
   }
   QCBORDecode_GetTEpochDate(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &nInt);
   uErr = CheckOneLetterString(&DCtx, 'i');
   if(uErr) {
      return MakeTestResultCode(11, 12, uErr);
   }

   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);
   uErr = CheckOneLetterString(&DCtx, 'j');
   if(uErr) {
      return MakeTestResultCode(11, 13, uErr);
   }

   QCBORDecode_GetArray(&DCtx, &Item, &Encoded);
   uErr = CheckOneLetterString(&DCtx, 'k');
   if(uErr) {
      return MakeTestResultCode(11, 14, uErr);
   }

   QCBORDecode_EnterArray(&DCtx, &Item);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_ExitArray(&DCtx);
   uErr = CheckOneLetterString(&DCtx, 'l');
   if(uErr) {
      return MakeTestResultCode(11, 15, uErr);
   }

   QCBORDecode_GetTextString(&DCtx, &Encoded);
   uErr = CheckOneLetterString(&DCtx, 'm');
   if(uErr) {
      return MakeTestResultCode(11, 16, uErr);
   }

   QCBORDecode_EnterArray(&DCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_MAP_AS_ARRAY) {
      return MakeTestResultCode(11, 18, 0);
   }
   if(Item.val.uCount != UINT16_MAX) {
      return MakeTestResultCode(11, 19, 0);
   }
   QCBORDecode_GetTextString(&DCtx, &Encoded);
   if(Encoded.len != 2) {
      return MakeTestResultCode(11, 20, 0);
   }   QCBORDecode_GetInt64(&DCtx, &nInt);
   QCBORDecode_GetBool(&DCtx, &b);
   if(b != false) {
      return MakeTestResultCode(11, 21, 0);
   }
   QCBORDecode_EnterArray(&DCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return MakeTestResultCode(11, 23, 0);
   }
   if(Item.val.uCount != 0) {
      return MakeTestResultCode(11, 24, 0);
   }
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);
   uErr = CheckOneLetterString(&DCtx, 'n');
   if(uErr) {
      return MakeTestResultCode(11, 25, uErr);
   }

   QCBORDecode_ExitArray(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr) {
      return MakeTestResultCode(11, 26, uErr);
   }
#endif /* QCBOR_DISABLE_... */

   return 0;
}



#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS

/*
 Fully or partially decode pValidMapEncoded. When
 partially decoding check for the right error code.
 How much partial decoding depends on nLevel.

 The partial decodes test error conditions of
 incomplete encoded input.

 This could be combined with the above test
 and made prettier and maybe a little more
 thorough.
 */
static int32_t ExtraBytesTest(int nLevel)
{
   QCBORDecodeContext DCtx;
   QCBORItem Item;
   QCBORError nCBORError;

   QCBORDecode_Init(&DCtx,
                    (UsefulBufC){pValidMapEncoded, sizeof(pValidMapEncoded)},
                    QCBOR_DECODE_MODE_NORMAL);

   if(nLevel < 1) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_EXTRA_BYTES) {
         return -1;
      } else {
         return 0;
      }
   }


   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP ||
      Item.val.uCount != 3)
      return -2;

   if(nLevel < 2) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -3;
      } else {
         return 0;
      }
   }


   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.uCount != 42 ||
      UsefulBufCompareToSZ(Item.label.string, "first integer")) {
      return -4;
   }

   if(nLevel < 3) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -5;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 2) {
      return -6;
   }


   if(nLevel < 4) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -7;
      } else {
         return 0;
      }
   }


   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.val.string, "string1")) {
      return -8;
   }

   if(nLevel < 5) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -9;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.val.string, "string2")) {
      return -10;
   }

   if(nLevel < 6) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -11;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "map in a map") ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.val.uCount != 4)
      return -12;

   if(nLevel < 7) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -13;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "bytes 1") ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      UsefulBufCompareToSZ(Item.val.string, "xxxx")) {
      return -14;
   }

   if(nLevel < 8) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -15;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "bytes 2") ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      UsefulBufCompareToSZ(Item.val.string, "yyyy")) {
      return -16;
   }

   if(nLevel < 9) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -17;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "another int") ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 98)
      return -18;

   if(nLevel < 10) {
      if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
         return -19;
      } else {
         return 0;
      }
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("text 2"))||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.val.string, "lies, damn lies and statistics")) {
      return -20;
   }

   if(QCBORDecode_Finish(&DCtx)) {
      return -21;
   }

   return 0;
}


/* These are just the item that open large maps and arrays, not
 * the items in the array. This is sufficient to test the
 * boundary condition. */
static const uint8_t spLargeArrayFake[] = {
   0x99, 0xff, 0xfe};

static const uint8_t spTooLargeArrayFake[] = {
   0x99, 0xff, 0xff};

static const uint8_t spLargeMapFake[] = {
   0xb9, 0x7f, 0xff};

static const uint8_t spTooLargeMapFake[] = {
   0xba, 0x00, 0x00, 0x80, 0x00};


int32_t ParseMapTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uErr;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spLargeArrayFake),
                    QCBOR_DECODE_MODE_NORMAL);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_SUCCESS || Item.val.uCount != QCBOR_MAX_ITEMS_IN_ARRAY) {
      return -100;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTooLargeArrayFake),
                    QCBOR_DECODE_MODE_NORMAL);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_ERR_ARRAY_DECODE_TOO_LONG) {
      return -101;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spLargeMapFake),
                    QCBOR_DECODE_MODE_NORMAL);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_SUCCESS || Item.val.uCount != QCBOR_MAX_ITEMS_IN_MAP) {
      return -110;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTooLargeMapFake),
                    QCBOR_DECODE_MODE_NORMAL);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_ERR_ARRAY_DECODE_TOO_LONG) {
      return -111;
   }


   // Parse a moderatly complex map structure very thoroughly
   int32_t nResult = ParseMapTest1(QCBOR_DECODE_MODE_NORMAL);
   if(nResult) {
      return nResult;
   }

   // Again, but in strings-only mode. It should succeed since the input
   // map has only string labels.
   nResult = ParseMapTest1(QCBOR_DECODE_MODE_MAP_STRINGS_ONLY);
   if(nResult) {
      return nResult;
   }

   // Again, but try to finish the decoding before the end of the
   // input at 10 different place and see that the right error code
   // is returned.
   for(int i = 0; i < 10; i++) {
      nResult = ExtraBytesTest(i);
      if(nResult) {
         break;
      }
   }

   return nResult;
}
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */


/* The simple-values including some not well formed */
static const uint8_t spSimpleValues[] = {
   0x8a, 0xf4, 0xf5, 0xf6, 0xf7, 0xff, 0xe0, 0xf3,
   0xf8, 0x00, 0xf8, 0x13, 0xf8, 0x1f, 0xf8, 0x20,
   0xf8, 0xff};

/* A map of good simple values, plus one well-formed integer */
static const uint8_t spGoodSimpleValues[] = {
   0xa9, 0x01, 0xf4, 0x02, 0xf5, 0x03, 0xf6, 0x04, 0xf7,
   0x05, 0xe0, 0x06, 0xf3, 0x07, 0xf8, 0x20, 0x61, 0x40,
   0xf8, 0xff, 0x0f, 0x0f};

int32_t SimpleValueDecodeTests(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uErr;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSimpleValues),
                    QCBOR_DECODE_MODE_NORMAL);


   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 10)
      return 1;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_FALSE)
      return 2;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_TRUE)
      return 3;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_NULL)
      return 4;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_UNDEF)
      return 5;

   // A break
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_BAD_BREAK)
      return 6;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_UKNOWN_SIMPLE || Item.val.uSimple != 0)
      return 7;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_UKNOWN_SIMPLE || Item.val.uSimple != 19)
      return 8;

   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_BAD_TYPE_7)
      return 9;

   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_BAD_TYPE_7)
      return 10;

   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_BAD_TYPE_7)
      return 11;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_UKNOWN_SIMPLE || Item.val.uSimple != 32)
      return 12;

   if((uErr = QCBORDecode_GetNext(&DCtx, &Item)))
      return (int32_t)uErr;
   if(Item.uDataType != QCBOR_TYPE_UKNOWN_SIMPLE || Item.val.uSimple != 255)
      return 13;


   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spGoodSimpleValues),
                    QCBOR_DECODE_MODE_NORMAL);

   uint8_t uSimple;

   QCBORDecode_EnterMap(&DCtx, &Item);
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != CBOR_SIMPLEV_FALSE) {
      return 20;
   }
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != CBOR_SIMPLEV_TRUE) {
      return 21;
   }
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != CBOR_SIMPLEV_NULL) {
      return 22;
   }
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != CBOR_SIMPLEV_UNDEF) {
      return 23;
   }
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != 0) {
      return 24;
   }
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != 19) {
      return 25;
   }
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != 32) {
      return 26;
   }
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != 255) {
      return 27;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   QCBORDecode_GetSimple(&DCtx, &uSimple);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 28;
   }

   QCBORDecode_Rewind(&DCtx);

   QCBORDecode_GetSimpleInMapN(&DCtx, 6, &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != 19) {
      return 30;
   }

   QCBORDecode_GetSimpleInMapSZ(&DCtx, "@", &uSimple);
   if(QCBORDecode_GetError(&DCtx) || uSimple != 255) {
      return 31;
   }

   QCBORDecode_GetSimpleInMapN(&DCtx, 99, &uSimple);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 32;
   }

   QCBORDecode_GetSimpleInMapSZ(&DCtx, "xx", &uSimple);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 33;
   }

   QCBORDecode_GetSimpleInMapN(&DCtx, 15, &uSimple);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 34;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   return 0;
}


int32_t NotWellFormedTests(void)
{
   // Loop over all the not-well-formed instance of CBOR
   // that are test vectors in not_well_formed_cbor.h
   const uint16_t nArraySize = C_ARRAY_COUNT(paNotWellFormedCBOR,
                                             struct someBinaryBytes);
   for(uint16_t nIterate = 0; nIterate < nArraySize; nIterate++) {
      const struct someBinaryBytes *pBytes = &paNotWellFormedCBOR[nIterate];
      const UsefulBufC Input = (UsefulBufC){pBytes->p, pBytes->n};

      // Set up decoder context. String allocator needed for indefinite
      // string test cases
      QCBORDecodeContext DCtx;
      QCBORDecode_Init(&DCtx, Input, QCBOR_DECODE_MODE_NORMAL);
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
      UsefulBuf_MAKE_STACK_UB(Pool, 100);
      QCBORDecode_SetMemPool(&DCtx, Pool, 0);
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */

      // Loop getting items until no more to get
      QCBORError uCBORError;
      do {
         QCBORItem Item;

         uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
      } while(uCBORError == QCBOR_SUCCESS);

      // Every test vector must fail with
      // a not-well-formed error. If not
      // this test fails.
      if(!QCBORDecode_IsNotWellFormedError(uCBORError) &&
         uCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
         /* Return index of failure and QCBOR error in the result */
         return (int32_t)(nIterate * 100 + uCBORError);
      }
   }
   return 0;
}


struct DecodeFailTestInput {
   const char     *szDescription; /* Description of the test */
   QCBORDecodeMode DecoderMode;   /* The QCBOR Decoder Mode for test */
   UsefulBufC      Input;         /* Chunk of CBOR that cases error */
   QCBORError      nError;        /* The expected error */
};


static int32_t
ProcessDecodeFailures(const struct DecodeFailTestInput *pFailInputs, const int nNumFails)
{
   int                nIndex;
   QCBORDecodeContext DCtx;
   QCBORError         uCBORError;
   QCBORItem          Item;

   for(nIndex = 0; nIndex < nNumFails; nIndex++) {
      const struct DecodeFailTestInput *pF = &pFailInputs[nIndex];

      QCBORDecode_Init(&DCtx, pF->Input, pF->DecoderMode);
      QCBORDecode_CompatibilityV1(&DCtx);

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
      /* Set up the decoding context including a memory pool so that
       * indefinite length items can be checked.
       */
      UsefulBuf_MAKE_STACK_UB(Pool, 100);

      uCBORError = QCBORDecode_SetMemPool(&DCtx, Pool, 0);
      if(uCBORError != QCBOR_SUCCESS) {
         return -1;
      }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */

      if(nIndex == 58) {
         uCBORError = 9; /* For setting break points */
      }

      if(strncmp("map without enough", pF->szDescription, 17) == 0) {
         uCBORError = 9; /* For setting break points */
      }

      /* Iterate until there is an error of some sort */
      do {
         /* Set to something non-zero, something other than QCBOR_TYPE_NONE */
         memset(&Item, 0x33, sizeof(Item));

         uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
      } while(uCBORError == QCBOR_SUCCESS);

      /* Must get the expected error or the test fails.
       * The data and label type must also be QCBOR_TYPE_NONE.
       */
      if(uCBORError != pF->nError ||
         Item.uDataType != QCBOR_TYPE_NONE ||
         Item.uLabelType != QCBOR_TYPE_NONE) {
         return (int32_t)(nIndex * 1000 + (int)uCBORError);
      }
   }

   return 0;
}


static const struct DecodeFailTestInput Failures[] = {
   /* Most of this is copied from not_well_formed.h. Here the error
    * code returned is also checked.
    */

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
   /*  Indefinite length strings must be closed off */
   { "An indefinite length byte string not closed off",
      QCBOR_DECODE_MODE_NORMAL,
      {"0x5f\x41\x00", 3},
      QCBOR_ERR_HIT_END
   },
   { "An indefinite length text string not closed off",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x7f\x61\x00", 3},
      QCBOR_ERR_HIT_END
   },

   /* All the chunks in an indefinite length string must be of the
    * type of indefinite length string
    */
   { "Indefinite length byte string with text string chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\x61\x00\xff", 4},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "Indefinite length text string with a byte string chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x7f\x41\x00\xff", 4},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "Indefinite length byte string with a positive integer chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\x00\xff", 3},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "Indefinite length byte string with an negative integer chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\x21\xff", 3},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "Indefinite length byte string with an array chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\x80\xff", 3},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "Indefinite length byte string with an map chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\xa0\xff", 3},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },

#ifndef QCBOR_DISABLE_TAGS
   { "Indefinite length byte string with tagged integer chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\xc0\x00\xff", 4},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
#else
   { "Indefinite length byte string with tagged integer chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\xc0\x00\xff", 4},
      QCBOR_ERR_TAGS_DISABLED
   },
#endif /* QCBOR_DISABLE_TAGS */

   { "Indefinite length byte string with an simple type chunk",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\xe0\xff", 3},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "???",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x5f\x5f\x41\x00\xff\xff", 6},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
   { "indefinite length text string with indefinite string inside",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x7f\x7f\x61\x00\xff\xff", 6},
      QCBOR_ERR_INDEFINITE_STRING_CHUNK
   },
#else /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */

#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */

   /* Definte length maps and arrays must be closed by having the right number of items */
   { "A definte length array that is supposed to have 1 item, but has none",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x81", 1},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "A definte length array that is supposed to have 2 items, but has only 1",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x82\x00", 2},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "A definte length array that is supposed to have 511 items, but has only 1",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9a\x01\xff\x00", 4},
      QCBOR_ERR_HIT_END
   },
   { "A definte length map that is supposed to have 1 item, but has none",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1", 1},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "A definte length map that is supposed to have s item, but has only 1",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa2\x01\x02", 3},
      QCBOR_ERR_NO_MORE_ITEMS
   },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   /* Indefinte length maps and arrays must be ended by a break */
   { "Indefinite length array with zero items and no break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f", 1},
      QCBOR_ERR_NO_MORE_ITEMS },

   { "Indefinite length array with two items and no break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9\x01\x02", 3},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Indefinite length map with zero items and no break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf", 1},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Indefinite length map with two items and no break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf\x01\x02\x01\x02", 5},
      QCBOR_ERR_NO_MORE_ITEMS
   },

   /* Nested maps and arrays must be closed off (some extra nested test vectors) */
   { "Unclosed indefinite array containing a closed definite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x80\x00", 3},
      QCBOR_ERR_NO_MORE_ITEMS
   },

   { "Definite length array containing an unclosed indefinite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x81\x9f", 2},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Unclosed indefinite map containing a closed definite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf\x01\x80\x00\xa0", 5},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Definite length map containing an unclosed indefinite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\x02\x9f", 3},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Deeply nested definite length arrays with deepest one unclosed",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x81\x81\x81\x81\x81\x81\x81", 7},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Deeply nested indefinite length arrays with deepest one unclosed",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x9f\x9f\x9f\x9f\xff\xff\xff\xff", 9},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Mixed nesting with indefinite unclosed",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x81\x9f\x81\x9f\x9f\xff\xff\xff", 9},
      QCBOR_ERR_NO_MORE_ITEMS },
   { "Mixed nesting with definite unclosed",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x82\x9f\x81\x9f\x9f\xff\xff\xff\xff", 10},
      QCBOR_ERR_BAD_BREAK
   },
   { "Unclosed indefinite length map in definite length maps",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\x01\xa2\x02\xbf\xff\x02\xbf", 8},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Unclosed definite length map in indefinite length maps",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf\x01\xbf\x02\xa1", 5},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Unclosed indefinite length array in definite length maps",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\x01\xa2\x02\x9f\xff\x02\x9f", 8},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Unclosed definite length array in indefinite length maps",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf\x01\xbf\x02\x81", 5},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Unclosed indefinite length map in definite length arrays",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x81\x82\xbf\xff\xbf", 5},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "Unclosed definite length map in indefinite length arrays",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x9f\xa1", 3},
      QCBOR_ERR_NO_MORE_ITEMS
   },

#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* The "argument" for the data item is incomplete */
   { "Positive integer missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x18", 1},
      QCBOR_ERR_HIT_END
   },
   { "Positive integer missing 2 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x19", 1},
      QCBOR_ERR_HIT_END
   },
   { "Positive integer missing 4 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x1a", 1},
      QCBOR_ERR_HIT_END
   },
   { "Positive integer missing 8 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x1b", 1},
      QCBOR_ERR_HIT_END
   },
   { "Positive integer missing 1 byte of 2 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x19\x01", 2},
      QCBOR_ERR_HIT_END
   },
   { "Positive integer missing 2 bytes of 4 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x1a\x01\x02", 3},
      QCBOR_ERR_HIT_END
   },
   { "Positive integer missing 1 bytes of 7 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x1b\x01\x02\x03\x04\x05\x06\x07", 8},
      QCBOR_ERR_HIT_END
   },
   { "Negative integer missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x38", 1},
      QCBOR_ERR_HIT_END
   },
   { "Binary string missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x58", 1},
      QCBOR_ERR_HIT_END
   },
   { "Text string missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x78", 1},
      QCBOR_ERR_HIT_END
   },
   { "Array missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x98", 1},
      QCBOR_ERR_HIT_END
   },
   { "Map missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xb8", 1},
      QCBOR_ERR_HIT_END
   },
   { "Tag missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xd8", 1},
      QCBOR_ERR_HIT_END
   },
   { "Simple missing 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8", 1},
      QCBOR_ERR_HIT_END
   },
   { "half-precision with 1 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf9\x00", 2},
      QCBOR_ERR_HIT_END
   },
   { "single-precision with 2 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\0xfa\x00\x00", 3},
      QCBOR_ERR_HIT_END
   },
   { "double-precision with 3 byte argument",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xfb\x00\x00\x00", 4},
      QCBOR_ERR_HIT_END
   },

#ifndef QCBOR_DISABLE_TAGS
   { "Tag with no content",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc0", 1},
      QCBOR_ERR_HIT_END
   },
#else /* QCBOR_DISABLE_TAGS */
   { "Tag with no content",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc0", 1},
      QCBOR_ERR_TAGS_DISABLED
   },
#endif /* QCBOR_DISABLE_TAGS */

   /* Breaks must not occur in definite length arrays and maps */
   { "Array of length 1 with sole member replaced by a break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x81\xff", 2},
      QCBOR_ERR_BAD_BREAK
   },
   { "Array of length 2 with 2nd member replaced by a break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x82\x00\xff", 3},
      QCBOR_ERR_BAD_BREAK
   },
   { "Map of length 1 with sole member label replaced by a break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\xff", 2},
      QCBOR_ERR_BAD_BREAK
   },

   /* Map of length 1 with sole member label replaced by break */
   { "Alternate representation that some decoders handle differently",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\xff\x00", 3},
      QCBOR_ERR_BAD_BREAK
   },
   { "Array of length 1 with 2nd member value replaced by a break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\x00\xff", 3},
      QCBOR_ERR_BAD_BREAK
   },
   { "Map of length 2 with 2nd entry label replaced by a break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa2\x00\x00\xff\x00", 5},
      QCBOR_ERR_BAD_BREAK
   },
   { "Map of length 2 with 2nd entry value replaced by a break",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa2\x00\x00\x01\xff", 5},
      QCBOR_ERR_BAD_BREAK
   },

   /* Breaks must not occur on their own out of an indefinite length data item */
   { "A bare break is not well formed",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xff", 1},
      QCBOR_ERR_BAD_BREAK
   },
   { "A bare break after a zero length definite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x80\xff", 2},
      QCBOR_ERR_BAD_BREAK
   },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   { "A bare break after a zero length indefinite length map",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\xff\xff", 3},
      QCBOR_ERR_BAD_BREAK
   },
   { "A break inside a definite length array inside an indefenite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x81\xff", 3},
      QCBOR_ERR_BAD_BREAK
   },
   { "Complicated mixed nesting with break outside indefinite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\x9f\x82\x9f\x81\x9f\x9f\xff\xff\xff\xff", 10},
      QCBOR_ERR_BAD_BREAK },
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Forbidden two byte encodings of simple types */
   { "Must use 0xe0 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x00", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe1 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x01", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe2 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x02", 2},
      QCBOR_ERR_BAD_TYPE_7
   },   { "Should use 0xe3 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x03", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe4 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x04", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe5 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x05", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe6 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x06", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe7 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x07", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe8 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x08", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xe9 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x09", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xea instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x0a", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xeb instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x0b", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xec instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x0c", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xed instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x0d", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xee instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x0e", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xef instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x0f", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf0 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x10", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf1 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x11", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf2 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x12", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf3 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x13", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf4 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x14", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf5 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x15", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xf6 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x16", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xef7 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x17", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Should use 0xef8 instead",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x18", 2},
      QCBOR_ERR_BAD_TYPE_7
   },
   { "Reserved",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xf8\x18", 2},
      QCBOR_ERR_BAD_TYPE_7
   },

   /* Maps must have an even number of data items (key & value) */
   { "Map with 1 item when it should have 2",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\x00", 2},
      QCBOR_ERR_HIT_END
   },
   { "Map with 3 item when it should have 4",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa2\x00\x00\x00", 2},
      QCBOR_ERR_HIT_END
   },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   { "Map with 1 item when it should have 2",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf\x00\xff", 3},
      QCBOR_ERR_BAD_BREAK
   },
   { "Map with 3 item when it should have 4",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xbf\x00\x00\x00\xff", 5},
      QCBOR_ERR_BAD_BREAK
   },
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Map labels must be integers or strings. These well-formed label
    * types are rejected by the default case of the label type switch
    * in QCBORDecode_Private_GetNextMapEntry(). */
   { "Map with a true label",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\xf5\x00", 3},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "Map with a null label",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\xf6\x00", 3},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "Map with an unassigned simple value label",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\xe0\x00", 3},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "Map with a 65-bit negative integer label",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\x3b\xff\xff\xff\xff\xff\xff\xff\xff\x00", 11},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "Map with a double-precision float label",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xa1\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00\x00", 11},
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_MAP_LABEL_TYPE)
   },


#ifndef QCBOR_DISABLE_TAGS
   /* In addition to not-well-formed, some invalid CBOR */
   { "Text-based date, with an integer",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc0\x00", 2},
      QCBOR_ERR_BAD_OPT_TAG
   },
   { "Epoch date, with an byte string",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc1\x41\x33", 3},
      QCBOR_ERR_BAD_OPT_TAG
   },
   { "tagged as both epoch and string dates",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc1\xc0\x00", 3},
      QCBOR_ERR_BAD_OPT_TAG
   },
   { "big num tagged an int, not a byte string",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc2\x00", 2},
      QCBOR_ERR_BAD_OPT_TAG
   },
#else /* QCBOR_DISABLE_TAGS */
   /* In addition to not-well-formed, some invalid CBOR */
   { "Text-based date, with an integer",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc0\x00", 2},
      QCBOR_ERR_TAGS_DISABLED
   },
   { "Epoch date, with an byte string",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc1\x41\x33", 3},
      QCBOR_ERR_TAGS_DISABLED
   },
   { "tagged as both epoch and string dates",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc1\xc0\x00", 3},
      QCBOR_ERR_TAGS_DISABLED
   },
   { "big num tagged an int, not a byte string",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc2\x00", 2},
      QCBOR_ERR_TAGS_DISABLED
   },
#endif /* QCBOR_DISABLE_TAGS */
};



int32_t
DecodeFailureTests(void)
{
   int32_t nResult;

   nResult = ProcessDecodeFailures(Failures ,C_ARRAY_COUNT(Failures, struct DecodeFailTestInput));
   if(nResult) {
      return nResult;
   }

   // Corrupt the UsefulInputBuf and see that
   // it reflected correctly for CBOR decoding
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uQCBORError;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSimpleValues),
                    QCBOR_DECODE_MODE_NORMAL);

   if((uQCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)uQCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY || Item.val.uCount != 10) {
      // This wasn't supposed to happen
      return -1;
   }

   DCtx.InBuf.magic = 0; // Reach in and corrupt the UsefulInputBuf

   uQCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uQCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
      // Did not get back the error expected
      return -2;
   }


   /*
    The max size of a string for QCBOR is SIZE_MAX - 4 so this
    tests here can be performed to see that the max length
    error check works correctly. See DecodeBytes(). If the max
    size was SIZE_MAX, it wouldn't be possible to test this.

    This test will automatocally adapt the all CPU sizes
    through the use of SIZE_MAX.
   */

   UsefulBuf_MAKE_STACK_UB(  HeadBuf, QCBOR_HEAD_BUFFER_SIZE);
   UsefulBufC             EncodedHead;

   // This makes a CBOR head with a text string that is very long
   // but doesn't fill in the bytes of the text string as that is
   // not needed to test this part of QCBOR.
   EncodedHead = QCBOREncode_EncodeHead(HeadBuf, CBOR_MAJOR_TYPE_TEXT_STRING, 0, SIZE_MAX);

   QCBORDecode_Init(&DCtx, EncodedHead, QCBOR_DECODE_MODE_NORMAL);

   if(QCBOR_ERR_STRING_TOO_LONG != QCBORDecode_GetNext(&DCtx, &Item)) {
      return -4;
   }

   return 0;
}


/* Try all 256 values of the byte at nLen including recursing for
 each of the values to try values at nLen+1 ... up to nLenMax
 */
static void ComprehensiveInputRecurser(uint8_t *pBuf, size_t nLen, size_t nLenMax)
{
   if(nLen >= nLenMax) {
      return;
   }

   for(int inputByte = 0; inputByte < 256; inputByte++) {
      // Set up the input
      pBuf[nLen] = (uint8_t)inputByte;
      const UsefulBufC Input = {pBuf, nLen+1};

      // Get ready to parse
      QCBORDecodeContext DCtx;
      QCBORDecode_Init(&DCtx, Input, QCBOR_DECODE_MODE_NORMAL);

      // Parse by getting the next item until an error occurs
      // Just about every possible decoder error can occur here
      // The goal of this test is not to check for the correct
      // error since that is not really possible. It is to
      // see that there is no crash on hostile input.
      while(1) {
         QCBORItem Item;
         QCBORError nCBORError = QCBORDecode_GetNext(&DCtx, &Item);
         if(nCBORError != QCBOR_SUCCESS) {
            break;
         }
      }

      ComprehensiveInputRecurser(pBuf, nLen+1, nLenMax);
   }
}


int32_t ComprehensiveInputTest(void)
{
   // Size 2 tests 64K inputs and runs quickly
   uint8_t pBuf[2];

   ComprehensiveInputRecurser(pBuf, 0, sizeof(pBuf));

   return 0;
}


int32_t BigComprehensiveInputTest(void)
{
   // size 3 tests 16 million inputs and runs OK
   // in seconds on fast machines. Size 4 takes
   // 10+ minutes and 5 half a day on fast
   // machines. This test is kept separate from
   // the others so as to no slow down the use
   // of them as a very frequent regression.
   uint8_t pBuf[3]; //

   ComprehensiveInputRecurser(pBuf, 0, sizeof(pBuf));

   return 0;
}


static const uint8_t spDateTestInput[] = {
   /* 1. The valid date string "1985-04-12" */
   0xc0, // tag for string date
   0x6a, '1','9','8','5','-','0','4','-','1','2', // Date string

   /* 2. An invalid date string due to wrong tag content type */
   0xc0, // tag for string date
   0x00, // Wrong type for a string date

   /* 3. A valid epoch date, 1400000000; Tue, 13 May 2014 16:53:20 GMT */
   0xc1, // tag for epoch date
   0x1a, 0x53, 0x72, 0x4E, 0x00, // Epoch date 1400000000; Tue, 13 May 2014 16:53:20 GMT

   /* 4. An invalid epoch date due to wrong tag content type */
   0xc1,
   0x62, 'h', 'i', // wrong type tagged

   /* 5. Valid epoch date tag as content for a two other nested tags */
   // CBOR_TAG_ENC_AS_B64
   0xcf, 0xd8, 0x16, 0xc1, // Epoch date with extra tags
   0x1a, 0x53, 0x72, 0x4E, 0x01,

   /* 6. Epoch date with value to large to fit into int64 */
   0xc1, // tag for epoch date
   0x1b, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, // Too large integer

   /* 7. Epoch date with single-precision value of 1.1. */
   0xc1, // tag for epoch date
   0xfa, 0x3f, 0x8c, 0xcc, 0xcd, // single with value 1.1

   /* 8. Epoch date with too-large single precision float */
   0xc1, // tag for epoch date
   0xfa, 0x7f, 0x7f, 0xff, 0xff, // 3.4028234663852886e+38 too large

   /* 9. Epoch date with slightly too-large double precision value */
   0xc1, // tag for epoch date
   0xfb, 0x43, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 9223372036854775808.000000 just barely too large
   //0xfa, 0x7f, 0x7f, 0xff, 0xff // 3.4028234663852886e+38 too large

   /* 10. Epoch date with largest supported double precision value */
   0xc1, // tag for epoch date
   0xfb, 0x43, 0xdf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // 9223372036854774784 largest supported

   /* 11. Epoch date with single-precision NaN */
   0xc1, // tag for epoch date
   0xfa, 0x7f, 0xc0, 0x00, 0x00, // Single-precision NaN

   /* 12. Epoch date with double precision plus infinity */
   0xc1,
   0xfb, 0x7f,  0xf0,  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // +infinity

   /* 13. Epoch date with half-precision negative infinity */
   0xc1, // tag for epoch date
   0xf9, 0xfc, 0x00, // -Infinity
};



// have to check float expected only to within an epsilon
#if ! defined(QCBOR_DISABLE_FLOAT_HW_USE) && QCBOR_MAX_TAGS_PER_ITEM > 2
static int CHECK_EXPECTED_DOUBLE(double val, double expected) {

   double diff = val - expected;

   diff = fabs(diff);

   return diff > 0.0000001;
}
#endif /* QCBOR_DISABLE_FLOAT_HW_USE */


/* Test date decoding using GetNext() */
int32_t DateParseTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uError;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDateTestInput),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);


   /* 1. The valid date string "1985-04-12" */
   if((uError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return -1;
   }
   if(Item.uDataType != QCBOR_TYPE_DATE_STRING ||
      UsefulBufCompareToSZ(Item.val.string, "1985-04-12")){
      return -2;
   }

   /* 2. An invalid date string due to wrong tag content type */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_ERR_BAD_OPT_TAG) {
      return -3;
   }

   /* 3. A valid epoch date, 1400000000; Tue, 13 May 2014 16:53:20 GMT */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS) {
      return -4;
   }
   if(uError == QCBOR_SUCCESS) {
      if(Item.uDataType != QCBOR_TYPE_DATE_EPOCH ||
         Item.val.epochDate.nSeconds != 1400000000LL
#ifndef USEFULBUF_DISABLE_ALL_FLOAT
         || Item.val.epochDate.fSecondsFraction != 0
#endif /* USEFULBUF_DISABLE_ALL_FLOAT */
        ) {
         return -5;
      }
   }

   /* 4. An invalid epoch date due to wrong tag content type */
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_BAD_OPT_TAG) {
      return -6;
   }

#if QCBOR_MAX_TAGS_PER_ITEM > 2
   /* 5. Valid epoch date tag as content for a two other nested tags */
   // Epoch date wrapped in an CBOR_TAG_ENC_AS_B64 and an unknown tag.
   // The date is decoded and the two tags are returned. This is to
   // make sure the wrapping of epoch date in another tag works OK.
   if((uError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return -7;
   }
   if(Item.uDataType != QCBOR_TYPE_DATE_EPOCH ||
      Item.val.epochDate.nSeconds != 1400000001LL
#ifndef USEFULBUF_DISABLE_ALL_FLOAT
      || Item.val.epochDate.fSecondsFraction != 0
#endif /* USEFULBUF_DISABLE_ALL_FLOAT */
      ) {
      return -8;
   }

   /* 6. Epoch date with value to large to fit into int64 */
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_DATE_OVERFLOW) {
      return -9;
   }

   /* 7. Epoch date with single-precision value of 1.1. */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)) {
      return -10;
   }
   if(uError == QCBOR_SUCCESS) {
      if(Item.uDataType != QCBOR_TYPE_DATE_EPOCH ||
         Item.val.epochDate.nSeconds != 1
#ifndef QCBOR_DISABLE_FLOAT_HW_USE
         || CHECK_EXPECTED_DOUBLE(Item.val.epochDate.fSecondsFraction, 0.1)
#endif /* USEFULBUF_DISABLE_ALL_FLOAT */
        ) {
         return -11;
      }
   }

   /* 8. Epoch date with too-large single-precision float */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return -12;
   }

   /* 9. Epoch date with slightly too-large double-precision value */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return -13;
   }

   /* 10. Epoch date with largest supported double-precision value */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)) {
      return -14;
   }
   if(uError == QCBOR_SUCCESS) {
      if(Item.uDataType != QCBOR_TYPE_DATE_EPOCH ||
         Item.val.epochDate.nSeconds != 9223372036854774784LL
#ifndef QCBOR_DISABLE_FLOAT_HW_USE
         || Item.val.epochDate.fSecondsFraction != 0.0
#endif /* QCBOR_DISABLE_FLOAT_HW_USE */
      ) {
         return -14;
      }
   }

   /* 11. Epoch date with single-precision NaN */
   if(QCBORDecode_GetNext(&DCtx, &Item) != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return -15;
   }

   /* 12. Epoch date with double-precision plus infinity */
   if(QCBORDecode_GetNext(&DCtx, &Item) != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return -16;
   }

   /* 13. Epoch date with half-precision negative infinity */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != FLOAT_ERR_CODE_NO_PREF_FLOAT_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return -17;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM > 2 */

   return 0;
}


/*
 Test cases covered here. Some items cover more than one of these.
   positive integer (zero counts as a positive integer)
   negative integer
   half-precision float
   single-precision float
   double-precision float

   float Overflow error
   Wrong type error for epoch
   Wrong type error for date string
   float disabled error
   half-precision disabled error
   -Infinity
   Slightly too large integer
   Slightly too far from zero

   Get epoch by int
   Get string by int
   Get epoch by string
   Get string by string
   Fail to get epoch by wrong int label
   Fail to get string by wrong string label
   Fail to get epoch by string because it is invalid
   Fail to get epoch by int because it is invalid

   Untagged values
 */
static const uint8_t spSpiffyDateTestInput[] = {
   0x87, // array of 7 items

   0xa6, // Open a map for tests involving untagged items with labels.

   // Untagged integer 0
   0x08,
   0x00,

   // Utagged date string with string label y
   0x61, 0x79,
   0x6a, '2','0','8','5','-','0','4','-','1','2', // Untagged date string

   // Untagged single-precision float with value 3.14 with string label x
   0x61, 0x78,
   0xFA, 0x40, 0x48, 0xF5, 0xC3,

   // Untagged half-precision float with value -2
   0x09,
   0xF9, 0xC0, 0x00,

   /* Untagged date-only date string */
   0x18, 0x63,
   0x6A, 0x31, 0x39, 0x38, 0x35, 0x2D, 0x30, 0x34, 0x2D, 0x31, 0x32, /* "1985-04-12" */

   /* Untagged days-count epoch date */
   0x11,
   0x19, 0x0F, 0x9A, /* 3994 */

   // End of map, back to array

   0xa7, // Open map of tagged items with labels

   0x00,
   0xc0, // tag for string date
   0x6a, '1','9','8','5','-','0','4','-','1','2', // Tagged date string


   0x01,
   0xda, 0x03, 0x03, 0x03, 0x03, // An additional tag
   0xc1, // tag for epoch date
   0x1a, 0x53, 0x72, 0x4E, 0x00, // Epoch date 1400000000; Tue, 13 May 2014 16:53:20 GMT

   0x05,
   0xc1,
   0xfb, 0xc3, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // -9223372036854775808 (INT64_MIN) largest negative


   0x07,
   0xc1, // tag for epoch date
   0xfb, 0x43, 0xdf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // 9223372036854774784 largest supported

   /* Tagged days-count epoch date */
   0x63, 0x53, 0x44, 0x45,
   0xD8, 0x64,  /* tag(100) */
   0x39, 0x29, 0xB3, /* -10676 */

   // Untagged -1000 with label z
   0x61, 0x7a,
   0xda, 0x01, 0x01, 0x01, 0x01, // An additional tag
   0x39, 0x03, 0xe7,

   /* Tagged date-only date string */
   0x63, 0x53, 0x44, 0x53,
   0xD9, 0x03, 0xEC,
   0x6A, 0x31, 0x39, 0x38, 0x35, 0x2D, 0x30, 0x34, 0x2D, 0x31, 0x32, /* "1985-04-12" */

   // End of map of tagged items

   0xc1,
   0xfb, 0xc3, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // -9223372036854777856, next double below INT64_MIN, too negative

   0xc1, // tag for epoch date
   0x1b, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, // Too-large integer

   0xc1, // tag for epoch date
   0xf9, 0xfc, 0x00, // Half-precision -Infinity

   // These two at the end because they are unrecoverable errors
   0xc1, // tag for epoch date
   0x80, // Erroneous empty array as content for date

   0xc0, // tag for string date
   0xa0 // Erroneous empty map as content for date
};

int32_t SpiffyDateDecodeTest(void)
{
   QCBORDecodeContext DC;
   QCBORError         uError;
   int64_t            nEpochDate3, nEpochDate5,
                      nEpochDate4, nEpochDate6,
                      nEpochDays2;
   UsefulBufC         StringDate1, StringDate2, StringDays2;

   // TODO: test spSpiffyDateTestInput in v2 mode
   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSpiffyDateTestInput),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DC);


   /* Items are in an array or map to test look up by label and other
    * that might not occur in isolated items. But it does make the
    * test a bit messy. */
   QCBORDecode_EnterArray(&DC, NULL);

   QCBORDecode_EnterMap(&DC, NULL);

   // A single-precision date
   QCBORDecode_GetTEpochDateInMapSZ(&DC, "x", QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
                                   &nEpochDate5);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)) {
      return 104;
   }
   if(uError == QCBOR_SUCCESS) {
      if(nEpochDate5 != 3) {
         return 103;
      }
   }

   // A half-precision date with value -2 FFF
   QCBORDecode_GetTEpochDateInMapN(&DC, 9, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
                                  &nEpochDate4);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != FLOAT_ERR_CODE_NO_PREF_FLOAT_NO_FLOAT_HW(QCBOR_SUCCESS)) {
      return 106;
   }
   if(uError == QCBOR_SUCCESS) {
      if(nEpochDate4 != -2) {
         return 105;
      }
   }

   // Fail to get an epoch date by string label
   QCBORDecode_GetTEpochDateInMapSZ(&DC, "no-label",
                                   QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                   &nEpochDate6);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 107;
   }

   // Fail to get an epoch date by integer label
   QCBORDecode_GetTEpochDateInMapN(&DC, 99999, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                  &nEpochDate6);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 108;
   }

   // A failed get leaves the output unchanged
   nEpochDate6 = 42;
   QCBORDecode_GetTEpochDateInMapN(&DC, 99999, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                  &nEpochDate6);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_LABEL_NOT_FOUND || nEpochDate6 != 42) {
      return 1081;
   }
   QCBORDecode_GetTEpochDaysInMapSZ(&DC, "no-label", QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                   &nEpochDate6);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_LABEL_NOT_FOUND || nEpochDate6 != 42) {
      return 1082;
   }

   // Fail to get a string date by string label
   QCBORDecode_GetTDateStringInMapSZ(&DC, "no-label",
                                    QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                    &StringDate1);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 109;
   }

   // Fail to get a string date by integer label
   QCBORDecode_GetTDateStringInMapN(&DC, 99999, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                   &StringDate1);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 110;
   }

   // The rest of these succeed even if float features are disabled


   // Untagged integer 0
   QCBORDecode_GetTEpochDateInMapN(&DC, 8, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                  &nEpochDate3);
   // Untagged date string
   QCBORDecode_GetTDateStringInMapSZ(&DC, "y", QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                    &StringDate2);

   QCBORDecode_GetTDaysStringInMapN(&DC, 99, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                   &StringDays2);

   QCBORDecode_GetTEpochDaysInMapN(&DC, 17, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
                                  &nEpochDays2);

   QCBORDecode_ExitMap(&DC);
   if(QCBORDecode_GetError(&DC) != QCBOR_SUCCESS) {
      return 3001;
   }

   // The map of tagged items
   QCBORDecode_EnterMap(&DC, NULL);

#ifndef QCBOR_DISABLE_TAGS
   int64_t            nEpochDate2,
                      nEpochDate1400000000;
   uint64_t           uTag1;

   // Tagged date string
   QCBORDecode_GetTDateStringInMapN(&DC, 0, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
                                   &StringDate1);

   // Epoch date 1400000000; Tue, 13 May 2014 16:53:20 GMT
   QCBORDecode_GetTEpochDateInMapN(&DC,
                                  1,
                                  QCBOR_TAG_REQUIREMENT_TAG |
                                    QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS,
                                  &nEpochDate1400000000);
   uTag1 = QCBORDecode_GetNthTagOfLast(&DC, 0);

   // Get largest negative double precision epoch date allowed
   QCBORDecode_GetTEpochDateInMapN(&DC,
                                  5,
                                  QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG |
                                    QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS,
                                  &nEpochDate2);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)) {
      return 102;
   }
   if(uError == QCBOR_SUCCESS) {
      if(nEpochDate2 != INT64_MIN) {
         return 101;
      }
   }

#if QCBOR_NUM_MAPPED_TAGS >= 2
   int64_t            nEpochDateFail, nEpochDays1;

   UsefulBufC         StringDate3;
   UsefulBufC         StringDays1;
   uint64_t           uTag2;

   // Untagged -1000 with label z
   QCBORDecode_GetTEpochDateInMapSZ(&DC,
                                   "z",
                                   QCBOR_TAG_REQUIREMENT_NOT_A_TAG |
                                    QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS,
                                   &nEpochDate6);
   uTag2 = QCBORDecode_GetNthTagOfLast(&DC, 0);


   // Get largest double precision epoch date allowed
   QCBORDecode_GetTEpochDateInMapN(&DC, 7, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
                                  &nEpochDate2);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)) {
      return 112;
   }
   if(uError == QCBOR_SUCCESS) {
      if(nEpochDate2 != 9223372036854774784LL) {
         return 111;
      }
   }

   /* The days format is much simpler than the date format
    * because it can't be a floating point value. The test
    * of the spiffy decode functions sufficiently covers
    * the test of the non-spiffy decode days date decoding.
    * There is no full fan out of the error conditions
    * and decode options as that is implemented by code
    * that is tested well by the date testing above.
    */
   QCBORDecode_GetTDaysStringInMapSZ(&DC, "SDS", QCBOR_TAG_REQUIREMENT_TAG,
                                    &StringDays1);

   QCBORDecode_GetTEpochDaysInMapSZ(&DC, "SDE", QCBOR_TAG_REQUIREMENT_TAG,
                                   &nEpochDays1);

   QCBORDecode_ExitMap(&DC);
   if(QCBORDecode_GetError(&DC) != QCBOR_SUCCESS) {
      return 3001;
   }

   // Too-negative float, -9223372036854777856
   QCBORDecode_GetTEpochDate(&DC, QCBOR_TAG_REQUIREMENT_TAG, &nEpochDateFail);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return 1111;
   }

   // Too-large integer
   QCBORDecode_GetTEpochDate(&DC, QCBOR_TAG_REQUIREMENT_TAG, &nEpochDateFail);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_DATE_OVERFLOW) {
      return 1;
   }

   // Half-precision minus infinity
   QCBORDecode_GetTEpochDate(&DC, QCBOR_TAG_REQUIREMENT_TAG, &nEpochDateFail);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != FLOAT_ERR_CODE_NO_PREF_FLOAT_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return 2;
   }


   // Bad content for epoch date
   QCBORDecode_GetTEpochDate(&DC, QCBOR_TAG_REQUIREMENT_TAG, &nEpochDateFail);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 3;
   }

   // Bad content for string date
   // TODO: should this set StringDate3 to NULL? variance between v1 and v2
   QCBORDecode_GetTDateString(&DC, QCBOR_TAG_REQUIREMENT_TAG, &StringDate3);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 4;
   }

   QCBORDecode_ExitArray(&DC);
   uError = QCBORDecode_Finish(&DC);
   if(uError != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 1000 + (int32_t)uError;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM > 2 */
#else /* QCBOR_DISABLE_TAGS */
   QCBORDecode_GetDateStringInMapN(&DC, 0, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
                                   &StringDate1);
   uError = QCBORDecode_GetAndResetError(&DC);
   if(uError != QCBOR_ERR_TAGS_DISABLED) {
      return 4;
   }
#endif /* QCBOR_DISABLE_TAGS */


#ifndef QCBOR_DISABLE_TAGS

   if(nEpochDate1400000000 != 1400000000LL) {
      return 200;
   }

   if(uTag1 != 0x03030303) {
      return 201;
   }
#if QCBOR_NUM_MAPPED_TAGS >= 2

   if(nEpochDays1 != -10676) {
      return 205;
   }

   if(UsefulBuf_Compare(StringDays1, UsefulBuf_FromSZ("1985-04-12"))) {
      return 207;
   }

   if(uTag2 != 0x01010101) {
      return 204;
   }

   if(nEpochDate6 != -1000) {
      return 203;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM > 2 */

   if(UsefulBuf_Compare(StringDate1, UsefulBuf_FromSZ("1985-04-12"))) {
      return 205;
   }

#endif /* QCBOR_DISABLE_TAGS */

   if(nEpochDate3 != 0) {
      return 202;
   }

   if(nEpochDays2 != 3994) {
      return 206;
   }

   if(UsefulBuf_Compare(StringDate2, UsefulBuf_FromSZ("2085-04-12"))) {
      return 206;
   }

   if(UsefulBuf_Compare(StringDays2, UsefulBuf_FromSZ("1985-04-12"))) {
      return 208;
   }


   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSpiffyDateTestInput),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterArray(&DC, NULL);
   QCBORDecode_EnterMap(&DC, NULL);
   QCBORDecode_ExitMap(&DC);
   QCBORDecode_EnterMap(&DC, NULL);

   /*
    Item with label 01. It has an extra tag number and the date tag number.
    */
   // QCBOR_TAG_REQUIREMENT_TAG
   // QCBOR_TAG_REQUIREMENT_NOT_A_TAG
   // QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG
   // QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS
   /*   0x01,
    0xda, 0x03, 0x03, 0x03, 0x03, // An additional tag
    0xc1, // tag for epoch date
    0x1a, 0x53, 0x72, 0x4E, 0x00, // Epoch date 1400000000; Tue, 13 May 2014 16:53:20 GMT
   */
#ifndef QCBOR_DISABLE_TAGS
   QCBORDecode_GetNextTagNumberInMapN(&DC, 1, &uTag1);
   QCBORDecode_GetTEpochDateInMapN(&DC, 1, QCBOR_TAG_REQUIREMENT_TAG, &nEpochDate2);

#endif /* ! QCBOR_DISABLE_TAGS */




   return 0;
}


#ifndef QCBOR_DISABLE_TAGS


struct TestInput {
   const char *szDescription;
   UsefulBufC  EncodedCBOR;
};


/* Tests don't lend themselves to iteration over this,
 * but still nice to organize into an array with descriptions. */
static const struct TestInput spTagInput2[] = {
   /* 0 */
   {"55799( [ 4( [1, 3] ) ] ), CBOR magic number in front of decimal fraction",
      {
         (uint8_t[]){0xd9, 0xd9, 0xf7, // CBOR magic number
            0x81, // Array of one
            0xd8, 0x04, // non-preferred serialization of tag 4, decimal fraction
            0x82, // Array of two that is the faction 1/3
            0x01,
            0x03}, 9},
   },

   /* 1 */
   {"More than 4 tags on an item 225( 226( 227( 228( 229( [] )))))",
      {
         (uint8_t[]) {0xd8, 0xe1,
            0xd8, 0xe2,
            0xd8, 0xe3,
            0xd8, 0xe4,
            0xd8, 0xe5,
            0x80}, 11},
   },

   /* 2 */
   {"10489608748473423768( 2442302356( 21590( 240( [] ))))",
      {
         (uint8_t[]) {0xdb, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
            0xda, 0x91, 0x92, 0x93, 0x94,
            0xd9, 0x54, 0x56,
            0xd8, 0xf0,
            0x80}, 20},
   },

   /* 3 */
   {"21590( 10489608748473423768( 2442302357( 65534( [] ))))",
      {
         (uint8_t[]) {0xdb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x56,
            0xdb, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
            0xda, 0x91, 0x92, 0x93, 0x95,
            0xd9, 0xff, 0xfe,
            0x80}, 27},
   },

   /* 4 */
   {"More than 4 mapped tag numbers 269488144( 269488145( 269488146( 269488147( 269488148( [] )))))",
      {
         (uint8_t[]) {0xda, 0x10, 0x10, 0x10, 0x10,
            0xda, 0x10, 0x10, 0x10, 0x11,
            0xda, 0x10, 0x10, 0x10, 0x12,
            0xda, 0x10, 0x10, 0x10, 0x13,
            0xda, 0x10, 0x10, 0x10, 0x14,
            0x80}, 26},
   },

   /* 5 */
   {"An invalid decimal fraction with an additional tag",
      {
         (uint8_t[]) {0xd9, 0xff, 0xfa,
            0xd8, 0x02,
            0x00}, 6},
   },

   {NULL,
      NULLUsefulBufCConst
   }
};



// Input for one of the tagging tests
static const uint8_t spTagInput[] = {
   0xd9, 0xd9, 0xf7, // CBOR magic number
       0x81, // Array of one
          0xd8, 0x04, // non-preferred serialization of tag 4, decimal fraction
              0x82, // Array of two that is the faction 1/3
                 0x01,
                 0x03,

   /*
    More than 4 tags on an item 225(226(227(228(229([])))))
    */
   0xd8, 0xe1,
      0xd8, 0xe2,
          0xd8, 0xe3,
              0xd8, 0xe4,
                 0xd8, 0xe5,
                    0x80,

   /* tag 10489608748473423768(
             2442302356(
                21590(
                   240(
                      []))))
    */
   0xdb, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
      0xda, 0x91, 0x92, 0x93, 0x94,
         0xd9, 0x54, 0x56,
            0xd8, 0xf0,
               0x80,

   /* tag 21590(
             10489608748473423768(
                2442302357(
                   65534(
                       []))))
    */
   0xdb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x56,
      0xdb, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
         0xda, 0x91, 0x92, 0x93, 0x95,
            0xd9, 0xff, 0xfe,
               0x80,

   /* Make sure to blow past the limit of tags that must be mapped.
      works in conjuntion with entries above.
    269488144(269488145(269488146(269488147([]))))
    */
   0xda, 0x10, 0x10, 0x10, 0x10,
      0xda, 0x10, 0x10, 0x10, 0x11,
         0xda, 0x10, 0x10, 0x10, 0x12,
            0xda, 0x10, 0x10, 0x10, 0x13,
               0x80,

   /* An invalid decimal fraction with an additional tag */
   0xd9, 0xff, 0xfa,
      0xd8, 0x02, // non-preferred serialization of tag 2, a big num
         0x00, // the integer 0; should be a byte string
};


#if QCBOR_MAX_TAGS_PER_ITEM >= 3
/*
   55799(55799(55799({
      6(7(-23)): 5859837686836516696(7({
          7(-20): 11({
             17(-18): 17(17(17("Organization"))),
              9(-17): 773("SSG"),
                 -15: 16(17(6(7("Confusion")))),
             17(-16): 17("San Diego"),
             17(-14): 17("US")
         }),
         23(-19): 19({
             -11: 9({
              -9: -7
         }),
         90599561(90599561(90599561(-10))): 12(h'0102030405060708090A')
       })
      })),
      16(-22): 23({
         11(8(7(-5))): 8(-3)
      })
   })))
 */
static const uint8_t spCSRWithTags[] = {
   0xd9, 0xd9, 0xf7, 0xd9, 0xd9, 0xf7, 0xd9, 0xd9, 0xf7, 0xa2,
      0xc6, 0xc7, 0x36,
      0xdb, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0xc7, 0xa2,
         0xda, 0x00, 0x00, 0x00, 0x07, 0x33,
         0xcb, 0xa5,
            0xd1, 0x31,
            0xd1, 0xd1, 0xd1, 0x6c,
               0x4f, 0x72, 0x67, 0x61, 0x6e, 0x69, 0x7a, 0x61, 0x74, 0x69, 0x6f, 0x6e,
            0xc9, 0x30,
            0xd9, 0x03, 0x05, 0x63,
               0x53, 0x53, 0x47,
            0x2e,
            0xd0, 0xd1, 0xc6, 0xc7,
               0x69,
                  0x43, 0x6f, 0x6e, 0x66, 0x75, 0x73, 0x69, 0x6f, 0x6e,
            0xd1, 0x2f,
            0xd1, 0x69,
               0x53, 0x61, 0x6e, 0x20, 0x44, 0x69, 0x65, 0x67, 0x6f,
            0xd1, 0x2d,
            0xd1, 0x62,
               0x55, 0x53,
         0xd7, 0x32,
         0xd3, 0xa2,
            0x2a,
            0xc9, 0xa1,
               0x28,
               0x26,
            0xda, 0x05, 0x66, 0x70, 0x89, 0xda, 0x05, 0x66, 0x70, 0x89, 0xda, 0x05, 0x66, 0x70, 0x89, 0x29,
            0xcc, 0x4a,
               0x01, 0x02, 0x03, 0x04, 0x05, 0x06,0x07, 0x08, 0x09, 0x0a,
   0xd0, 0x35,
   0xd7, 0xa1,
      0xcb, 0xc8, 0xc7, 0x24,
      0xc8, 0x22};
#endif /* QCBOR_MAX_TAGS_PER_ITEM > 3*/

static const uint8_t spSpiffyTagInput[] = {
   0x85, // Open array

   0xc0, // tag for string date
   0x6a, '1','9','8','5','-','0','4','-','1','2', // Date string

   0x6a, '1','9','8','5','-','0','4','-','1','2', // Date string

   0x4a, '1','9','8','5','-','0','4','-','1','2', // Date string in byte string

   0xd8, 0x23, // tag for regex
   0x6a, '1','9','8','5','-','0','4','-','1','2', // Date string

   0xc0, // tag for string date
   0x4a, '1','9','8','5','-','0','4','-','1','2', // Date string in byte string

   // This last case makes the array untraversable because it is
   // an unrecoverable error. Make sure it stays last and is the only
   // instance so the other tests can work.
};


static const uint8_t spTaggedString[] = {
   0xd8, 0xf0, 0x61, 0x40,
};

static const uint8_t spTaggedInt[] = {
   0xd8, 0xf4, 0x01,
};

static int32_t CheckCSRMaps(QCBORDecodeContext *pDC);


static UsefulBufC EncodeTagNums(size_t uNumTagNums, bool bOneMore)
{
   QCBOREncodeContext EC;
   UsefulBufC         Encoded;
   uint64_t           uTagNum;

   QCBOREncode_Init(&EC,  UsefulBuf_FROM_BYTE_ARRAY(spBigBuf));

   uTagNum = QCBOR_LAST_UNMAPPED_TAG + 1;
   while(uNumTagNums) {
      QCBOREncode_AddTag(&EC, uTagNum);
      uTagNum++;
      uNumTagNums--;
   }

   if(bOneMore) {
      /* NOT a mapped tag to tickle bug */
      QCBOREncode_AddTag(&EC, QCBOR_LAST_UNMAPPED_TAG - 1);
   }

   QCBOREncode_AddInt64(&EC, 42);
   QCBOREncode_Finish(&EC, &Encoded);

   return Encoded;
}


static int32_t TestMappedTagLimits(void)
{
   UsefulBufC          Encoded;
   QCBORDecodeContext  DC;
   QCBORItem           Item;
   QCBORError          uErr;

   Encoded = EncodeTagNums(QCBOR_NUM_MAPPED_TAGS, false);
   QCBORDecode_Init(&DC, Encoded, QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_SUCCESS) {
      return 1100;
   }

   Encoded = EncodeTagNums(QCBOR_NUM_MAPPED_TAGS+1, false);
   QCBORDecode_Init(&DC, Encoded, QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_TOO_MANY_TAGS) {
      return 1101;
   }

   /* Tests condition when QCBOR_NUM_MAPPED_TAGS is less than QCBOR_MAX_TAGS_PER_ITEM */
   Encoded = EncodeTagNums(QCBOR_NUM_MAPPED_TAGS+1, true);
   QCBORDecode_Init(&DC, Encoded, QCBOR_DECODE_MODE_NORMAL);
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_TOO_MANY_TAGS) {
      return 1102;
   }

   return 0;
}



/* This tests the limit for QCBOR_MAX_TAGS_PER_ITEM. It works
 * for whatever QCBOR_MAX_TAGS_PER_ITEM is configured, unlike
 * the other tests which require it to be the default of 4 */
static int32_t
TooManyItemTagsTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uError;
   UsefulBuf          UBBigBuf;
   UsefulOutBuf       UOB;
   uint8_t            pEncodedTagNum[3];
   UsefulBufC         UBEncodedTagNum;
   size_t             uTN;

   /* sizeof(spBigBuf) limits this test to about 700 tag numbers */
   UBBigBuf = UsefulBuf_FROM_BYTE_ARRAY(spBigBuf);
   UBEncodedTagNum.ptr = pEncodedTagNum;
   UBEncodedTagNum.len = 3;

   /* --- Make encoded CBOR with max number of unmapped tags numbers --- */
   UsefulOutBuf_Init(&UOB, UBBigBuf);
   for(uTN = 0;  uTN < QCBOR_MAX_TAGS_PER_ITEM; uTN++) {
      pEncodedTagNum[0] = 0xd9;
      pEncodedTagNum[1] = (uTN & 0xff00) >> 8;
      pEncodedTagNum[2] = uTN & 0xff;

      UsefulOutBuf_AppendUsefulBuf(&UOB, UBEncodedTagNum);
   }
   UsefulOutBuf_AppendByte(&UOB, 0x00);

   /* --- Decode it successfully --- */
   QCBORDecode_Init(&DCtx, UsefulOutBuf_OutUBuf(&UOB), QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS) {
      return -900;
   }

   /* --- Add one more tag and see failure --- */
   UsefulOutBuf_InsertUsefulBuf(&UOB,
                                UBEncodedTagNum,
                                UsefulOutBuf_GetEndPosition(&UOB)-1);
   QCBORDecode_Init(&DCtx, UsefulOutBuf_OutUBuf(&UOB), QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_ERR_TOO_MANY_TAGS) {
      return -901;
   }
   return 0;
}


static UsefulBufC
EncodeManyTags(size_t uNumMappedTags)
{
   UsefulBuf     UBBigBuf;
   UsefulOutBuf  UOB;
   uint8_t       pEncodedTagNum[5];
   UsefulBufC    UBEncodedTagNum;
   size_t        uTN;
   size_t        uItems;

   uItems = uNumMappedTags / QCBOR_MAX_TAGS_PER_ITEM +
           (uNumMappedTags % QCBOR_MAX_TAGS_PER_ITEM != 0);

   /* sizeof(spBigBuf) limits this test to about 700 tag numbers */
   UBBigBuf = UsefulBuf_FROM_BYTE_ARRAY(spBigBuf);
   UBEncodedTagNum.ptr = pEncodedTagNum;
   UBEncodedTagNum.len = 5;

   /* --- Make encoded CBOR with max number of mapped tags numbers --- */
   UsefulOutBuf_Init(&UOB, UBBigBuf);

   uint8_t uArray = (CBOR_MAJOR_TYPE_ARRAY << 5) + (uint8_t)uItems;
   UsefulOutBuf_AppendByte(&UOB, uArray);

   uTN = 0;
   while(uNumMappedTags) {
      uTN++;
      pEncodedTagNum[0] = 0xda;
      pEncodedTagNum[1] = 0xff;
      pEncodedTagNum[2] = 0xee;
      pEncodedTagNum[3] = (uTN & 0xff00) >> 8;
      pEncodedTagNum[4] = uTN & 0xff;
      UsefulOutBuf_AppendUsefulBuf(&UOB, UBEncodedTagNum);

      if(uTN % QCBOR_MAX_TAGS_PER_ITEM == 0) {
         UsefulOutBuf_AppendByte(&UOB, 23);
      }
      uNumMappedTags--;
   }
   if(uTN % QCBOR_MAX_TAGS_PER_ITEM != 0) {
      UsefulOutBuf_AppendByte(&UOB, 23);
   }

   return  UsefulOutBuf_OutUBuf(&UOB);
}

static int32_t
TooManyMappedTagsTest(void)
{
   QCBORDecodeContext  DCtx;
   QCBORItem           Item;
   QCBORError          uError;

   /* --- Decode it successfully --- */
   QCBORDecode_Init(&DCtx, EncodeManyTags(QCBOR_NUM_MAPPED_TAGS), QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   while(1) {
      uError = QCBORDecode_GetNext(&DCtx, &Item);
      if(uError == QCBOR_ERR_NO_MORE_ITEMS) {
         break;
      }
      if(uError != QCBOR_SUCCESS) {
         return -900;
      }
   }

   /* --- Add one more tag and see failure --- */
   QCBORDecode_Init(&DCtx, EncodeManyTags(QCBOR_NUM_MAPPED_TAGS+1), QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   while(1) {
      uError = QCBORDecode_GetNext(&DCtx, &Item);
      if(uError == QCBOR_ERR_TOO_MANY_TAGS) {
         break;
      }
      if(uError == QCBOR_ERR_NO_MORE_ITEMS) {
         return -902;
      }
      if(uError != QCBOR_SUCCESS) {
         return -900;
      }
   }
   return 0;
}


static int32_t
TaggedLabelTest(void)
{
   QCBORDecodeContext  DCtx;
   QCBORError          uError;
   QCBORItem           Item;

   QCBORDecode_Init(&DCtx, UsefulBuf_FromSZ("\xa1\xd4\x01\x02"), QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS) {
      return -2;
   }

   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_ERR_LABEL_IS_TAG) {
      return -2;
   }

   return 0;
}


/* Public test entry point */
int32_t TagNumberDecodeTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uError;
   UsefulBufC         UBC;
   int64_t            nInt;
   int32_t            nReturn;

   nReturn = TaggedLabelTest();
   if(nReturn) {
      return nReturn;
   }

   nReturn = TooManyMappedTagsTest();
   if(nReturn) {
      return nReturn;
   }

   nReturn = TestMappedTagLimits();
   if(nReturn) {
      return nReturn;
   }


   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTagInput),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   /*
    * This test matches the magic number tag and the fraction tag
    * 55799([...])
    */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS) {
      return -2;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -3;
   }

   /*
    * 4([1,3])
    */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
#ifdef QCBOR_DISABLE_EXP_AND_MANTISSA
   if(uError != QCBOR_SUCCESS ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
    //  !QCBORDecode_IsTagged(&DCtx, &Item, CBOR_TAG_DECIMAL_FRACTION) || // TODO: worried this test is incorrect
      // Why was it removed? ! ? QCBORDecode_IsTagged()
      QCBORDecode_GetNthTag(&DCtx, &Item, 0) != CBOR_TAG_DECIMAL_FRACTION ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 1) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 2) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 3) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 4) != CBOR_TAG_INVALID64 ||
      Item.val.uCount != 2) {
      return -4;
   }
   /*  consume the items in the array */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   uError = QCBORDecode_GetNext(&DCtx, &Item);

#else /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */
   if(uError != QCBOR_SUCCESS ||
      Item.uDataType != QCBOR_TYPE_DECIMAL_FRACTION ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 0) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 1) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 2) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 3) != CBOR_TAG_INVALID64 ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 4) != CBOR_TAG_INVALID64 ) {
      return -5;
   }
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

#if QCBOR_MAX_TAGS_PER_ITEM == 4
   /* these test only work if QCBOR_MAX_TAGS_PER_ITEM is 4 */
   /*
    * More than 4 tags on an item 225(226(227(228(229([])))))
    */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_ERR_TOO_MANY_TAGS) {
      return -6;
   }

   if(QCBORDecode_GetNthTag(&DCtx, &Item, 0) != CBOR_TAG_INVALID64) {
      return -106;
   }

   /* tag 10489608748473423768(
             2442302356(
                21590(
                   240(
                      []))))
    */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 3) != 10489608748473423768ULL ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 2) != 2442302356ULL ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 1) != 21590ULL ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 0) != 240ULL) {
      return -7;
   }

#if QCBOR_NUM_MAPPED_TAGS == 4
   /* tag 21590(
             10489608748473423768(
                2442302357(
                   21591(
                       []))))
    */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 0) != 65534ULL ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 1) != 2442302357ULL ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 2) != 10489608748473423768ULL ||
      QCBORDecode_GetNthTag(&DCtx, &Item, 3) != 21590ULL) {
      return -8;
   }

   /* Make sure to blow past the limit of tags that must be mapped.
      works in conjuntion with entries above.
    269488144(269488145(269488146(269488147([]))))
    */
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_ERR_TOO_MANY_TAGS) {
      return -9;
   }

   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError == QCBOR_SUCCESS) {
      return -10;
   }
#endif /* QCBOR_NUM_MAPPED_TAGS == 4 */
#endif /* QCBOR_MAX_TAGS_PER_ITEM == 4 */

   /* --- Test too many tags no matter what QCBOR_MAX_TAGS_PER_ITEM is --- */
   /* Make the encoded integer 0 with up to UINT16_MAX tag numbers */
   nReturn = TooManyItemTagsTest();
   if(nReturn) {
      return nReturn;
   }

   /* V2 tag mode testing */
   uint64_t uTagNumber;

   QCBORDecode_Init(&DCtx, spTagInput2[0].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS) {
      return -200;
   }
   if(uTagNumber != CBOR_TAG_CBOR_MAGIC) {
      return -300;
   }

   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS) {
      return -2;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY || Item.val.uCount != 1) {
      return -1003;
   }
   if(QCBORDecode_NthTagNumber(&DCtx, &Item, 0) != CBOR_TAG_CBOR_MAGIC) {
      return -500;
   }

#if QCBOR_MAX_TAGS_PER_ITEM == 4
   /* More than 4 tag numbers */
   QCBORDecode_Init(&DCtx, spTagInput2[1].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_ERR_TOO_MANY_TAGS) {
      return -2;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM == 4 */

#if QCBOR_MAX_TAGS_PER_ITEM >= 4 && QCBOR_NUM_MAPPED_TAGS >= 4

   /* An array with four big tag numbers on it */
   QCBORDecode_Init(&DCtx, spTagInput2[2].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 10489608748473423768ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 2442302356ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 21590ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 240ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -81;
   }


   /* Decode the four tag numbers and see success */
   QCBORDecode_Init(&DCtx, spTagInput2[3].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 21590ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 10489608748473423768ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 2442302357ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != 65534ULL) {
      return -81;
   }
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_SUCCESS ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      QCBORDecode_NthTagNumber(&DCtx, &Item, 3) != 65534ULL ||
      QCBORDecode_NthTagNumber(&DCtx, &Item, 2) != 2442302357ULL ||
      QCBORDecode_NthTagNumber(&DCtx, &Item, 1) != 10489608748473423768ULL ||
      QCBORDecode_NthTagNumber(&DCtx, &Item, 0) != 21590ULL) {
      return -8;
   }

   /* As above, but ask for a 5th tag number */
   QCBORDecode_Init(&DCtx, spTagInput2[3].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError != QCBOR_SUCCESS || uTagNumber != CBOR_TAG_INVALID64) {
      return -7;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM >= 4 && QCBOR_NUM_MAPPED_TAGS >= 4 */

#if QCBOR_MAX_TAGS_PER_ITEM == 4
   /* More than 4 tags. Even with v2 processing, there is a max of 4 tags. */
   /* (Perhaps v2 processing will be different someday and not have this limit. */
   QCBORDecode_Init(&DCtx, spTagInput2[4].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   uError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uError != QCBOR_ERR_TOO_MANY_TAGS) {
      return -9;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM == 4 */

   /* The input is a bad decimal frac with extra tag number */
   QCBORDecode_Init(&DCtx, spTagInput2[5].EncodedCBOR, QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, QCBORDecode_TagDecoderTablev1, NULL);
   uError = QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uError == QCBOR_SUCCESS) {
      return -10;
   }
   // 65530
   /* 0-0-0-0-0-0-0--0-0--0*/



#if QCBOR_MAX_TAGS_PER_ITEM >= 3 && QCBOR_NUM_MAPPED_TAGS >= 2

   // ---------------
   // Decode a version of the "CSR" that has had a ton of tags randomly inserted
   // It is a bit of a messy test and maybe could be improved, but
   // it is retained as a backwards compatibility check.
   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRWithTags),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   int n = CheckCSRMaps(&DCtx);
   if(n) {
      return n-2000;
   }

#endif /* QCBOR_MAX_TAGS_PER_ITEM >= 3 && QCBOR_NUM_MAPPED_TAGS >= 2 */

 
   UsefulBufC DateString;
   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSpiffyTagInput),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL);
   // tagged date string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &DateString);
   // untagged date string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_SUCCESS) {
      return 100;
   }
   // untagged byte string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 101;
   }
   // tagged regex
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_MISSING_TAG_NUMBER) {
      return 102;
   }
   // tagged date string with a byte string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 103;
   }
   // The exit errors out because the last item, the date string with
   // bad content makes the array untraversable (the bad date string
   // could have tag content of an array or such that is not consumed
   // by the date decoding).
   QCBORDecode_ExitArray(&DCtx);
   if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 104;
   }

#if QCBOR_MAX_TAGS_PER_ITEM >= 3

   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRWithTags),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterMap(&DCtx, NULL);
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 55799) {
      return 200;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != 55799) {
      return 202;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 2) != 55799) {
      return 203;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 3) != CBOR_TAG_INVALID64) {
      return 204;
   }

   QCBORDecode_EnterMap(&DCtx, NULL);
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 7) {
      return 210;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != 5859837686836516696ULL) {
      return 212;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 2) != CBOR_TAG_INVALID64) {
      return 213;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 3) != CBOR_TAG_INVALID64) {
      return 214;
   }


   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRWithTags),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_EnterMapFromMapN(&DCtx, -23);
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 7) {
      return 220;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != 5859837686836516696ULL) {
      return 221;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 2) != CBOR_TAG_INVALID64) {
      return 222;
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRWithTags),
                     QCBOR_DECODE_MODE_MAP_AS_ARRAY);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL);
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 55799) {
      return 230;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != 55799) {
      return 231;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 2) != 55799) {
      return 232;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 3) != CBOR_TAG_INVALID64) {
      return 234;
   }
   QCBORDecode_GetInt64(&DCtx, &nInt);
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 7) {
      return 240;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != 6) {
      return 241;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 2) != CBOR_TAG_INVALID64) {
      return 242;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 3) != CBOR_TAG_INVALID64) {
      return 243;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
#endif /* QCBOR_MAX_TAGS_PER_ITEM >= 3 */


   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSpiffyTagInput),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL);
   // tagged date string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &DateString);
   // untagged date string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_SUCCESS) {
      return 250;
   }
   // untagged byte string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 251;
   }
   // tagged regex
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 252;
   }
   // tagged date string with a byte string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 253;
   }
   // See comments above
   QCBORDecode_ExitArray(&DCtx);
   if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 254;
   }

   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSpiffyTagInput),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL);
   // tagged date string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TAG_NUMBER) {
      return 300;
   }
   // untagged date string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_MISSING_TAG_NUMBER) {
      return 301;
   }
   // untagged byte string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_MISSING_TAG_NUMBER) {
      return 302;
   }
   // tagged regex
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 303;
   }
   // tagged date string with a byte string
   QCBORDecode_GetTDateString(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &DateString);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_BAD_TAG_CONTENT) { // TODO: make sure this is the right error
      return 304;
   }
   // See comments above
   QCBORDecode_ExitArray(&DCtx);
   if(QCBORDecode_Finish(&DCtx) != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return 305;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTaggedString),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   /* See that QCBORDecode_GetTextString() ignores tags */
   QCBORDecode_GetTextString(&DCtx, &UBC);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 400;
   }
   if(UBC.len != 1) {
      return 401;
   }

   uTagNumber = QCBORDecode_GetNthTagOfLast(&DCtx, 0);
   if(uTagNumber != 240) {
      return 404;
   }


   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTaggedInt),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);
   /* See that QCBORDecode_GetInt64() ignores tags */
   QCBORDecode_GetInt64(&DCtx, &nInt);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 410;
   }
   if(nInt != 1) {
      return 411;
   }

   uTagNumber = QCBORDecode_GetNthTagOfLast(&DCtx, 0);
   if(uTagNumber != 244) {
      return 414;
   }

   return 0;
}
#endif /* ! QCBOR_DISABLE_TAGS */

/*
 * These are showing the big numbers converted to integers.
 * The tag numbers are not shown.
 *
 * [
 *   18446744073709551616,
 *  -18446744073709551617,
 *   {
 *     -64: -18446744073709551617,
 *      64: 18446744073709551616,
 *     "BN+": 18446744073709551616,
 *     "BN-": -18446744073709551617
 *   }
 * ]
 */

static const uint8_t spBigNumInput[] = {
 0x83,
   0xC2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
   0xC3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
   0xA4,
     0x38, 0x3F,
      0xC3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x18, 0x40,
       0xC2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x63, 0x42, 0x4E, 0x2B,
       0xC2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x63, 0x42, 0x4E, 0x2D,
       0xC3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};


struct BignumDecodeTest {
   const char *szDescription;
   UsefulBufC  Encoded;
   QCBORError  uErr;
   UsefulBufC  ExpectedBigNum;
   bool        bExpectedSign;
};

#ifndef QCBOR_DISABLE_TAGS
static struct BignumDecodeTest BignumDecodeTests[] = {
   {
      "-18446744073709551617",
      {"\xC3\x49\x01\x00\x00\x00\x00\x00\x00\x00\x00", 11},
      QCBOR_SUCCESS,
      {"\x01\x00\x00\x00\x00\x00\x00\x00\x01", 9},
      true
   },
   {
      "-18446744073709551616 preferred",
      {"\x3B\xff\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      {"\x01\x00\x00\x00\x00\x00\x00\x00\x00", 9},
      true
   },
   {
      "-18446744073709551615 preferred",
      {"\x3B\xff\xff\xff\xff\xff\xff\xff\xfe", 9},
      QCBOR_SUCCESS,
      {"\xff\xff\xff\xff\xff\xff\xff\xff", 8},
      true
   },
   {
      "-18446744073709551616 as big num",
      {"\xC3\x48\xff\xff\xff\xff\xff\xff\xff\xff", 10},
      QCBOR_SUCCESS,
      {"\x01\x00\x00\x00\x00\x00\x00\x00\x00", 9},
      true
   },
   {
      "-9223372036854775808  -(2^63)",
      {"\x3B\x7f\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      {"\x80\x00\x00\x00\x00\x00\x00\x00", 8},
      true
   },
   {
      "Preferred -1",
      {"\x20", 1},
      QCBOR_SUCCESS,
      {"\x01", 1},
      true
   },
   {
      "bignum -1",
      {"\xc3\x42\x00\x00", 4},
      QCBOR_SUCCESS,
      {"\x01", 1},
      true
   },
   {
      "bignum -1 empty buffer",
      {"\xc3\x40", 2},
      QCBOR_SUCCESS,
      {"\x01", 1},
      true
   },
   {
      "Preferred Zero",
      {"\x00", 1},
      QCBOR_SUCCESS,
      {"\x00", 1},
      false
   },
   {
      "Bignum zero",
      {"\xC2\x40", 2},
      QCBOR_SUCCESS,
      {"\x00", 1},
      false
   },
   {
      "Bignum zero with leading zeros",
      {"\xC2\x43\x00\x00\x00", 5},
      QCBOR_SUCCESS,
      {"\x00", 1},
      false
   },
   {
      "Preferred one",
      {"\x01", 1},
      QCBOR_SUCCESS,
      {"\x01", 1},
      false
   },
   {
      "Bignum one",
      {"\xc2\x41\x01", 3},
      QCBOR_SUCCESS,
      {"\x01", 1},
      false
   },
   {
      "512 with leading zeros",
      {"\x1A\x00\x00\x02\x00", 5},
      QCBOR_SUCCESS,
      {"\x02\x00", 2},
      false
   },
   {
      "512 with leading zeros again",
      {"\xc2\x46\x00\x00\x00\x00\x02\x00", 8},
      QCBOR_SUCCESS,
      {"\x02\x00", 2},
      false
   },
   {
      "1297093868730187896 (a byte pattern with zeros and different digits",
      {"\x1B\x12\x00\x34\x00\x56\x00\x00\x78", 9},
      QCBOR_SUCCESS,
      {"\x12\x00\x34\x00\x56\x00\x00\x78", 8},
      false
   },
   {
      "Preferred UINT64_MAX",
      {"\x1B\xff\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      {"\xff\xff\xff\xff\xff\xff\xff\xff", 8},
      false
   },
   {
      "Bignum UINT64_MAX",
      {"\xC2\x48\xff\xff\xff\xff\xff\xff\xff\xff", 10},
      QCBOR_SUCCESS,
      {"\xff\xff\xff\xff\xff\xff\xff\xff", 8},
      false
   },
   {
      "UINT64_MAX + 1",
      {"\xC2\x49\x01\x00\x00\x00\x00\x00\x00\x00\x00", 11},
      QCBOR_SUCCESS,
      {"\x01\x00\x00\x00\x00\x00\x00\x00\x00", 9},
      false
   },
   {
      "Preferred -256, offset of one carries into a new byte",
      {"\x38\xff", 2},
      QCBOR_SUCCESS,
      {"\x01\x00", 2},
      true
   },
   {
      "Bignum -512, carry stops before the first byte",
      {"\xc3\x42\x01\xff", 4},
      QCBOR_SUCCESS,
      {"\x02\x00", 2},
      true
   },
   {
      "Preferred 2^63, one too large for int64_t",
      {"\x1B\x80\x00\x00\x00\x00\x00\x00\x00", 9},
      QCBOR_SUCCESS,
      {"\x80\x00\x00\x00\x00\x00\x00\x00", 8},
      false
   },
   {
      "Preferred -(2^63) - 1, one too negative for int64_t",
      {"\x3B\x80\x00\x00\x00\x00\x00\x00\x00", 9},
      QCBOR_SUCCESS,
      {"\x80\x00\x00\x00\x00\x00\x00\x01", 8},
      true
   },
   {
      "32-byte bignum",
      {"\xC2\x58\x20"
       "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
       "\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20", 35},
      QCBOR_SUCCESS,
      {"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
       "\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20", 32},
      false
   }
};


/* The expected big num */
static const uint8_t spBigNum[] = {
   0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
   0x00};
#endif /* ! QCBOR_DISABLE_TAGS */



int32_t BignumDecodeTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem Item;
   QCBORError nCBORError;

   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNumInput),
                     QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);


   //
   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -1;
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -2;
   }

#ifndef QCBOR_DISABLE_TAGS
   //
   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -3;
   if(Item.uDataType != QCBOR_TYPE_POSBIGNUM ||
      UsefulBuf_Compare(Item.val.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNum))){
      return -4;
   }

   //
   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -5;
   if(Item.uDataType != QCBOR_TYPE_NEGBIGNUM ||
      UsefulBuf_Compare(Item.val.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNum))){
      return -6;
   }

   //
   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -7;
   if(Item.uDataType != QCBOR_TYPE_MAP) {
      return -8;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -15;
   if(Item.uDataType != QCBOR_TYPE_NEGBIGNUM ||
      Item.uLabelType != QCBOR_TYPE_INT64 ||
      Item.label.int64 != -64 ||
      UsefulBuf_Compare(Item.val.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNum))){
      return -16;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -11;
   if(Item.uDataType != QCBOR_TYPE_POSBIGNUM ||
      Item.uLabelType != QCBOR_TYPE_INT64 ||
      Item.label.int64 != 64 ||
      UsefulBuf_Compare(Item.val.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNum))){
      return -12;
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -9;
   if(Item.uDataType != QCBOR_TYPE_POSBIGNUM ||
      Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.val.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNum))){
      return -10;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item)))
      return -13;
   if(Item.uDataType != QCBOR_TYPE_NEGBIGNUM ||
      Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.val.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNum))){
      return -14;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */


   unsigned                  uTestIndex;
   unsigned                  uTestCount;
   struct BignumDecodeTest  *pTest;
   QCBORError                uErr;
   UsefulBuf_MAKE_STACK_UB(  BignumBuf, 200);
   UsefulBufC                ResultBigNum;
   bool                      bIsNeg;

   uTestCount = (int)C_ARRAY_COUNT(BignumDecodeTests, struct BignumDecodeTest);

   for(uTestIndex = 0; uTestIndex < uTestCount; uTestIndex++) {
      pTest = &BignumDecodeTests[uTestIndex];

      if(uTestIndex == 6) {
         bIsNeg = false; /* Line of code so a break point can be set. */
      }

      /* Test 1, GetNext(), then ProcessBigNumber() */
      QCBORDecode_Init(&DCtx, pTest->Encoded, 0);
      QCBORDecode_CompatibilityV1(&DCtx);

      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(uTestIndex, 1, uErr);
      }

      uErr = QCBORDecode_ProcessBigNumber(Item, false, BignumBuf, &ResultBigNum, &bIsNeg);
      if(uErr != pTest->uErr) {
         return MakeTestResultCode(uTestIndex, 2, uErr);
      }

      if(uErr != QCBOR_SUCCESS) {
         continue; /* This test passed */
      }

      if(UsefulBuf_Compare(ResultBigNum, pTest->ExpectedBigNum)) {
         return MakeTestResultCode(uTestIndex, 3, 0);
      }

      if(bIsNeg != pTest->bExpectedSign) {
         return MakeTestResultCode(uTestIndex, 4, 0);
      }

      uErr = QCBORDecode_ProcessBigNumber(Item, false, (UsefulBuf){NULL, 200}, &ResultBigNum, &bIsNeg);
      if(ResultBigNum.len != pTest->ExpectedBigNum.len) {
         return MakeTestResultCode(uTestIndex, 5, uErr);
      }

      /* A buffer of exactly the size needed */
      uErr = QCBORDecode_ProcessBigNumber(Item,
                                          false,
                                          (UsefulBuf){BignumBuf.ptr, pTest->ExpectedBigNum.len},
                                          &ResultBigNum,
                                          &bIsNeg);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(uTestIndex, 13, uErr);
      }
      if(UsefulBuf_Compare(ResultBigNum, pTest->ExpectedBigNum)) {
         return MakeTestResultCode(uTestIndex, 14, 0);
      }

      /* A buffer that is one byte too small */
      uErr = QCBORDecode_ProcessBigNumber(Item,
                                          false,
                                          (UsefulBuf){BignumBuf.ptr, pTest->ExpectedBigNum.len - 1},
                                          &ResultBigNum,
                                          &bIsNeg);
      if(uErr != QCBOR_ERR_BUFFER_TOO_SMALL) {
         return MakeTestResultCode(uTestIndex, 15, uErr);
      }

      /* Test 2, QCBORDecode_GetTBigNumber() */
      QCBORDecode_Init(&DCtx, pTest->Encoded, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTBigNumber(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, BignumBuf,  &ResultBigNum, &bIsNeg);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(uTestIndex, 6, uErr);
      }

      if(UsefulBuf_Compare(ResultBigNum, pTest->ExpectedBigNum)) {
         return MakeTestResultCode(uTestIndex, 7, 0);
      }

      if(bIsNeg != pTest->bExpectedSign) {
         return MakeTestResultCode(uTestIndex, 8, 0);
      }

      /* Test 3, QCBORDecode_GetTBigNumber(), no v1 compat */
      QCBORDecode_Init(&DCtx, pTest->Encoded, 0);
      QCBORDecode_GetTBigNumber(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, BignumBuf,  &ResultBigNum, &bIsNeg);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(uTestIndex, 10, uErr);
      }

      if(UsefulBuf_Compare(ResultBigNum, pTest->ExpectedBigNum)) {
         return MakeTestResultCode(uTestIndex, 11, 0);
      }

      if(bIsNeg != pTest->bExpectedSign) {
         return MakeTestResultCode(uTestIndex, 12, 0);
      }
   }

   /* Special case tests of QCBORDecode_ProcessBigNumber() */
   QCBORItem  BN;
   MakeUsefulBufOnStack(Buf, 8);
   UsefulBufC BBB;
   bool bIsNegative;

   BN.uDataType = QCBOR_TYPE_ARRAY;

   uErr = QCBORDecode_ProcessBigNumber(BN, false, Buf, &BBB, &bIsNegative);
   if(uErr != QCBOR_ERR_UNEXPECTED_TYPE) {
      return -6000;
   }

   BN.uDataType = QCBOR_TYPE_POSBIGNUM;
   BN.val.bigNum = UsefulBuf_FROM_SZ_LITERAL("\x01\x02\x03\x04\x05\x06\x07\x08\x09");

   uErr = QCBORDecode_ProcessBigNumber(BN, false, Buf, &BBB, &bIsNegative);
   if(uErr != QCBOR_ERR_BUFFER_TOO_SMALL) {
      return -6001;
   }


#else

   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_TAGS_DISABLED) {
      return -100;
   }
#endif /* QCBOR_DISABLE_TAGS */

   return 0;
}


/* The four ways tag decoding can be configured. The mode, v1 or v2, is
 * independent of whether tag content decoders are installed. */
enum TagTestConfig {
   TAG_CONFIG_V2             = 0, /* The default for QCBOR v2 */
   TAG_CONFIG_V2_DECODERS    = 1,
   TAG_CONFIG_V1_COMPAT      = 2, /* v1 mode always with decoders */
   TAG_CONFIG_V1_NO_DECODERS = 3,
   TAG_CONFIG_COUNT          = 4
};

static void
TagTestInit(QCBORDecodeContext *pDCtx, const UsefulBufC Input, const int nConfig)
{
   QCBORDecode_Init(pDCtx,
                    Input,
                    nConfig == TAG_CONFIG_V1_NO_DECODERS ?
                       QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS :
                       QCBOR_DECODE_MODE_NORMAL);

   if(nConfig == TAG_CONFIG_V1_COMPAT) {
      QCBORDecode_CompatibilityV1(pDCtx);
   }
#ifndef QCBOR_DISABLE_TAGS
   if(nConfig == TAG_CONFIG_V2_DECODERS) {
      QCBORDecode_InstallTagDecoders(pDCtx, QCBORDecode_TagDecoderTablev1, NULL);
   }
#endif /* ! QCBOR_DISABLE_TAGS */
}


/* Fans out the ways a big number can be encoded: tagged, borrowed (no
 * tag number) and as an integer (preferred serialization), against the
 * tag requirement, the input value of *pbIsNegative and the four
 * configurations. This is for tag processing and the sign. See
 * BignumDecodeTest() for testing lots of values. */
struct BignumTagTestCase {
   const char *szDescription;
   UsefulBufC  Input;
   int         nTagReq;
   bool        bNegativeIn;  /* Value of *pbIsNegative before the call */
   QCBORError  uErr[TAG_CONFIG_COUNT];
   bool        bNegativeOut; /* This and the next only checked on success */
   UsefulBufC  BigNumber;
};

#define BNT_BARE  "\x49\x01\x00\x00\x00\x00\x00\x00\x00\x00"
#define BNT_TAG   QCBOR_TAG_REQUIREMENT_TAG
#define BNT_NOT   QCBOR_TAG_REQUIREMENT_NOT_A_TAG
#define BNT_OPT   QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG
#define BNT_ADDL  QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS

/* The same result for all configurations */
#define BNT_ALL(uErr) {uErr, uErr, uErr, uErr}

/* A negative big number is -1 - n, so it is one more than the bytes encoded. */
#define BNT_POS false, {"\x01\x00\x00\x00\x00\x00\x00\x00\x00", 9}
#define BNT_NEG true,  {"\x01\x00\x00\x00\x00\x00\x00\x00\x01", 9}
#define BNT_NONE false, {NULL, 0}

static const struct BignumTagTestCase BignumTagTestCases[] = {
   /* Borrowed content. The sign is what the caller says it is. */
   {"borrowed negative, not a tag",
      {BNT_BARE, 10}, BNT_NOT, true,  BNT_ALL(QCBOR_SUCCESS), BNT_NEG},
   {"borrowed positive, not a tag",
      {BNT_BARE, 10}, BNT_NOT, false, BNT_ALL(QCBOR_SUCCESS), BNT_POS},
   {"borrowed negative, optional tag",
      {BNT_BARE, 10}, BNT_OPT, true,  BNT_ALL(QCBOR_SUCCESS), BNT_NEG},
   {"borrowed positive, optional tag",
      {BNT_BARE, 10}, BNT_OPT, false, BNT_ALL(QCBOR_SUCCESS), BNT_POS},
   {"borrowed, but tag required",
      {BNT_BARE, 10}, BNT_TAG, true,
#ifndef QCBOR_DISABLE_TAGS
      BNT_ALL(QCBOR_ERR_MISSING_TAG_NUMBER),
#else
      BNT_ALL(QCBOR_ERR_TAGS_DISABLED),
#endif /* ! QCBOR_DISABLE_TAGS */
      BNT_NONE},
   {"borrowed, wrong type",
      {"\x61\x61", 2}, BNT_NOT, true, BNT_ALL(QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT), BNT_NONE},

   /* Integers are OK for any tag requirement. The sign is always from
    * the integer, so the input sign is always the wrong one here. */
   {"5, tag required",
      {"\x05", 1}, BNT_TAG, true,  BNT_ALL(QCBOR_SUCCESS), false, {"\x05", 1}},
   {"5, not a tag",
      {"\x05", 1}, BNT_NOT, true,  BNT_ALL(QCBOR_SUCCESS), false, {"\x05", 1}},
   {"5, optional tag",
      {"\x05", 1}, BNT_OPT, true,  BNT_ALL(QCBOR_SUCCESS), false, {"\x05", 1}},
   {"-1, not a tag",
      {"\x20", 1}, BNT_NOT, false, BNT_ALL(QCBOR_SUCCESS), true,  {"\x01", 1}},
   {"2^64 - 1 (UINT64), not a tag",
      {"\x1b\xff\xff\xff\xff\xff\xff\xff\xff", 9}, BNT_NOT, true,
      BNT_ALL(QCBOR_SUCCESS), false, {"\xff\xff\xff\xff\xff\xff\xff\xff", 8}},
   {"-2^64 (65BIT_NEG_INT), not a tag",
      {"\x3b\xff\xff\xff\xff\xff\xff\xff\xff", 9}, BNT_NOT, false,
      BNT_ALL(QCBOR_SUCCESS), true, {"\x01\x00\x00\x00\x00\x00\x00\x00\x00", 9}},

#ifndef QCBOR_DISABLE_TAGS
   /* Tagged. The sign is always from the tag number, so the input sign
    * is always the wrong one here. */
   {"tag 2, tag required",
      {"\xc2" BNT_BARE, 11}, BNT_TAG, true,  BNT_ALL(QCBOR_SUCCESS), BNT_POS},
   {"tag 3, tag required",
      {"\xc3" BNT_BARE, 11}, BNT_TAG, false, BNT_ALL(QCBOR_SUCCESS), BNT_NEG},
   {"tag 2, optional tag",
      {"\xc2" BNT_BARE, 11}, BNT_OPT, true,  BNT_ALL(QCBOR_SUCCESS), BNT_POS},
   {"tag 3, optional tag",
      {"\xc3" BNT_BARE, 11}, BNT_OPT, false, BNT_ALL(QCBOR_SUCCESS), BNT_NEG},
   {"tag 2, but not a tag required",
      {"\xc2" BNT_BARE, 11}, BNT_NOT, true,  BNT_ALL(QCBOR_ERR_UNEXPECTED_TAG_NUMBER), BNT_NONE},
   {"tag 3, but not a tag required",
      {"\xc3" BNT_BARE, 11}, BNT_NOT, false, BNT_ALL(QCBOR_ERR_UNEXPECTED_TAG_NUMBER), BNT_NONE},
   {"tag 3, wrong type",
      {"\xc3\x61\x61", 3}, BNT_TAG, false, BNT_ALL(QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT), BNT_NONE},

   /* Additional tag numbers */
   {"255(3(bstr))",
      {"\xd8\xff\xc3" BNT_BARE, 13}, BNT_OPT, false,
      {QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER,
       QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
      BNT_NONE},
   {"255(3(bstr)), additional allowed",
      {"\xd8\xff\xc3" BNT_BARE, 13}, BNT_OPT | BNT_ADDL, false,
      {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED,
       QCBOR_SUCCESS, QCBOR_SUCCESS},
      BNT_NEG},
   {"3(255(bstr))",
      {"\xc3\xd8\xff" BNT_BARE, 13}, BNT_OPT, false,
      {QCBOR_ERR_UNPROCESSED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER,
       QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
      BNT_NONE},
   {"255(bstr), borrowed negative, additional allowed",
      {"\xd8\xff" BNT_BARE, 12}, BNT_NOT | BNT_ADDL, true,
      {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED,
       QCBOR_SUCCESS, QCBOR_SUCCESS},
      BNT_NEG},
   {"borrowed negative, additional allowed",
      {BNT_BARE, 10}, BNT_NOT | BNT_ADDL, true,
      {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED,
       QCBOR_SUCCESS, QCBOR_SUCCESS},
      BNT_NEG},

   /* Tag numbers on integers. This is an additional tag, or invalid
    * content for tag 2, never a big number. */
   {"255(5)",
      {"\xd8\xff\x05", 3}, BNT_OPT, true,
      {QCBOR_ERR_UNPROCESSED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER,
       QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
      BNT_NONE},
   {"255(5), additional allowed",
      {"\xd8\xff\x05", 3}, BNT_OPT | BNT_ADDL, true,
      {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED,
       QCBOR_SUCCESS, QCBOR_SUCCESS},
      false, {"\x05", 1}},
   {"5, additional allowed",
      {"\x05", 1}, BNT_TAG | BNT_ADDL, true,
      {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED,
       QCBOR_SUCCESS, QCBOR_SUCCESS},
      false, {"\x05", 1}},
   {"2(5)",
      {"\xc2\x05", 2}, BNT_OPT, true,
      {QCBOR_ERR_UNPROCESSED_TAG_NUMBER, QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT,
       QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
      BNT_NONE},
#endif /* ! QCBOR_DISABLE_TAGS */
};


int32_t BignumTagTest(void)
{
   const struct BignumTagTestCase *pTest;
   const uint32_t      uTestCount = (uint32_t)C_ARRAY_COUNT(BignumTagTestCases, struct BignumTagTestCase);
   uint32_t            uTestIndex;
   uint32_t            uSubTest;
   int                 nConfig;
   int                 nInMap;
   QCBORDecodeContext  DCtx;
   QCBORError          uErr;
   UsefulBufC          BigNumber;
   UsefulBufC          Input;
   UsefulOutBuf        UOB;
   bool                bIsNegative;
   enum QCBORDecodeTagReq uTagReq;
   UsefulBuf_MAKE_STACK_UB(BigNumberBuf, 20);
   UsefulBuf_MAKE_STACK_UB(InputBuf, 20);

   for(uTestIndex = 0; uTestIndex < uTestCount; uTestIndex++) {
      pTest   = &BignumTagTestCases[uTestIndex];
      uTagReq = (enum QCBORDecodeTagReq)pTest->nTagReq;

      for(nConfig = 0; nConfig < TAG_CONFIG_COUNT; nConfig++) {
         for(nInMap = 0; nInMap < 2; nInMap++) {
            uSubTest    = (uint32_t)(nConfig * 100 + nInMap * 10);
            BigNumber   = NULLUsefulBufC;
            bIsNegative = pTest->bNegativeIn;

            if(nInMap) {
               /* The same thing, but as the value of label 1 in a map */
               UsefulOutBuf_Init(&UOB, InputBuf);
               UsefulOutBuf_AppendData(&UOB, "\xa1\x01", 2);
               UsefulOutBuf_AppendUsefulBuf(&UOB, pTest->Input);
               Input = UsefulOutBuf_OutUBuf(&UOB);

               TagTestInit(&DCtx, Input, nConfig);
               QCBORDecode_EnterMap(&DCtx, NULL);
               QCBORDecode_GetTBigNumberInMapN(&DCtx, 1, uTagReq, BigNumberBuf, &BigNumber, &bIsNegative);
            } else {
               TagTestInit(&DCtx, pTest->Input, nConfig);
               QCBORDecode_GetTBigNumber(&DCtx, uTagReq, BigNumberBuf, &BigNumber, &bIsNegative);
            }

            uErr = QCBORDecode_GetError(&DCtx);
            if(uErr != pTest->uErr[nConfig]) {
               return MakeTestResultCode(uTestIndex, uSubTest + 1, uErr);
            }
            if(uErr != QCBOR_SUCCESS) {
               continue;
            }
            if(bIsNegative != pTest->bNegativeOut) {
               return MakeTestResultCode(uTestIndex, uSubTest + 2, uErr);
            }
            if(UsefulBuf_Compare(BigNumber, pTest->BigNumber)) {
               return MakeTestResultCode(uTestIndex, uSubTest + 3, uErr);
            }
         }
      }
   }

   /* QCBORDecode_GetTBigNumberRaw() doesn't do the offset of one for
    * negative numbers, and doesn't do integers. */
   for(nConfig = 0; nConfig < TAG_CONFIG_COUNT; nConfig++) {
      uSubTest = (uint32_t)(nConfig * 100);

#ifndef QCBOR_DISABLE_TAGS
      bIsNegative = false;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc3\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS ||
         !bIsNegative ||
         UsefulBuf_Compare(BigNumber, UsefulBuf_FROM_SZ_LITERAL("\x01\x02\x03\x04\x05\x06\x07\x08\x09"))) {
         return MakeTestResultCode(1000, uSubTest + 1, uErr);
      }

      bIsNegative = true;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc2\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS ||
         bIsNegative ||
         UsefulBuf_Compare(BigNumber, UsefulBuf_FROM_SZ_LITERAL("\x01\x02\x03\x04\x05\x06\x07\x08\x09"))) {
         return MakeTestResultCode(1000, uSubTest + 2, uErr);
      }
#endif /* ! QCBOR_DISABLE_TAGS */

      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS ||
         UsefulBuf_Compare(BigNumber, UsefulBuf_FROM_SZ_LITERAL("\x01\x02\x03\x04\x05\x06\x07\x08\x09"))) {
         return MakeTestResultCode(1000, uSubTest + 3, uErr);
      }

      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\x05"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr == QCBOR_SUCCESS) {
         return MakeTestResultCode(1000, uSubTest + 4, uErr);
      }

      /* For borrowed content the sign is an input, the same as
       * QCBORDecode_GetTBigNumber(). It is echoed back as the output. */
      bIsNegative = true;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS ||
         !bIsNegative ||
         UsefulBuf_Compare(BigNumber, UsefulBuf_FROM_SZ_LITERAL("\x01\x02\x03\x04\x05\x06\x07\x08\x09"))) {
         return MakeTestResultCode(1000, uSubTest + 5, uErr);
      }

      bIsNegative = false;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS || bIsNegative) {
         return MakeTestResultCode(1000, uSubTest + 6, uErr);
      }

      bIsNegative = true;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS || !bIsNegative) {
         return MakeTestResultCode(1000, uSubTest + 7, uErr);
      }

#ifndef QCBOR_DISABLE_TAGS
      /* With an optional tag, a tag number overrides the input sign */
      bIsNegative = true;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc2\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS || bIsNegative) {
         return MakeTestResultCode(1000, uSubTest + 8, uErr);
      }

      bIsNegative = false;
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc3\x49\x01\x02\x03\x04\x05\x06\x07\x08\x09"), nConfig);
      QCBORDecode_GetTBigNumberRaw(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &BigNumber, &bIsNegative);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS || !bIsNegative) {
         return MakeTestResultCode(1000, uSubTest + 9, uErr);
      }
#endif /* ! QCBOR_DISABLE_TAGS */
   }

   return 0;
}


#ifndef QCBOR_DISABLE_TAGS

/* In QCBOR v2 the caller can consume tag numbers before decoding an item
 * with a function that takes a tag requirement. Tag numbers that have
 * been consumed no longer count. All others still do. This isn't for v1
 * mode where the caller doesn't consume tag numbers.
 *
 * The arrays of two are indexed by TAG_CONFIG_V2, no tag decoders
 * installed, and TAG_CONFIG_V2_DECODERS. */
struct TagConsumeTestCase {
   const char            *szDescription;
   UsefulBufC             Input;
   int                    nConsume;      /* Number of tag numbers to consume */
   uint64_t               uTagNumber[2]; /* Expected last tag number consumed */
   bool                   bBigNumber;    /* Get a big number, not an epoch date */
   enum QCBORDecodeTagReq uTagReq;
   QCBORError             uErr[2];
};

static const struct TagConsumeTestCase TagConsumeTestCases[] = {
   {"255(1(3)), consume 255",
      {"\xd8\xff\xc1\x03", 4}, 1, {255, 255},
      false, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_SUCCESS, QCBOR_SUCCESS}},

   {"255(3), consume 255, tag required",
      {"\xd8\xff\x03", 3}, 1, {255, 255},
      false, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_ERR_MISSING_TAG_NUMBER, QCBOR_ERR_MISSING_TAG_NUMBER}},

   {"255(3), consume 255, borrowed content",
      {"\xd8\xff\x03", 3}, 1, {255, 255},
      false, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
      {QCBOR_SUCCESS, QCBOR_SUCCESS}},

   {"255(254(1(3))), consume only 255",
      {"\xd8\xff\xd8\xfe\xc1\x03", 6}, 1, {255, 255},
      false, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER}},

   {"255(254(1(3))), consume 255 and 254",
      {"\xd8\xff\xd8\xfe\xc1\x03", 6}, 2, {254, 254},
      false, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_SUCCESS, QCBOR_SUCCESS}},

   /* Without decoders, consuming the 1 leaves borrowed content. With
    * them, the decoder has already processed the 1, so there is nothing
    * left to consume. */
   {"1(3), consume 1",
      {"\xc1\x03", 2}, 1, {1, CBOR_TAG_INVALID64},
      false, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_ERR_MISSING_TAG_NUMBER, QCBOR_SUCCESS}},
   
   {"1(3), consume 1, not a tag",
      {"\xc1\x03", 2}, 1, {1, CBOR_TAG_INVALID64},
      false, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
      {QCBOR_SUCCESS, QCBOR_ERR_UNEXPECTED_TAG_NUMBER}},

   /* Integers for big numbers have their own check for tag numbers */
   {"255(5) as a big number, consume 255",
      {"\xd8\xff\x05", 3}, 1, {255, 255},
      true, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_SUCCESS, QCBOR_SUCCESS}},

   {"255(254(5)) as a big number, consume only 255",
      {"\xd8\xff\xd8\xfe\x05", 5}, 1, {255, 255},
      true, QCBOR_TAG_REQUIREMENT_TAG,
      {QCBOR_ERR_UNPROCESSED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER}},
};


int32_t TagConsumeTest(void)
{
   const struct TagConsumeTestCase *pTest;
   const uint32_t     uTestCount = (uint32_t)C_ARRAY_COUNT(TagConsumeTestCases, struct TagConsumeTestCase);
   uint32_t           uTestIndex;
   uint32_t           uSubTest;
   int                nConfig;
   int                nInMap;
   int                i;
   QCBORDecodeContext DCtx;
   QCBORError         uErr;
   UsefulOutBuf       UOB;
   UsefulBufC         BigNumber;
   uint64_t           uTagNumber;
   int64_t            nTime;
   bool               bIsNegative;
   UsefulBuf_MAKE_STACK_UB(BigNumberBuf, 20);
   UsefulBuf_MAKE_STACK_UB(InputBuf, 20);

   for(uTestIndex = 0; uTestIndex < uTestCount; uTestIndex++) {
      pTest = &TagConsumeTestCases[uTestIndex];

      if(uTestIndex == 5) {
         uErr = 99; // For break point
      }

      for(nConfig = TAG_CONFIG_V2; nConfig <= TAG_CONFIG_V2_DECODERS; nConfig++) {
         for(nInMap = 0; nInMap < 2; nInMap++) {
            uSubTest   = (uint32_t)(nConfig * 100 + nInMap * 10);
            uTagNumber = 0;
            nTime      = 0;

            if(nInMap) {
               /* The same thing, but as the value of label 1 in a map */
               UsefulOutBuf_Init(&UOB, InputBuf);
               UsefulOutBuf_AppendData(&UOB, "\xa1\x01", 2);
               UsefulOutBuf_AppendUsefulBuf(&UOB, pTest->Input);
               TagTestInit(&DCtx, UsefulOutBuf_OutUBuf(&UOB), nConfig);
               QCBORDecode_EnterMap(&DCtx, NULL);
               for(i = 0; i < pTest->nConsume; i++) {
                  QCBORDecode_GetNextTagNumberInMapN(&DCtx, 1, &uTagNumber);
               }
               if(pTest->bBigNumber) {
                  QCBORDecode_GetTBigNumberInMapN(&DCtx, 1, pTest->uTagReq, BigNumberBuf, &BigNumber, &bIsNegative);
               } else {
                  QCBORDecode_GetTEpochDateInMapN(&DCtx, 1, pTest->uTagReq, &nTime);
               }
            } else {
               TagTestInit(&DCtx, pTest->Input, nConfig);
               for(i = 0; i < pTest->nConsume; i++) {
                  QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
               }
               if(pTest->bBigNumber) {
                  QCBORDecode_GetTBigNumber(&DCtx, pTest->uTagReq, BigNumberBuf, &BigNumber, &bIsNegative);
               } else {
                  QCBORDecode_GetTEpochDate(&DCtx, pTest->uTagReq, &nTime);
               }
            }

            uErr = QCBORDecode_GetError(&DCtx);
            if(uTagNumber != pTest->uTagNumber[nConfig]) {
               return MakeTestResultCode(uTestIndex, uSubTest + 1, uErr);
            }
            if(uErr != pTest->uErr[nConfig]) {
               return MakeTestResultCode(uTestIndex, uSubTest + 2, uErr);
            }
            if(uErr == QCBOR_SUCCESS && !pTest->bBigNumber && nTime != 3) {
               return MakeTestResultCode(uTestIndex, uSubTest + 3, uErr);
            }
         }
      }
   }

   /* Consuming a tag number on one item must not affect the next item.
    * This is [255(1(3)), 255(1(4))] with only the first 255 consumed. */
   for(nConfig = TAG_CONFIG_V2; nConfig <= TAG_CONFIG_V2_DECODERS; nConfig++) {
      TagTestInit(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\x82\xd8\xff\xc1\x03\xd8\xff\xc1\x04"), nConfig);
      QCBORDecode_EnterArray(&DCtx, NULL);
      QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
      QCBORDecode_GetTEpochDate(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &nTime);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(100, (uint32_t)nConfig * 10 + 1, uErr);
      }
      QCBORDecode_GetTEpochDate(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &nTime);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != (nConfig == TAG_CONFIG_V2 ? QCBOR_ERR_UNEXPECTED_TAG_NUMBER :
                                             QCBOR_ERR_UNPROCESSED_TAG_NUMBER)) {
         return MakeTestResultCode(100, (uint32_t)nConfig * 10 + 2, uErr);
      }
   }

   return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS */


static int32_t CheckItemWithIntLabel(QCBORDecodeContext *pCtx,
                                 uint8_t uDataType,
                                 uint8_t uNestingLevel,
                                 uint8_t uNextNest,
                                 int64_t nLabel,
                                 QCBORItem *pItem)
{
   QCBORItem Item;
   QCBORError nCBORError;

   if((nCBORError = QCBORDecode_GetNext(pCtx, &Item))) return -1;
   if(Item.uDataType != uDataType) return -1;
   if(uNestingLevel > 0) {
      if(Item.uLabelType != QCBOR_TYPE_INT64) {
         return -1;
      }
      if(Item.label.int64 != nLabel) {
         return -1;
      }

   }
   if(Item.uNestingLevel != uNestingLevel) return -1;
   if(Item.uNextNestLevel != uNextNest) return -1;

   if(pItem) {
      *pItem = Item;
   }
   return 0;
}

// Same code checks definite and indefinite length versions of the map
static int32_t CheckCSRMaps(QCBORDecodeContext *pDC)
{
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_MAP, 0, 1, 0, NULL)) return -1;

   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_MAP, 1, 2, -23, NULL)) return -2;

   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_MAP, 2, 3, -20, NULL)) return -3;

   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_TEXT_STRING, 3, 3, -18, NULL)) return -4;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_TEXT_STRING, 3, 3, -17, NULL)) return -5;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_TEXT_STRING, 3, 3, -15, NULL)) return -6;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_TEXT_STRING, 3, 3, -16, NULL)) return -7;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_TEXT_STRING, 3, 2, -14, NULL)) return -8;

   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_MAP, 2, 3, -19, NULL)) return -9;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_MAP, 3, 4, -11, NULL)) return -10;

   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_INT64, 4, 3, -9, NULL)) return -11;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_BYTE_STRING, 3, 1, -10, NULL)) return -12;

   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_MAP, 1, 2, -22, NULL)) return -13;
   if(CheckItemWithIntLabel(pDC, QCBOR_TYPE_INT64, 2, 0, -5, NULL)) return -14;

   if(QCBORDecode_Finish(pDC)) return -20;

   return 0;
}


/*
{
    -23: {
        -20: {
            -18: "Organization",
            -17: "SSG",
            -15: "Confusion",
            -16: "San Diego",
            -14: "US"
        },
        -19: {
            -11: {
                -9: -7
            },
            -10: '\u0001\u0002\u0003\u0004\u0005\u0006\a\b\t\n'
        }
    },
    -22: {
        -5: -3
    }
}
*/
static const uint8_t spCSRInput[] = {
   0xa2, 0x36, 0xa2, 0x33, 0xa5, 0x31, 0x6c, 0x4f,
   0x72, 0x67, 0x61, 0x6e, 0x69, 0x7a, 0x61, 0x74,
   0x69, 0x6f, 0x6e, 0x30, 0x63, 0x53, 0x53, 0x47,
   0x2e, 0x69, 0x43, 0x6f, 0x6e, 0x66, 0x75, 0x73,
   0x69, 0x6f, 0x6e, 0x2f, 0x69, 0x53, 0x61, 0x6e,
   0x20, 0x44, 0x69, 0x65, 0x67, 0x6f, 0x2d, 0x62,
   0x55, 0x53, 0x32, 0xa2, 0x2a, 0xa1, 0x28, 0x26,
   0x29, 0x4a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
   0x07, 0x08, 0x09, 0x0a, 0x35, 0xa1, 0x24, 0x22};

// Same map as above, but using indefinite lengths
static const uint8_t spCSRInputIndefLen[] = {
   0xbf, 0x36, 0xbf, 0x33, 0xbf, 0x31, 0x6c, 0x4f,
   0x72, 0x67, 0x61, 0x6e, 0x69, 0x7a, 0x61, 0x74,
   0x69, 0x6f, 0x6e, 0x30, 0x63, 0x53, 0x53, 0x47,
   0x2e, 0x69, 0x43, 0x6f, 0x6e, 0x66, 0x75, 0x73,
   0x69, 0x6f, 0x6e, 0x2f, 0x69, 0x53, 0x61, 0x6e,
   0x20, 0x44, 0x69, 0x65, 0x67, 0x6f, 0x2d, 0x62,
   0x55, 0x53, 0xff, 0x32, 0xbf, 0x2a, 0xbf, 0x28,
   0x26, 0xff, 0x29, 0x4a, 0x01, 0x02, 0x03, 0x04,
   0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0xff, 0xff,
   0x35, 0xbf, 0x24, 0x22, 0xff, 0xff};


int32_t NestedMapTest(void)
{
   QCBORDecodeContext DCtx;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRInput),
                    QCBOR_DECODE_MODE_NORMAL);

   return CheckCSRMaps(&DCtx);
}



int32_t StringDecoderModeFailTest(void)
{
   QCBORDecodeContext DCtx;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRInput),
                    QCBOR_DECODE_MODE_MAP_STRINGS_ONLY);

   QCBORItem Item;
   QCBORError nCBORError;

   if(QCBORDecode_GetNext(&DCtx, &Item)) {
      return -1;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP) {
      return -2;
   }

   nCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(nCBORError != QCBOR_ERR_MAP_LABEL_TYPE) {
      return -3;
   }

   return 0;
}



int32_t NestedMapTestIndefLen(void)
{
   QCBORDecodeContext DCtx;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRInputIndefLen),
                    QCBOR_DECODE_MODE_NORMAL);

   return CheckCSRMaps(&DCtx);
}



static UsefulBufC make_nested_indefinite_arrays(int n, UsefulBuf Storage)
{
   UsefulOutBuf UOB;
   UsefulOutBuf_Init(&UOB, Storage);

   int i;
   for(i = 0; i < n; i++) {
      UsefulOutBuf_AppendByte(&UOB, 0x9f);
   }

   for(i = 0; i < n; i++) {
      UsefulOutBuf_AppendByte(&UOB, 0xff);
   }
   return UsefulOutBuf_OutUBuf(&UOB);
}


static int32_t parse_indeflen_nested(UsefulBufC Nested, int nNestLevel)
{
   QCBORDecodeContext DC;
   QCBORDecode_Init(&DC, Nested, 0);

   int j;
   for(j = 0; j < nNestLevel; j++) {
      QCBORItem Item;
      QCBORError nReturn = QCBORDecode_GetNext(&DC, &Item);
      if(j >= QCBOR_MAX_ARRAY_NESTING) {
         // Should be in error
         if(nReturn != QCBOR_ERR_DECODE_NESTING_TOO_DEEP) {
            return -4;
         } else {
            return 0; // Decoding doesn't recover after an error
         }
      } else {
         // Should be no error
         if(nReturn) {
            return -9; // Should not have got an error
         }
      }
      if(Item.uDataType != QCBOR_TYPE_ARRAY) {
         return -7;
      }
   }
   QCBORError nReturn = QCBORDecode_Finish(&DC);
   if(nReturn) {
      return -3;
   }
   return 0;
}


int32_t IndefiniteLengthNestTest(void)
{
   #define EXTRA_DEPTH 4
   UsefulBuf_MAKE_STACK_UB(Storage, (QCBOR_MAX_MAX_ARRAY_NESTING + EXTRA_DEPTH) * 2);
   int                     i;
   UsefulBufC              Nested;
   int                     nReturn;

   for(i=1; i < QCBOR_MAX_ARRAY_NESTING+EXTRA_DEPTH; i++) {
      Nested = make_nested_indefinite_arrays(i, Storage);
      if(UsefulBuf_IsNULLC(Nested)) {
         return 999;
      }
      nReturn = parse_indeflen_nested(Nested, i);
      if(nReturn) {
         return nReturn;
      }
   }
   return 0;
}

// [1, [2, 3]]
static const uint8_t spIndefiniteArray[]     = {0x9f, 0x01, 0x82, 0x02, 0x03, 0xff};
// No closing break
static const uint8_t spIndefiniteArrayBad1[] = {0x9f};
// Not enough closing breaks
static const uint8_t spIndefiniteArrayBad2[] = {0x9f, 0x9f, 0x02, 0xff};
// Too many closing breaks
static const uint8_t spIndefiniteArrayBad3[] = {0x9f, 0x02, 0xff, 0xff};
// Unclosed indeflen inside def len
static const uint8_t spIndefiniteArrayBad4[] = {0x81, 0x9f};
// confused tag
static const uint8_t spIndefiniteArrayBad5[] = {0x9f, 0xd1, 0xff};

int32_t IndefiniteLengthArrayMapTest(void)
{
   QCBORError nResult;
   // --- first test -----
    UsefulBufC IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteArray);

    // Decode it and see if it is OK
    QCBORDecodeContext DC;
    QCBORItem Item;
    QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

    QCBORDecode_GetNext(&DC, &Item);

    if(Item.uDataType != QCBOR_TYPE_ARRAY ||
       Item.uNestingLevel != 0 ||
       Item.uNextNestLevel != 1) {
       return -111;
    }

    QCBORDecode_GetNext(&DC, &Item);
    if(Item.uDataType != QCBOR_TYPE_INT64 ||
       Item.uNestingLevel != 1 ||
       Item.uNextNestLevel != 1) {
        return -2;
    }

    QCBORDecode_GetNext(&DC, &Item);
    if(Item.uDataType != QCBOR_TYPE_ARRAY ||
       Item.uNestingLevel != 1 ||
       Item.uNextNestLevel != 2) {
        return -3;
    }

    QCBORDecode_GetNext(&DC, &Item);
    if(Item.uDataType != QCBOR_TYPE_INT64 ||
       Item.uNestingLevel != 2 ||
       Item.uNextNestLevel != 2) {
        return -4;
    }

    QCBORDecode_GetNext(&DC, &Item);
    if(Item.uDataType != QCBOR_TYPE_INT64 ||
       Item.uNestingLevel != 2 ||
       Item.uNextNestLevel != 0) {
        return -5;
    }

    if(QCBORDecode_Finish(&DC)) {
        return -6;
    }

   // --- next test -----
   IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteArrayBad1);

   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -7;
   }

   nResult = QCBORDecode_Finish(&DC);
   if(nResult != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
      return -8;
   }


   // --- next test -----
   IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteArrayBad2);

   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -9;
   }

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -10;
   }

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_INT64) {
      return -11;
   }

   nResult = QCBORDecode_Finish(&DC);
   if(nResult != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
      return -12;
   }


   // --- next test -----
   IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteArrayBad3);

   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -13;
   }

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult != QCBOR_SUCCESS) {
      return -14;
   }

   nResult = QCBORDecode_GetNext(&DC, &Item);
    if(nResult != QCBOR_ERR_BAD_BREAK) {
       return -140;
    }


   // --- next test -----
   IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteArrayBad4);

   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -15;
   }

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -16;
   }

   nResult = QCBORDecode_Finish(&DC);
   if(nResult != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
      return -17;
   }

   // --- next test -----
   IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteArrayBad5);

   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DC);

   nResult = QCBORDecode_GetNext(&DC, &Item);

#ifndef QCBOR_DISABLE_TAGS
   if(nResult || Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -18;
   }

   nResult = QCBORDecode_GetNext(&DC, &Item);
   if(nResult != QCBOR_ERR_BAD_BREAK) {
      return -19;
   }
#else /* QCBOR_DISABLE_TAGS */
   if(nResult != QCBOR_ERR_TAGS_DISABLED) {
      return -20;
   }
#endif /* QCBOR_DISABLE_TAGS */

    return 0;
}


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS

static const uint8_t spIndefiniteLenString[] = {
   0x81, // Array of length one
   0x7f, // text string marked with indefinite length
   0x65, 0x73, 0x74, 0x72, 0x65, 0x61, // first segment
   0x64, 0x6d, 0x69, 0x6e, 0x67, // second segment
   0xff // ending break
};

static const uint8_t spIndefiniteLenStringBad2[] = {
   0x81, // Array of length one
   0x7f, // text string marked with indefinite length
   0x65, 0x73, 0x74, 0x72, 0x65, 0x61, // first segment
   0x44, 0x6d, 0x69, 0x6e, 0x67, // second segment of wrong type
   0xff // ending break
};

static const uint8_t spIndefiniteLenStringBad3[] = {
   0x81, // Array of length one
   0x7f, // text string marked with indefinite length
   0x01, 0x02, // Not a string
   0xff // ending break
};

static const uint8_t spIndefiniteLenStringBad4[] = {
   0x81, // Array of length one
   0x7f, // text string marked with indefinite length
   0x65, 0x73, 0x74, 0x72, 0x65, 0x61, // first segment
   0x64, 0x6d, 0x69, 0x6e, 0x67, // second segment
   // missing end of string
};

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
static const uint8_t spIndefiniteLenStringLabel[] = {
   0xa1, // Array of length one
   0x7f, // text string marked with indefinite length
   0x65, 0x73, 0x74, 0x72, 0x75, 0x75, // first segment
   0x64, 0x6d, 0x69, 0x6e, 0x67, // second segment
   0xff, // ending break
   0x01 // integer being labeled.
};
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

/**
 Make an indefinite length string

 @param Storage Storage for string, must be 144 bytes in size
 @return The indefinite length string

 This makes an array with one indefinite length string that has 7 chunks
 from size of 1 byte up to 64 bytes.
 */
static UsefulBufC MakeIndefiniteBigBstr(UsefulBuf Storage)
{
   UsefulOutBuf UOB;

   UsefulOutBuf_Init(&UOB, Storage);
   UsefulOutBuf_AppendByte(&UOB, 0x81);
   UsefulOutBuf_AppendByte(&UOB, 0x5f);

   uint8_t uStringByte = 0;
   // Use of type int is intentional
   for(int uChunkSize = 1; uChunkSize <= 128; uChunkSize *= 2) {
      // Not using preferred encoding here, but that is OK.
      UsefulOutBuf_AppendByte(&UOB, 0x58);
      UsefulOutBuf_AppendByte(&UOB, (uint8_t)uChunkSize);
      for(int j = 0; j < uChunkSize; j++) {
         UsefulOutBuf_AppendByte(&UOB, uStringByte);
         uStringByte++;
      }
   }
   UsefulOutBuf_AppendByte(&UOB, 0xff);

   return UsefulOutBuf_OutUBuf(&UOB);
}

static int CheckBigString(UsefulBufC BigString)
{
   if(BigString.len != 255) {
      return 1;
   }

   for(uint8_t i = 0; i < 255; i++){
      if(((const uint8_t *)BigString.ptr)[i] != i) {
         return 1;
      }
   }
   return 0;
}


int32_t IndefiniteLengthStringTest(void)
{
   QCBORDecodeContext DC;
   QCBORItem Item;
   // big enough for MakeIndefiniteBigBstr() + MemPool overhead
   UsefulBuf_MAKE_STACK_UB(MemPool, 350);

   // --- Simple normal indefinite length string ------
   UsefulBufC IndefLen = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteLenString);
   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

   if(QCBORDecode_SetMemPool(&DC, MemPool, false)) {
      return -1;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -2;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY || Item.uDataAlloc) {
      return -3;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -4;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING || !Item.uDataAlloc) {
      return -5;
   }
   if(QCBORDecode_Finish(&DC)) {
      return -6;
   }

   // ----- types mismatch ---
   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteLenStringBad2),
                    QCBOR_DECODE_MODE_NORMAL);

   if(QCBORDecode_SetMemPool(&DC,  MemPool, false)) {
      return -7;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -8;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -9;
   }

   if(QCBORDecode_GetNext(&DC, &Item) != QCBOR_ERR_INDEFINITE_STRING_CHUNK) {
      return -10;
   }

   // ----- not a string ---
   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteLenStringBad3),
                    QCBOR_DECODE_MODE_NORMAL);

   if(QCBORDecode_SetMemPool(&DC,  MemPool, false)) {
      return -11;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -12;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -13;
   }

   if(QCBORDecode_GetNext(&DC, &Item) != QCBOR_ERR_INDEFINITE_STRING_CHUNK) {
      return -14;
   }

   // ----- no end -----
   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteLenStringBad4),
                    QCBOR_DECODE_MODE_NORMAL);

   if(QCBORDecode_SetMemPool(&DC,  MemPool, false)) {
      return -15;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -16;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -17;
   }

   if(QCBORDecode_GetNext(&DC, &Item) != QCBOR_ERR_HIT_END) {
      return -18;
   }

   // ------ Don't set a string allocator and see an error -----
   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);

   QCBORDecode_GetNext(&DC, &Item);
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -19;
   }

   if(QCBORDecode_GetNext(&DC, &Item) != QCBOR_ERR_NO_STRING_ALLOCATOR) {
      return -20;
   }

   // ----- Mempool is way too small -----
   UsefulBuf_MAKE_STACK_UB(MemPoolTooSmall, QCBOR_DECODE_MIN_MEM_POOL_SIZE-1);

   QCBORDecode_Init(&DC, IndefLen, QCBOR_DECODE_MODE_NORMAL);
   if(!QCBORDecode_SetMemPool(&DC,  MemPoolTooSmall, false)) {
      return -21;
   }

   // ----- Mempool is way too small -----
   UsefulBuf_MAKE_STACK_UB(BigIndefBStrStorage, 290);
   const UsefulBufC BigIndefBStr = MakeIndefiniteBigBstr(BigIndefBStrStorage);

   // 80 is big enough for MemPool overhead, but not BigIndefBStr
   UsefulBuf_MAKE_STACK_UB(MemPoolSmall, 80);

   QCBORDecode_Init(&DC, BigIndefBStr, QCBOR_DECODE_MODE_NORMAL);
   if(QCBORDecode_SetMemPool(&DC,  MemPoolSmall, false)) {
      return -22;
   }

   QCBORDecode_GetNext(&DC, &Item);
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return -23;
   }
   if(QCBORDecode_GetNext(&DC, &Item) != QCBOR_ERR_STRING_ALLOCATE) {
      return -24;
   }

   // ---- big bstr -----
   QCBORDecode_Init(&DC, BigIndefBStr, QCBOR_DECODE_MODE_NORMAL);

   if(QCBORDecode_SetMemPool(&DC,  MemPool, false)) {
      return -25;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -26;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY || Item.uDataAlloc) {
      return -26;
   }

   if(QCBORDecode_GetNext(&DC, &Item)) {
      return -27;
   }
   if(Item.uDataType != QCBOR_TYPE_BYTE_STRING || !Item.uDataAlloc || Item.uNestingLevel != 1) {
      return -28;
   }
   if(CheckBigString(Item.val.string)) {
      return -3;
   }
   if(QCBORDecode_Finish(&DC)) {
      return -29;
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   // --- label is an indefinite length string ------
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefiniteLenStringLabel), QCBOR_DECODE_MODE_NORMAL);

   if(QCBORDecode_SetMemPool(&DC,  MemPool, false)) {
      return -30;
   }

   QCBORDecode_GetNext(&DC, &Item);
   if(Item.uDataType != QCBOR_TYPE_MAP) {
      return -31;
   }

   if(QCBORDecode_GetNext(&DC, &Item)){
      return -32;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.uDataAlloc || !Item.uLabelAlloc ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("struuming"))) {
      return -33;
   }

   if(QCBORDecode_Finish(&DC)) {
      return -34;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   return 0;
}


int32_t AllocAllStringsTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORError         uErr;
   QCBORItem          Item;
   UsefulBuf          BadPool;
   UsefulBuf_MAKE_STACK_UB(Pool, sizeof(spCSRInput) + QCBOR_DECODE_MIN_MEM_POOL_SIZE);


   /* First test, use the "CSRMap" as easy input and checking */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRInput),
                    QCBOR_DECODE_MODE_NORMAL);


   uErr = QCBORDecode_SetMemPool(&DCtx, Pool, 1); /* Turn on copying. */
   if(uErr) {
      return -1;
   }

   if(CheckCSRMaps(&DCtx)) {
      return -2;
   }


   /* Test with request all strings be allocated, but provide no allocator */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FromSZ("\x41\x40"),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_SetUpAllocator(&DCtx, NULL, NULL, true);
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_STRING_ALLOCATOR) {
      return 55;
   }

   /* Test with a mempool that is too big */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRInput),
                    QCBOR_DECODE_MODE_NORMAL);
   BadPool = Pool;
   BadPool.len = UINT64_MAX;
   uErr = QCBORDecode_SetMemPool(&DCtx, BadPool, 1);
   if(uErr != QCBOR_ERR_MEM_POOL_SIZE) {
      return 66;
   }


#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   // Next parse, save pointers to a few strings, destroy original and
   // see all is OK.
   UsefulBuf_MAKE_STACK_UB(CopyOfStorage, sizeof(pValidMapEncoded) + QCBOR_DECODE_MIN_MEM_POOL_SIZE);
   const UsefulBufC CopyOf = UsefulBuf_Copy(CopyOfStorage, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded));

   QCBORDecode_Init(&DCtx, CopyOf, QCBOR_DECODE_MODE_NORMAL);
   UsefulBuf_Set(Pool, '/');
   QCBORDecode_SetMemPool(&DCtx, Pool, 1); // Turn on copying.

   QCBORItem Item1, Item2, Item3, Item4;
   if((uErr = QCBORDecode_GetNext(&DCtx, &Item1)))
      return (int32_t)uErr;
   if(Item1.uDataType != QCBOR_TYPE_MAP ||
      Item1.val.uCount != 3)
      return -3;
   if((uErr = QCBORDecode_GetNext(&DCtx, &Item1)))
      return (int32_t)uErr;
   if((uErr = QCBORDecode_GetNext(&DCtx, &Item2)))
      return (int32_t)uErr;
   if((uErr = QCBORDecode_GetNext(&DCtx, &Item3)))
      return (int32_t)uErr;
   if((uErr = QCBORDecode_GetNext(&DCtx, &Item4)))
      return (int32_t)uErr;

   UsefulBuf_Set(CopyOfStorage, '_');

   if(Item1.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item1.uDataType != QCBOR_TYPE_INT64 ||
      Item1.val.int64 != 42 ||
      Item1.uDataAlloc != 0 ||
      Item1.uLabelAlloc == 0 ||
      UsefulBufCompareToSZ(Item1.label.string, "first integer") ||
      Item1.label.string.ptr < Pool.ptr ||
      Item1.label.string.ptr > (const void *)((const uint8_t *)Pool.ptr + Pool.len)) {
      return -4;
   }


   if(Item2.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item2.label.string, "an array of two strings") ||
      Item2.uDataType != QCBOR_TYPE_ARRAY ||
      Item2.uDataAlloc != 0 ||
      Item2.uLabelAlloc == 0 ||
      Item2.val.uCount != 2)
      return -5;

   if(Item3.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item3.uDataAlloc == 0 ||
      Item3.uLabelAlloc != 0 ||
      UsefulBufCompareToSZ(Item3.val.string, "string1")) {
      return -6;
   }

   if(Item4.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item4.uDataAlloc == 0 ||
      Item4.uLabelAlloc != 0 ||
      UsefulBufCompareToSZ(Item4.val.string, "string2")) {
      return -7;
   }

   // Next parse with a pool that is too small
   UsefulBuf_MAKE_STACK_UB(SmallPool, QCBOR_DECODE_MIN_MEM_POOL_SIZE + 1);
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_SetMemPool(&DCtx, SmallPool, 1); // Turn on copying.
   if((uErr = QCBORDecode_GetNext(&DCtx, &Item1)))
      return -8;
   if(Item1.uDataType != QCBOR_TYPE_MAP ||
      Item1.val.uCount != 3) {
      return -9;
   }
   if(!(uErr = QCBORDecode_GetNext(&DCtx, &Item1))){
      if(!(uErr = QCBORDecode_GetNext(&DCtx, &Item2))) {
         if(!(uErr = QCBORDecode_GetNext(&DCtx, &Item3))) {
            uErr = QCBORDecode_GetNext(&DCtx, &Item4);
         }
      }
   }
   if(uErr != QCBOR_ERR_STRING_ALLOCATE) {
      return -10;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   return 0;
}


int32_t MemPoolTest(void)
{
   // Set up the decoder with a tiny bit of CBOR to parse because
   // nothing can be done with it unless that is set up.
   QCBORDecodeContext DC;
   const uint8_t pMinimalCBOR[] = {0xa0}; // One empty map
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pMinimalCBOR),0);

   // Set up an memory pool of 100 bytes
   // Then fish into the internals of the decode context
   // to get the allocator function so it can be called directly.
   // Also figure out how much pool is available for use
   // buy subtracting out the overhead.
   UsefulBuf_MAKE_STACK_UB(Pool, 100);
   QCBORError nError = QCBORDecode_SetMemPool(&DC, Pool, 0);
   if(nError) {
      return -9;
   }
   QCBORStringAllocate pAlloc = DC.StringAllocator.pfAllocator;
   void *pAllocCtx            = DC.StringAllocator.pAllocateCxt;
   size_t uAvailPool = Pool.len - QCBOR_DECODE_MIN_MEM_POOL_SIZE;

   // First test -- ask for one more byte than available and see failure
   UsefulBuf Allocated = (*pAlloc)(pAllocCtx, NULL, uAvailPool+1);
   if(!UsefulBuf_IsNULL(Allocated)) {
      return -1;
   }

   // Re do the set up for the next test that will do a successful alloc,
   // a fail, a free and then success
   QCBORDecode_SetMemPool(&DC, Pool, 0);
   pAlloc    = DC.StringAllocator.pfAllocator;
   pAllocCtx = DC.StringAllocator.pAllocateCxt;
   uAvailPool = Pool.len - QCBOR_DECODE_MIN_MEM_POOL_SIZE;

   // Allocate one byte less than available and see success
   Allocated = (pAlloc)(pAllocCtx, NULL, uAvailPool-1);
   if(UsefulBuf_IsNULL(Allocated)) { // expected to succeed
      return -2;
   }
   // Ask for some more and see failure
   UsefulBuf Allocated2 = (*pAlloc)(pAllocCtx, NULL, uAvailPool/2);
   if(!UsefulBuf_IsNULL(Allocated2)) { // expected to fail
      return -3;
   }
   // Free the first allocate, retry the second and see success
   (*pAlloc)(pAllocCtx, Allocated.ptr, 0); // Free
   Allocated = (*pAlloc)(pAllocCtx, NULL, uAvailPool/2);
   if(UsefulBuf_IsNULL(Allocated)) { // succeed because of the free
      return -4;
   }

   // Re do set up for next test that involves a successful alloc,
   // and a successful realloc and a failed realloc
   QCBORDecode_SetMemPool(&DC, Pool, 0);
   pAlloc    = DC.StringAllocator.pfAllocator;
   pAllocCtx = DC.StringAllocator.pAllocateCxt;

   // Allocate half the pool and see success
   Allocated = (*pAlloc)(pAllocCtx, NULL, uAvailPool/2);
   if(UsefulBuf_IsNULL(Allocated)) { // expected to succeed
      return -5;
   }
   // Reallocate to take up the whole pool and see success
   Allocated2 = (*pAlloc)(pAllocCtx, Allocated.ptr, uAvailPool);
   if(UsefulBuf_IsNULL(Allocated2)) {
      return -6;
   }
   // Make sure its the same pointer and the size is right
   if(Allocated2.ptr != Allocated.ptr || Allocated2.len != uAvailPool) {
      return -7;
   }
   // Try to allocate more to be sure there is failure after a realloc
   UsefulBuf Allocated3 = (*pAlloc)(pAllocCtx, Allocated.ptr, uAvailPool+1);
   if(!UsefulBuf_IsNULL(Allocated3)) {
      return -8;
   }

#if SIZE_MAX > UINT32_MAX
   /* The pool handles sizes only up to UINT32_MAX. Larger requests
    * must fail for both allocation and reallocation and must not
    * change the pool. 2^32 is used because it truncates to 0 as a
    * uint32_t. Only possible where size_t is wider than 32 bits.
    */
   QCBORDecode_SetMemPool(&DC, Pool, 0);
   pAlloc    = DC.StringAllocator.pfAllocator;
   pAllocCtx = DC.StringAllocator.pAllocateCxt;

   Allocated = (*pAlloc)(pAllocCtx, NULL, (size_t)UINT32_MAX + 1);
   if(!UsefulBuf_IsNULL(Allocated)) {
      return -10;
   }
   // The failed request left the pool empty, so all of it is available
   Allocated = (*pAlloc)(pAllocCtx, NULL, uAvailPool);
   if(UsefulBuf_IsNULL(Allocated) || Allocated.len != uAvailPool) {
      return -11;
   }
   Allocated2 = (*pAlloc)(pAllocCtx, Allocated.ptr, (size_t)UINT32_MAX + 1);
   if(!UsefulBuf_IsNULL(Allocated2)) {
      return -12;
   }
   /* The failed reallocation didn't change the existing one */
   Allocated2 = (*pAlloc)(pAllocCtx, NULL, 1);
   if(!UsefulBuf_IsNULL(Allocated2)) {
      return -13;
   }
#endif /* SIZE_MAX > UINT32_MAX */

   return 0;
}


/* Just enough of an allocator to test configuration of one */
static UsefulBuf AllocateTestFunction(void *pCtx, void *pOldMem, size_t uNewSize)
{
   (void)pOldMem; // unused variable

   if(uNewSize) {
      // Assumes the context pointer is the buffer and
      // nothing too big will ever be asked for.
      // This is only good for this basic test!
      return (UsefulBuf) {pCtx, uNewSize};
   } else {
      return NULLUsefulBuf;
   }
}


int32_t SetUpAllocatorTest(void)
{
   // Set up the decoder with a tiny bit of CBOR to parse because
   // nothing can be done with it unless that is set up.
   QCBORDecodeContext DC;
   const uint8_t pMinimalCBOR[] = {0x62, 0x48, 0x69}; // "Hi"
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pMinimalCBOR),0);

   uint8_t pAllocatorBuffer[50];

   // This is really just to test that this call works.
   // The full functionality of string allocators is tested
   // elsewhere with the MemPool internal allocator.
   QCBORDecode_SetUpAllocator(&DC, AllocateTestFunction, pAllocatorBuffer, 1);

   QCBORItem Item;
   if(QCBORDecode_GetNext(&DC, &Item) != QCBOR_SUCCESS) {
      return -1;
   }

   if(Item.uDataAlloc == 0 ||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.val.string.ptr != pAllocatorBuffer) {
      return -2;
   }

   if(QCBORDecode_Finish(&DC) != QCBOR_SUCCESS) {
      return -3;
   }

   return 0;
}
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */


#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
/* Exponent-and-mantissa test vectors for QCBOR v2.
 *
 * Conventions used in this table
 * -----------------------------
 * The DONT_CARE_XXX macros mark fields that carry no expectation for a
 * given row -- either because the getter is expected to fail, or because
 * the field is the unused arm of the mantissa union for that QCBOR type.
 * They are documentation: the test runner should skip comparing a value
 * whenever the row's expected error is not QCBOR_SUCCESS, rather than
 * relying on these values being unreachable.
 *
 * v2 returns the MAGNITUDE of a negative mantissa from the
 * ...BigMantissa() getters, with the sign carried separately in
 * pbMantissaIsNegative; CBOR's offset-of-one has already been applied.
 * The ...BigMantissaRaw() getters do NOT apply that offset: a positive
 * mantissa comes back as its value, and a negative one as the type 1 or
 * tag 3 content actually encoded, which is the magnitude minus one. The
 * GDFBR and GBFBR columns follow that contract.
 */

struct EaMTest {
   const char *szName;
   UsefulBufC  Input;
   uint8_t     uTagRequirement;
   bool        bHasTags;

   /* Expected values for GetNext */
   QCBORError  uExpectedErrorGN;
   uint8_t     uQCBORTypeGN;
   int64_t     nExponentGN;
   int64_t     nMantissaGN;
   uint64_t    uMantissaGU;
   UsefulBufC  MantissaGN;

   /* Expected values for GetTDecimalFraction */
   QCBORError  uExpectedErrorGDF;
   int64_t     nExponentGDF;
   int64_t     nMantissaGDF;

   /* Expected values for GetTDecimalFractionBigMantissa */
   QCBORError  uExpectedErrorGDFB;
   int64_t     nExponentGDFB;
   UsefulBufC  MantissaGDFB;
   bool        IsNegativeGDFB;

   /* Expected values for GetTDecimalFractionBigMantissaRaw */
   QCBORError  uExpectedErrorGDFBR;
   int64_t     nExponentGDFBR;
   UsefulBufC  MantissaGDFBR;
   bool        IsNegativeGDFBR;

   /* Expected values for GetTBigFloat */
   QCBORError  uExpectedErrorGBF;
   int64_t     nExponentGBF;
   int64_t     nMantissaGBF;

   /* Expected values for GetTBigFloatBigMantissa */
   QCBORError  uExpectedErrorGBFB;
   int64_t     nExponentGBFB;
   UsefulBufC  MantissaGBFB;
   bool        IsNegativeGBFB;

   /* Expected values for GetTBigFloatBigMantissaRaw */
   QCBORError  uExpectedErrorGBFBR;
   int64_t     nExponentGBFBR;
   UsefulBufC  MantissaGBFBR;
   bool        IsNegativeGBFBR;
};


#define DONT_CARE_INT64       INT64_MIN
#define DONT_CARE_UINT64      0   /* a U64 mantissa is always > INT64_MAX */
#define DONT_CARE_BYTE_STRING {(const uint8_t []){0x00}, 1}
#define DONT_CARE_TYPE        QCBOR_TYPE_NONE
#define DONT_CARE_BOOL        false


static const struct EaMTest pEaMTests[] = {
   {
      "1. Untagged pair (decimal fraction (0.3) or big float (1.5)), no tag required",
      {(const uint8_t []){0x82, 0x20, 0x03}, 3},
      QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
      false,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_ARRAY,
      DONT_CARE_INT64,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      3,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x03}, 1},
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x03}, 1},
      false,

      QCBOR_SUCCESS, /* for GetTBigFloat */
      -1,
      3,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      -1,
      {(const uint8_t []){0x03}, 1},
      false,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      -1,
      {(const uint8_t []){0x03}, 1},
      false
   },
   {
      "2. Untagged pair (decimal fraction (0.3) or big float (1.5)), tag required",
      {(const uint8_t []){0x82, 0x20, 0x03}, 3},
      QCBOR_TAG_REQUIREMENT_TAG,
      false,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_ARRAY,
      DONT_CARE_INT64,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "3. Tagged 0.3 decimal fraction, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20, 0x03}, 4},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION,
      -1,
      3,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      3,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x03}, 1},
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x03}, 1},
      false,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "4. Tagged 100 * 2^300 big float, tag 5 optional",
      {(const uint8_t []){0xC5, 0x82, 0x19, 0x01, 0x2C, 0x18, 0x64}, 7},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT,
      300,
      100,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_SUCCESS, /* for GetTBigFloat */
      300,
      100,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      300,
      {(const uint8_t []){0x64}, 1},
      false,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      300,
      {(const uint8_t []){0x64}, 1},
      false
   },
   {
      "5. Tagged 4([-20, 4759477275222530853136]) decimal fraction, tag 4 required",
      {(const uint8_t []){0xC4, 0x82, 0x33,
                          0xC2, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 15},
      QCBOR_TAG_REQUIREMENT_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM,
      -20,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -20,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -20,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},
      false,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "6. Error: Mantissa and exponent inside a Mantissa and exponent",
      {(const uint8_t []){0xC4, 0x82, 0x33,
                          0xC5, 0x82, 0x19, 0x01, 0x2C, 0x18, 0x64}, 10},
      QCBOR_TAG_REQUIREMENT_TAG,
      true,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetNext */
      DONT_CARE_TYPE,
      DONT_CARE_INT64,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "7. Tagged 5([-20, 4294967295]) big float, bignum mantissa, tag 5 required",
      {(const uint8_t []){0xC5, 0x82, 0x33,
                          0xC2, 0x44, 0xff, 0xff, 0xff, 0xff}, 9},
      QCBOR_TAG_REQUIREMENT_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT_POS_BIGMANTISSA,
      -20,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff}, 4},

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_SUCCESS, /* for GetTBigFloat */
      -20,
      4294967295LL,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      -20,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff}, 4},
      false,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      -20,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff}, 4},
      false
   },
   {
      /* Special case for test 8. Don't renumber it. */
      "8. Untagged pair with bignum (big float or decimal fraction), tag optional",
      {(const uint8_t []){0x82, 0x33,
                          0xC2, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 14},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_ARRAY,
      DONT_CARE_INT64,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -20,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -20,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},
      false,

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      -20,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},
      false,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      -20,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},
      false
   },
   {
      "9. Decimal fraction with large exponent and negative bignum mantissa",
      {(const uint8_t []){0xC4, 0x82, 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                          0xC3, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 23},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM,
      9223372036854775807LL,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      9223372036854775807LL,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x11}, 10},
      true,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      9223372036854775807LL,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10}  /* raw: offset NOT applied */,
      true,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "10. Big float with large exponent and negative bignum mantissa",
      {(const uint8_t []){0xC5, 0x82, 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                          0xC3, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 23},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA,
      9223372036854775807LL,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10},

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      9223372036854775807LL,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x11}, 10},
      true,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      9223372036854775807LL,
      {(const uint8_t []){0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10}, 10}  /* raw: offset NOT applied */,
      true
   },
   {
      "11. Big float with large exponent and negative uint64 mantissa (-2^64)",
      {(const uint8_t []){0xC5, 0x82, 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                          0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 20},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA,
      9223372036854775807LL,
      DONT_CARE_INT64,
      0xffffffffffffffffULL,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      9223372036854775807LL,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
      true,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      9223372036854775807LL,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 8}  /* raw: the type 1 content as encoded */,
      true
   },
   {
      "12. Big float with large exponent and positive uint64 mantissa (2^64-1)",
      {(const uint8_t []){0xC5, 0x82, 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                          0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 20},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA,
      9223372036854775807LL,
      DONT_CARE_INT64,
      0xffffffffffffffffULL,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      9223372036854775807LL,
      {(const uint8_t []){0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 8},
      false,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      9223372036854775807LL,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 8},
      false
   },
   {
      "13. Decimal fraction with large exponent and positive uint64 mantissa (2^64-1)",
      {(const uint8_t []){0xC4, 0x82, 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                          0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 20},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION_POS_U64,
      9223372036854775807LL,
      DONT_CARE_INT64,
      0xffffffffffffffffULL,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      9223372036854775807LL,
      {(const uint8_t []){0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 8},
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      9223372036854775807LL,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 8},
      false,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },

   /* ---------------------------------------------------------------
    * Tests 14 - 23 cover negative, zero and trailing-zero mantissas.
    * They complete the matrix of (int64 | bignum) x (positive |
    * negative) x (decimal fraction | big float), and pin down the
    * boundary cases of the int-to-big-number conversion.
    * --------------------------------------------------------------- */
   {
      "14. Tagged 4([-1, -3]) = -0.3, negative int64 mantissa, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20, 0x22}, 4},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION,
      -1,
      -3,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      -3,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x03}, 1}, /* magnitude; Raw would give 0x02 */
      true,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x02}, 1}  /* raw: -3 encodes as 0x02 */,
      true,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "15. Tagged 5([300, -100]) = -100 * 2^300 big float, negative int64 mantissa, tag 5 optional",
      {(const uint8_t []){0xC5, 0x82, 0x19, 0x01, 0x2C, 0x38, 0x63}, 7},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT,
      300,
      -100,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_SUCCESS, /* for GetTBigFloat */
      300,
      -100,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      300,
      {(const uint8_t []){0x64}, 1}, /* same bytes as test 4; only the sign differs */
      true,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      300,
      {(const uint8_t []){0x63}, 1}  /* raw: -100 encodes as 0x63 */,
      true
   },
   {
      "16. Tagged 5([-20, -4294967296]) big float, negative bignum mantissa, tag 5 required",
      {(const uint8_t []){0xC5, 0x82, 0x33,
                          0xC3, 0x44, 0xff, 0xff, 0xff, 0xff}, 9},
      QCBOR_TAG_REQUIREMENT_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_BIGFLOAT_NEG_BIGMANTISSA,
      -20,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff}, 4},

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFraction */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFractionBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_MISSING_TAG_NUMBER, /* for GetTDecimalFractionBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_SUCCESS, /* for GetTBigFloat */
      -20,
      -4294967296LL,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissa */
      -20,
      /* Adding one to 0xffffffff carries into a 5th byte */
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00, 0x00}, 5},
      true,

      QCBOR_SUCCESS, /* for GetTBigFloatBigMantissaRaw */
      -20,
      {(const uint8_t []){0xff, 0xff, 0xff, 0xff}, 4}  /* raw: the tag 3 bytes as encoded */,
      true
   },
   {
      "17. Tagged 4([-1, 0]) = 0, zero int64 mantissa, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20, 0x00}, 4},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION,
      -1,
      0,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      0,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x00}, 1}, /* must match test 18 exactly */
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x00}, 1},
      false,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "18. Tagged 4([-1, 2(h'00')]) = 0, zero bignum mantissa, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20,
                          0xC2, 0x41, 0x00}, 6},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM,
      -1,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0x00}, 1},

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      0,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x00}, 1}, /* must match test 17 exactly */
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x00}, 1},
      false,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "19. Tagged 4([-1, -1]) = -0.1, int64 mantissa of -1, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20, 0x20}, 4},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION,
      -1,
      -1,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      -1,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x01}, 1}, /* must match test 20 exactly; Raw would give 0x00 */
      true,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x00}, 1}  /* raw: -1 encodes as 0x00; matches test 20 */,
      true,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "20. Tagged 4([-1, 3(h'00')]) = -0.1, negative bignum mantissa of -1, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20,
                          0xC3, 0x41, 0x00}, 6},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION_NEG_BIGNUM,
      -1,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0x00}, 1},

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      -1,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x01}, 1}, /* must match test 19 exactly */
      true,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x00}, 1},
      true,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "21. Tagged 4([-1, 16777216]) = 1677721.6, int64 mantissa with 3 trailing zero bytes, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20,
                          0x1A, 0x01, 0x00, 0x00, 0x00}, 8},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION,
      -1,
      16777216,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      16777216,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00}, 4}, /* trailing zeros must survive */
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00}, 4},
      false,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "22. Tagged 4([-1, -16777216]) = -1677721.6, negative int64 mantissa with 3 trailing zero bytes, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20,
                          0x3A, 0x00, 0xFF, 0xFF, 0xFF}, 8},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION,
      -1,
      -16777216,
      DONT_CARE_UINT64,
      DONT_CARE_BYTE_STRING,

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      -16777216,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00}, 4}, /* must match test 21 exactly */
      true,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0xff, 0xff, 0xff}, 3}  /* raw: 16777215 has no trailing zeros */,
      true,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   },
   {
      "23. Tagged 4([-1, 2(h'01000000')]) = 1677721.6, bignum mantissa with 3 trailing zero bytes, tag 4 optional",
      {(const uint8_t []){0xC4, 0x82, 0x20,
                          0xC2, 0x44, 0x01, 0x00, 0x00, 0x00}, 9},
      QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      true,

      QCBOR_SUCCESS, /* for GetNext */
      QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM,
      -1,
      DONT_CARE_INT64,
      DONT_CARE_UINT64,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00}, 4},

      QCBOR_SUCCESS, /* for GetTDecimalFraction */
      -1,
      16777216,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissa */
      -1,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00}, 4}, /* must match test 21 exactly */
      false,

      QCBOR_SUCCESS, /* for GetTDecimalFractionBigMantissaRaw */
      -1,
      {(const uint8_t []){0x01, 0x00, 0x00, 0x00}, 4},
      false,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloat */
      DONT_CARE_INT64,
      DONT_CARE_INT64,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissa */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL,

      QCBOR_ERR_BAD_EXP_AND_MANTISSA, /* for GetTBigFloatBigMantissaRaw */
      DONT_CARE_INT64,
      DONT_CARE_BYTE_STRING,
      DONT_CARE_BOOL
   }
};


int32_t ProcessEaMTests(void)
{
   size_t                 uIndex;
   QCBORDecodeContext     DCtx;
   QCBORItem              Item;
   QCBORError             uError;
   int64_t                nMantissa, nExponent;
   MakeUsefulBufOnStack(  MantissaBuf, 200);
   UsefulBufC             Mantissa;
   bool                   bMantissaIsNegative;

   for(uIndex = 0; uIndex < C_ARRAY_COUNT(pEaMTests, struct EaMTest); uIndex++) {
      const struct EaMTest *pT = &pEaMTests[uIndex];

      if(uIndex + 1 == 12) {
         nExponent = 99; // just to set a break point
      }

      /* --- Decode with GetNext --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      uError = QCBORDecode_GetNext(&DCtx, &Item);
#ifdef QCBOR_DISABLE_TAGS
      /* Test 8 is a special case when tags are disabled */
      if(pT->bHasTags && uIndex + 1 != 8) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 9;
         }
      } else {
#endif
         /* Now check return code, data type, mantissa and exponent */
         if(pT->uExpectedErrorGN != uError) {
            return (int32_t)(1+uIndex) * 1000 + 1;
         }
         if(uError == QCBOR_SUCCESS && pT->uQCBORTypeGN != QCBOR_TYPE_ARRAY) {
            if(pT->uQCBORTypeGN != Item.uDataType) {
               return (int32_t)(1+uIndex) * 1000 + 2;
            }
            if(pT->nExponentGN != Item.val.expAndMantissa.nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 3;
            }
            if(Item.uDataType == QCBOR_TYPE_DECIMAL_FRACTION || Item.uDataType == QCBOR_TYPE_BIGFLOAT ) {
               if(pT->nMantissaGN != Item.val.expAndMantissa.Mantissa.nInt) {
                   return (int32_t)(1+uIndex) * 1000 + 4;
                }
            } else if(Item.uDataType == QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64 || Item.uDataType == QCBOR_TYPE_BIGFLOAT_NEG_U64MANTISSA ||
                      Item.uDataType == QCBOR_TYPE_DECIMAL_FRACTION_POS_U64 || Item.uDataType == QCBOR_TYPE_BIGFLOAT_POS_U64MANTISSA) {
               if(pT->uMantissaGU != Item.val.expAndMantissa.Mantissa.uInt) {
                   return (int32_t)(1+uIndex) * 1000 + 4;
                }
            } else {
               if(UsefulBuf_Compare(Item.val.expAndMantissa.Mantissa.bigNum, pT->MantissaGN)) {
                   return (int32_t)(1+uIndex) * 1000 + 5;
               }
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

      /* --- Decode with GetTDecimalFraction --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTDecimalFraction(&DCtx,
                                       pT->uTagRequirement,
                                      &nMantissa,
                                      &nExponent);
      uError = QCBORDecode_GetAndResetError(&DCtx);
#ifdef QCBOR_DISABLE_TAGS
      if(pT->bHasTags || pT->uTagRequirement == QCBOR_TAG_REQUIREMENT_TAG) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 39;
         }
      } else {
#endif
         /* Now check return code, mantissa and exponent */
         if(pT->uExpectedErrorGDF != uError) {
            return (int32_t)(1+uIndex) * 1000 + 31;
         }
         if(uError == QCBOR_SUCCESS) {
            if(pT->nExponentGDF != nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 32;
            }
            if(pT->nMantissaGDF != nMantissa) {
                return (int32_t)(1+uIndex) * 1000 + 33;
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

      /* --- Decode with GetTDecimalFractionBigMantissa --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx,
                                         pT->uTagRequirement,
                                         MantissaBuf,
                                        &Mantissa,
                                        &bMantissaIsNegative,
                                        &nExponent);
      uError = QCBORDecode_GetAndResetError(&DCtx);
#ifdef QCBOR_DISABLE_TAGS
      if(pT->bHasTags || pT->uTagRequirement == QCBOR_TAG_REQUIREMENT_TAG) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 49;
         }
      } else {
#endif
         /* Now check return code, mantissa (bytes and sign) and exponent */
         if(pT->uExpectedErrorGDFB != uError) {
            return (int32_t)(1+uIndex) * 1000 + 41;
         }
         if(uError == QCBOR_SUCCESS) {
            if(pT->nExponentGDFB != nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 42;
            }
            if(pT->IsNegativeGDFB != bMantissaIsNegative) {
                return (int32_t)(1+uIndex) * 1000 + 43;
            }
            if(UsefulBuf_Compare(Mantissa, pT->MantissaGDFB)) {
                return (int32_t)(1+uIndex) * 1000 + 44;
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

      /* --- Decode with GetTDecimalFractionBigMantissaRaw --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTDecimalFractionBigMantissaRaw(&DCtx,
                                                    pT->uTagRequirement,
                                                    MantissaBuf,
                                                   &Mantissa,
                                                   &bMantissaIsNegative,
                                                   &nExponent);
      uError = QCBORDecode_GetAndResetError(&DCtx);
#ifdef QCBOR_DISABLE_TAGS
      if(pT->bHasTags || pT->uTagRequirement == QCBOR_TAG_REQUIREMENT_TAG) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 59;
         }
      } else {
#endif
         /* Now check return code, mantissa (bytes and sign) and exponent */
         if(pT->uExpectedErrorGDFBR != uError) {
            return (int32_t)(1+uIndex) * 1000 + 51;
         }
         if(uError == QCBOR_SUCCESS) {
            if(pT->nExponentGDFBR != nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 52;
            }
            if(pT->IsNegativeGDFBR != bMantissaIsNegative) {
                return (int32_t)(1+uIndex) * 1000 + 53;
            }
            if(UsefulBuf_Compare(Mantissa, pT->MantissaGDFBR)) {
                return (int32_t)(1+uIndex) * 1000 + 54;
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

      /* --- Decode with GetTBigFloat --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTBigFloat(&DCtx,
                              pT->uTagRequirement,
                              &nMantissa,
                              &nExponent);
      uError = QCBORDecode_GetAndResetError(&DCtx);
#ifdef QCBOR_DISABLE_TAGS
      if(pT->bHasTags || pT->uTagRequirement == QCBOR_TAG_REQUIREMENT_TAG) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 19;
         }
      } else {
#endif
         /* Now check return code, mantissa and exponent */
         if(pT->uExpectedErrorGBF != uError) {
            return (int32_t)(1+uIndex) * 1000 + 11;
         }
         if(uError == QCBOR_SUCCESS) {
            if(pT->nExponentGBF != nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 12;
            }
            if(pT->nMantissaGBF != nMantissa) {
                return (int32_t)(1+uIndex) * 1000 + 13;
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

      /* --- Decode with GetTBigFloatBigMantissa --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTBigFloatBigMantissa(&DCtx,
                                 pT->uTagRequirement,
                                 MantissaBuf,
                                 &Mantissa,
                                 &bMantissaIsNegative,
                                 &nExponent);
      uError = QCBORDecode_GetAndResetError(&DCtx);
#ifdef QCBOR_DISABLE_TAGS
      if(pT->bHasTags || pT->uTagRequirement == QCBOR_TAG_REQUIREMENT_TAG) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 29;
         }
      } else {
#endif
         /* Now check return code, mantissa (bytes and sign) and exponent */
         if(pT->uExpectedErrorGBFB != uError) {
            return (int32_t)(1+uIndex) * 1000 + 21;
         }
         if(uError == QCBOR_SUCCESS) {
            if(pT->nExponentGBFB != nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 22;
            }
            if(pT->IsNegativeGBFB != bMantissaIsNegative) {
                return (int32_t)(1+uIndex) * 1000 + 23;
            }
            if(UsefulBuf_Compare(Mantissa, pT->MantissaGBFB)) {
                return (int32_t)(1+uIndex) * 1000 + 24;
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

      /* --- Decode with GetTBigFloatBigMantissaRaw --- */
      QCBORDecode_Init(&DCtx, pT->Input, 0);
      QCBORDecode_CompatibilityV1(&DCtx);
      QCBORDecode_GetTBigFloatBigMantissaRaw(&DCtx,
                                             pT->uTagRequirement,
                                             MantissaBuf,
                                            &Mantissa,
                                            &bMantissaIsNegative,
                                            &nExponent);
      uError = QCBORDecode_GetAndResetError(&DCtx);
#ifdef QCBOR_DISABLE_TAGS
      if(pT->bHasTags || pT->uTagRequirement == QCBOR_TAG_REQUIREMENT_TAG) {
         if(uError != QCBOR_ERR_TAGS_DISABLED) {
            return (int32_t)(1+uIndex) * 1000 + 69;
         }
      } else {
#endif
         /* Now check return code, mantissa (bytes and sign) and exponent */
         if(pT->uExpectedErrorGBFBR != uError) {
            return (int32_t)(1+uIndex) * 1000 + 61;
         }
         if(uError == QCBOR_SUCCESS) {
            if(pT->nExponentGBFBR != nExponent) {
               return (int32_t)(1+uIndex) * 1000 + 62;
            }
            if(pT->IsNegativeGBFBR != bMantissaIsNegative) {
                return (int32_t)(1+uIndex) * 1000 + 63;
            }
            if(UsefulBuf_Compare(Mantissa, pT->MantissaGBFBR)) {
                return (int32_t)(1+uIndex) * 1000 + 64;
            }
         }
#ifdef QCBOR_DISABLE_TAGS
      }
#endif

   }

   return 0;
}


int32_t ExponentAndMantissaDecodeTestsSecondary(void)
{
#ifndef QCBOR_DISABLE_TAGS
   QCBORDecodeContext DC;
   QCBORError         uErr;
   QCBORItem          item;

   static const uint8_t spBigNumMantissa[] = {0x01, 0x02, 0x03, 0x04, 0x05,
                                              0x06, 0x07, 0x08, 0x09, 0x010};
   UsefulBufC BN = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigNumMantissa);


   /* Now encode some stuff and then decode it */
   uint8_t pBuf[40];
   QCBOREncodeContext EC;
   UsefulBufC Encoded;

   QCBOREncode_Init(&EC, UsefulBuf_FROM_BYTE_ARRAY(pBuf));
   QCBOREncode_OpenArray(&EC);
   QCBOREncode_AddDecimalFraction(&EC, 999, 1000); // 999 * (10 ^ 1000)
   QCBOREncode_AddTBigFloat(&EC, QCBOR_ENCODE_AS_TAG, 100, INT32_MIN);
   QCBOREncode_AddTDecimalFractionBigNum(&EC, QCBOR_ENCODE_AS_TAG, BN, false, INT32_MAX);
   QCBOREncode_CloseArray(&EC);
   QCBOREncode_Finish(&EC, &Encoded);


   QCBORDecode_Init(&DC, Encoded, QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DC);

   uErr = QCBORDecode_GetNext(&DC, &item);
   if(uErr != QCBOR_SUCCESS) {
      return 100;
   }

   uErr = QCBORDecode_GetNext(&DC, &item);
   if(uErr != QCBOR_SUCCESS) {
      return 101;
   }

   if(item.uDataType != QCBOR_TYPE_DECIMAL_FRACTION ||
      item.val.expAndMantissa.nExponent != 1000 ||
      item.val.expAndMantissa.Mantissa.nInt != 999) {
      return 102;
   }

   uErr = QCBORDecode_GetNext(&DC, &item);
   if(uErr != QCBOR_SUCCESS) {
      return 103;
   }

   if(item.uDataType != QCBOR_TYPE_BIGFLOAT ||
      item.val.expAndMantissa.nExponent != INT32_MIN ||
      item.val.expAndMantissa.Mantissa.nInt != 100) {
      return 104;
   }

   uErr = QCBORDecode_GetNext(&DC, &item);
   if(uErr != QCBOR_SUCCESS) {
      return 105;
   }

   if(item.uDataType != QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM ||
      item.val.expAndMantissa.nExponent != INT32_MAX ||
      UsefulBuf_Compare(item.val.expAndMantissa.Mantissa.bigNum, BN)) {
      return 106;
   }

#endif /* QCBOR_TAGS_DISABLED */

   return 0;
}


int32_t ExponentAndMantissaDecodeTests(void)
{
   int32_t rv = ProcessEaMTests();
   if(rv) {
      return rv;
   }

   return ExponentAndMantissaDecodeTestsSecondary();
}


static const struct DecodeFailTestInput ExponentAndMantissaFailures[] = {
   {
      "End of input",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82", 2},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   {"bad content for big num",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82\x01\xc3\x01", 5},
      QCBOR_ERR_BAD_OPT_TAG
   },
   {"bad content for big num",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82\xC2\x01\x1F", 5},
      QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT
   },
   {"Bad integer for exponent",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82\x01\x1f", 4},
      QCBOR_ERR_BAD_INT
   },
   {"Bad integer for mantissa",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82\x1f\x01", 4},
      QCBOR_ERR_BAD_INT
   },
   {"3 items in array",
      QCBOR_DECODE_MODE_NORMAL,
    {"\xC4\x83\x03\x01\x02", 5},
    QCBOR_ERR_BAD_EXP_AND_MANTISSA},
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   {"unterminated indefinite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x9f\x03\x01\x02", 5},
      QCBOR_ERR_BAD_EXP_AND_MANTISSA
   },
#else /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   {"unterminated indefinite length array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x9f\x03\x01\x02", 5},
      QCBOR_ERR_INDEF_LEN_ARRAYS_DISABLED
   },
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   {"Empty array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x80", 2},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   {"Second is not an integer",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82\x03\x40", 4},
      QCBOR_ERR_BAD_EXP_AND_MANTISSA
   },
   {"First is not an integer",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\x82\x40", 3},
      QCBOR_ERR_BAD_EXP_AND_MANTISSA
   },
   {"Not an array",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xC4\xA2", 2},
      QCBOR_ERR_BAD_EXP_AND_MANTISSA
   },
   {"Recursion limit",
      QCBOR_DECODE_MODE_NORMAL,
      {"\xc5\x80\xc5\x80\xc5\x80\xc5\x80\xc5\x80\xc5\x80\xc5\x80\xc5\x80\xc5\x80\xc5\x80", 20},
      QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP
   }
};


int32_t
ExponentAndMantissaDecodeFailTests(void)
{
   return ProcessDecodeFailures(ExponentAndMantissaFailures,
                                C_ARRAY_COUNT(ExponentAndMantissaFailures,
                                              struct DecodeFailTestInput));
}


#if !defined(QCBOR_DISABLE_EXP_AND_MANTISSA) && !defined(QCBOR_DISABLE_TAGS)

/* Tests for QCBORDecode_SetMaxTagNesting() and
 * QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP.
 *
 * Input is generated as Prefix repeated uCount times, then Base, then
 * Suffix repeated uCount times. Two kinds of nesting are used:
 *
 * - Decimal fractions and big floats with another one as the
 *   exponent, using the built-in tag content decoders. These are
 *   invalid, but each inner one is decoded before that is detected.
 * - A custom tag content decoder for tag 1000 whose content is an
 *   array of one item, which it fetches with QCBORDecode_GetNext().
 *   This nests validly, so the limit is the only thing that stops it.
 */

#define TAG_NEST_DEFAULT  -1  /* Don't call QCBORDecode_SetMaxTagNesting() */

enum TagNestTable { TAG_NEST_V1, TAG_NEST_WRAP };

struct TagNestTest {
   const char        *szDescription;
   enum TagNestTable  eTable;
   int                nMax;
   UsefulBufC         Prefix;
   size_t             uCount;
   UsefulBufC         Base;
   UsefulBufC         Suffix;
   QCBORError         uExpected;
};

#define TN_UB(x) {x, sizeof(x) - 1}

/* 4([e, m]) with e a decimal fraction: c4 82 ... 01 */
#define TN_DEC_FRAC_PRE   TN_UB("\xc4\x82")
#define TN_ONE            TN_UB("\x01")
/* 5([]): big float with empty array, the input that recursed without bound */
#define TN_EMPTY_BF_PRE   TN_UB("\xc5\x80")
/* 1000([x]) */
#define TN_WRAP_PRE       TN_UB("\xd9\x03\xe8\x81")
#define TN_ZERO           TN_UB("\x00")
#define TN_NONE           {NULL, 0}

static QCBORError
TagNestWrapCB(QCBORDecodeContext *pDecodeCtx,
              void               *pTagDecodersContext,
              uint64_t            uTagNumber,
              QCBORItem          *pDecodedItem)
{
   QCBORItem  Inner;
   QCBORError uErr;

   (void)pTagDecodersContext;
   (void)uTagNumber;

   if(pDecodedItem->uDataType != QCBOR_TYPE_ARRAY ||
      pDecodedItem->val.uCount != 1) {
      return QCBOR_ERR_UNEXPECTED_TYPE;
   }

   uErr = QCBORDecode_GetNext(pDecodeCtx, &Inner);
   if(uErr != QCBOR_SUCCESS) {
      return uErr;
   }

   *pDecodedItem = Inner;
   return QCBOR_SUCCESS;
}

static const struct QCBORTagDecoderEntry TagNestWrapTable[] = {
   {1000, TagNestWrapCB},
   {CBOR_TAG_INVALID64, NULL}
};


static const struct TagNestTest TagNestTests[] = {
   /* --- Built-in decoders, default limit of 8 --- */
   {"9 decimal fractions nested in exponent, under default limit",
    TAG_NEST_V1, TAG_NEST_DEFAULT,
    TN_DEC_FRAC_PRE, 9, TN_ONE, TN_ONE,
    QCBOR_ERR_BAD_EXP_AND_MANTISSA},
   {"10 decimal fractions nested in exponent, over default limit",
    TAG_NEST_V1, TAG_NEST_DEFAULT,
    TN_DEC_FRAC_PRE, 10, TN_ONE, TN_ONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
   {"1000 big floats with empty arrays, default limit",
    TAG_NEST_V1, TAG_NEST_DEFAULT,
    TN_EMPTY_BF_PRE, 1000, TN_NONE, TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},

   /* --- Limit of 0: one decoder may run, but not cause another --- */
   {"decimal fraction with integer mantissa, limit 0",
    TAG_NEST_V1, 0,
    TN_NONE, 0, TN_UB("\xc4\x82\x01\x01"), TN_NONE,
    QCBOR_SUCCESS},
   {"decimal fraction with big number mantissa, limit 0",
    TAG_NEST_V1, 0,
    TN_NONE, 0, TN_UB("\xc4\x82\x01\xc2\x41\x01"), TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
   {"big float with negative big number mantissa, limit 0",
    TAG_NEST_V1, 0,
    TN_NONE, 0, TN_UB("\xc5\x82\x01\xc3\x41\x01"), TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
   {"decimal fraction with big number mantissa, limit 1",
    TAG_NEST_V1, 1,
    TN_NONE, 0, TN_UB("\xc4\x82\x01\xc2\x41\x01"), TN_NONE,
    QCBOR_SUCCESS},

   /* --- Custom decoder that nests validly --- */
   {"custom decoder, 1 level, limit 0",
    TAG_NEST_WRAP, 0,
    TN_WRAP_PRE, 1, TN_ZERO, TN_NONE,
    QCBOR_SUCCESS},
   {"custom decoder, 2 levels, limit 0",
    TAG_NEST_WRAP, 0,
    TN_WRAP_PRE, 2, TN_ZERO, TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
   {"custom decoder, 4 levels, limit 3",
    TAG_NEST_WRAP, 3,
    TN_WRAP_PRE, 4, TN_ZERO, TN_NONE,
    QCBOR_SUCCESS},
   {"custom decoder, 5 levels, limit 3",
    TAG_NEST_WRAP, 3,
    TN_WRAP_PRE, 5, TN_ZERO, TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
   {"custom decoder, 9 levels, default limit",
    TAG_NEST_WRAP, TAG_NEST_DEFAULT,
    TN_WRAP_PRE, 9, TN_ZERO, TN_NONE,
    QCBOR_SUCCESS},
   {"custom decoder, 10 levels, default limit",
    TAG_NEST_WRAP, TAG_NEST_DEFAULT,
    TN_WRAP_PRE, 10, TN_ZERO, TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
   {"custom decoder, tag number with no decoder inside, limit 0",
    TAG_NEST_WRAP, 0,
    TN_WRAP_PRE, 1, TN_UB("\xd8\x64\x00"), TN_NONE,
    QCBOR_SUCCESS},

   /* --- Interaction with other limits --- */
   {"array nesting limit reached before tag nesting limit",
    TAG_NEST_V1, QCBOR_MAX_ARRAY_NESTING + 10,
    TN_DEC_FRAC_PRE, QCBOR_MAX_ARRAY_NESTING + 5, TN_ONE, TN_ONE,
    QCBOR_ERR_DECODE_NESTING_TOO_DEEP},
   /* Recurses 255 levels before the error, about 64KB of stack on a
    * 64-bit target. Checks the counter can't wrap and disable the
    * limit. */
   {"1000 big floats with empty arrays, limit 255",
    TAG_NEST_V1, 255,
    TN_EMPTY_BF_PRE, 1000, TN_NONE, TN_NONE,
    QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP},
};


static UsefulBufC
TagNestMakeInput(UsefulBuf Buf, const struct TagNestTest *pTest)
{
   UsefulOutBuf OB;
   size_t       i;

   UsefulOutBuf_Init(&OB, Buf);
   for(i = 0; i < pTest->uCount; i++) {
      UsefulOutBuf_AppendUsefulBuf(&OB, pTest->Prefix);
   }
   UsefulOutBuf_AppendUsefulBuf(&OB, pTest->Base);
   for(i = 0; i < pTest->uCount; i++) {
      UsefulOutBuf_AppendUsefulBuf(&OB, pTest->Suffix);
   }
   return UsefulOutBuf_OutUBuf(&OB);
}


static void
TagNestSetup(QCBORDecodeContext *pDCtx,
             UsefulBufC          Input,
             enum TagNestTable   eTable,
             int                 nMax)
{
   QCBORDecode_Init(pDCtx, Input, QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   if(eTable == TAG_NEST_WRAP) {
      QCBORDecode_InstallTagDecoders(pDCtx, TagNestWrapTable, NULL);
   } else {
      QCBORDecode_CompatibilityV1(pDCtx);
   }
   if(nMax != TAG_NEST_DEFAULT) {
      QCBORDecode_SetMaxTagNesting(pDCtx, (uint8_t)nMax);
   }
}


/* Like a TagNestTest, but put inside a map {1: x, 2: 7} or {1: [x], 2: 7} */
static UsefulBufC
TagNestMakeMap(UsefulBuf Buf, UsefulBufC Inner, bool bWrapInArray, bool bSecondEntry)
{
   UsefulOutBuf OB;

   UsefulOutBuf_Init(&OB, Buf);
   UsefulOutBuf_AppendByte(&OB, bSecondEntry ? 0xa2 : 0xa1);
   UsefulOutBuf_AppendByte(&OB, 0x01);
   if(bWrapInArray) {
      UsefulOutBuf_AppendByte(&OB, 0x81);
   }
   UsefulOutBuf_AppendUsefulBuf(&OB, Inner);
   if(bSecondEntry) {
      UsefulOutBuf_AppendByte(&OB, 0x02);
      UsefulOutBuf_AppendByte(&OB, 0x07);
   }
   return UsefulOutBuf_OutUBuf(&OB);
}


int32_t
TagNestingTests(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uErr;
   UsefulBufC         Input;
   UsefulBufC         Inner;
   int64_t            nInt;
   int64_t            nExponent;
   size_t             uIndex;
   UsefulBuf_MAKE_STACK_UB(InputBuf, 2100);
   UsefulBuf_MAKE_STACK_UB(InnerBuf, 100);

   /* --- Table of single-item decodes with QCBORDecode_GetNext() --- */
   for(uIndex = 0; uIndex < C_ARRAY_COUNT(TagNestTests, struct TagNestTest); uIndex++) {
      const struct TagNestTest *pT = &TagNestTests[uIndex];

      Input = TagNestMakeInput(InputBuf, pT);
      if(UsefulBuf_IsNULLC(Input)) {
         return MakeTestResultCode(0, (uint32_t)uIndex, 0);
      }
      TagNestSetup(&DCtx, Input, pT->eTable, pT->nMax);
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != pT->uExpected) {
         return MakeTestResultCode(1, (uint32_t)uIndex, uErr);
      }
   }

   /* --- The nesting count returns to zero after an error --- */
   {
      const struct TagNestTest Wrap4 = {"", TAG_NEST_WRAP, 3,
                                        TN_WRAP_PRE, 4, TN_ZERO, TN_NONE,
                                        QCBOR_SUCCESS};
      Input = TagNestMakeInput(InputBuf, &Wrap4);
      TagNestSetup(&DCtx, Input, TAG_NEST_WRAP, 3);
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(2, 1, uErr);
      }
      QCBORDecode_SetMaxTagNesting(&DCtx, 2);
      QCBORDecode_Rewind(&DCtx);
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP) {
         return MakeTestResultCode(2, 2, uErr);
      }
      QCBORDecode_SetMaxTagNesting(&DCtx, 3);
      QCBORDecode_Rewind(&DCtx);
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(2, 3, uErr);
      }
   }

   /* --- Spiffy decode functions follow the same limit --- */
   {
      const struct TagNestTest DecFrac9  = {"", TAG_NEST_V1, TAG_NEST_DEFAULT,
                                            TN_DEC_FRAC_PRE, 9, TN_ONE, TN_ONE,
                                            QCBOR_SUCCESS};
      const struct TagNestTest DecFrac10 = {"", TAG_NEST_V1, TAG_NEST_DEFAULT,
                                            TN_DEC_FRAC_PRE, 10, TN_ONE, TN_ONE,
                                            QCBOR_SUCCESS};
      UsefulBuf_MAKE_STACK_UB(MantissaBuf, 20);
      UsefulBufC Mantissa;
      bool       bIsNegative;

      Input = TagNestMakeInput(InputBuf, &DecFrac9);
      TagNestSetup(&DCtx, Input, TAG_NEST_V1, TAG_NEST_DEFAULT);
      QCBORDecode_GetTDecimalFraction(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &nInt, &nExponent);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_ERR_BAD_EXP_AND_MANTISSA) {
         return MakeTestResultCode(3, 1, uErr);
      }

      Input = TagNestMakeInput(InputBuf, &DecFrac10);
      TagNestSetup(&DCtx, Input, TAG_NEST_V1, TAG_NEST_DEFAULT);
      QCBORDecode_GetTDecimalFraction(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &nInt, &nExponent);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP) {
         return MakeTestResultCode(3, 2, uErr);
      }

      TagNestSetup(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc4\x82\x01\xc2\x41\x01"), TAG_NEST_V1, 0);
      QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG,
                                                 MantissaBuf, &Mantissa,
                                                 &bIsNegative, &nExponent);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP) {
         return MakeTestResultCode(3, 3, uErr);
      }
   }

   /* --- Map traversal: the error is halting --- */
   {
      const struct TagNestTest DecFrac10 = {"", TAG_NEST_V1, TAG_NEST_DEFAULT,
                                            TN_DEC_FRAC_PRE, 10, TN_ONE, TN_ONE,
                                            QCBOR_SUCCESS};
      Inner = TagNestMakeInput(InnerBuf, &DecFrac10);

      /* A search passing over the member stops with the error */
      Input = TagNestMakeMap(InputBuf, Inner, false, true);
      TagNestSetup(&DCtx, Input, TAG_NEST_V1, TAG_NEST_DEFAULT);
      QCBORDecode_EnterMap(&DCtx, NULL);
      QCBORDecode_GetInt64InMapN(&DCtx, 2, &nInt);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP) {
         return MakeTestResultCode(4, 1, uErr);
      }

      /* Exiting the map passes over the member and stops with the error */
      Input = TagNestMakeMap(InputBuf, Inner, false, false);
      TagNestSetup(&DCtx, Input, TAG_NEST_V1, TAG_NEST_DEFAULT);
      QCBORDecode_EnterMap(&DCtx, NULL);
      QCBORDecode_ExitMap(&DCtx);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_ERR_TAG_CONTENT_NESTING_TOO_DEEP) {
         return MakeTestResultCode(4, 2, uErr);
      }

      /* Content inside a skipped array is consumed without running
       * tag content decoders, so the limit is never reached */
      Input = TagNestMakeMap(InputBuf, Inner, true, true);
      TagNestSetup(&DCtx, Input, TAG_NEST_V1, TAG_NEST_DEFAULT);
      QCBORDecode_EnterMap(&DCtx, NULL);
      QCBORDecode_GetInt64InMapN(&DCtx, 2, &nInt);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS || nInt != 7) {
         return MakeTestResultCode(4, 3, uErr);
      }

      /* Same for QCBORDecode_VGetNextConsume() on [x] */
      {
         UsefulOutBuf OB;
         UsefulOutBuf_Init(&OB, InputBuf);
         UsefulOutBuf_AppendByte(&OB, 0x81);
         UsefulOutBuf_AppendUsefulBuf(&OB, Inner);
         Input = UsefulOutBuf_OutUBuf(&OB);
      }
      TagNestSetup(&DCtx, Input, TAG_NEST_V1, TAG_NEST_DEFAULT);
      QCBORDecode_VGetNextConsume(&DCtx, &Item);
      uErr = QCBORDecode_GetError(&DCtx);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(4, 4, uErr);
      }
   }

   return 0;
}

#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA && ! QCBOR_DISABLE_TAGS */

#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */



/*
 Some basic CBOR with map and array used in a lot of tests.
 The map labels are all strings

 {
  "first integer": 42,
  "an array of two strings": [
      "string1", "string2"
  ],
  "map in a map": {
      "bytes 1": h'78787878',
      "bytes 2": h'79797979',
      "another int": 98,
      "text 2": "lies, damn lies and statistics"
   }
 }
 */

int32_t SpiffyDecodeBasicMap(UsefulBufC input)
{
     QCBORItem Item1, Item2, Item3;
     int64_t nDecodedInt1, nDecodedInt2;
     UsefulBufC B1, B2, S1, S2, S3;

     QCBORDecodeContext DCtx;
     QCBORError nCBORError;

     QCBORDecode_Init(&DCtx, input, 0);

     QCBORDecode_EnterMap(&DCtx, NULL);

        QCBORDecode_GetInt64InMapSZ(&DCtx, "first integer",  &nDecodedInt1);

        QCBORDecode_EnterMapFromMapSZ(&DCtx, "map in a map");
           QCBORDecode_GetInt64InMapSZ(&DCtx,  "another int",  &nDecodedInt2);
           QCBORDecode_GetByteStringInMapSZ(&DCtx, "bytes 1",  &B1);
           QCBORDecode_GetByteStringInMapSZ(&DCtx, "bytes 2",  &B2);
           QCBORDecode_GetTextStringInMapSZ(&DCtx, "text 2",  &S1);
        QCBORDecode_ExitMap(&DCtx);

        QCBORDecode_EnterArrayFromMapSZ(&DCtx, "an array of two strings");
           QCBORDecode_GetNext(&DCtx, &Item1);
           QCBORDecode_GetNext(&DCtx, &Item2);
           if(QCBORDecode_GetNext(&DCtx, &Item3) != QCBOR_ERR_NO_MORE_ITEMS) {
              return -400;
           }
        QCBORDecode_ExitArray(&DCtx);

        // Parse the same array again using GetText() instead of GetItem()
        QCBORDecode_EnterArrayFromMapSZ(&DCtx, "an array of two strings");
           QCBORDecode_GetTextString(&DCtx, &S2);
           QCBORDecode_GetTextString(&DCtx, &S3);
           if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
              return 5000;
           }
      /*     QCBORDecode_GetText(&DCtx, &S3);
           if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
               return 5001;
           } */

        QCBORDecode_ExitArray(&DCtx);

     QCBORDecode_ExitMap(&DCtx);

     nCBORError = QCBORDecode_Finish(&DCtx);

     if(nCBORError) {
        return (int32_t)nCBORError;
     }

     if(nDecodedInt1 != 42) {
        return 1001;
     }

     if(nDecodedInt2 != 98) {
        return 1002;
     }

     if(Item1.uDataType != QCBOR_TYPE_TEXT_STRING ||
        UsefulBufCompareToSZ(Item1.val.string, "string1")) {
        return 1003;
     }

     if(Item1.uDataType != QCBOR_TYPE_TEXT_STRING ||
        UsefulBufCompareToSZ(Item2.val.string, "string2")) {
        return 1004;
     }

     if(UsefulBufCompareToSZ(S1, "lies, damn lies and statistics")) {
        return 1005;
     }

     if(UsefulBuf_Compare(B1, UsefulBuf_FromSZ("xxxx"))){
        return 1006;
     }

     if(UsefulBuf_Compare(B2, UsefulBuf_FromSZ("yyyy"))){
        return 1007;
     }

     if(UsefulBuf_Compare(S2, UsefulBuf_FromSZ("string1"))){
        return 1008;
     }

     if(UsefulBuf_Compare(S3, UsefulBuf_FromSZ("string2"))){
        return 1009;
     }

   return 0;
}

/*
   {
      -75008: h'05083399',
      88: [],
      100100: {
         "sub1": {
            10: [
               0
            ],
            -75009: h'A46823990001',
            100100: {
               "json": "{ \"ueid\", \"xyz\"}",
               "subsub": {
                  100002: h'141813191001'
               }
            }
         }
      }
   }
 */

static const uint8_t spNestedCBOR[] = {
   0xa3, 0x3a, 0x00, 0x01, 0x24, 0xff, 0x44, 0x05,
   0x08, 0x33, 0x99, 0x18, 0x58, 0x80, 0x1a, 0x00,
   0x01, 0x87, 0x04, 0xa1, 0x64, 0x73, 0x75, 0x62,
   0x31, 0xa3, 0x0a, 0x81, 0x00, 0x3a, 0x00, 0x01,
   0x25, 0x00, 0x46, 0xa4, 0x68, 0x23, 0x99, 0x00,
   0x01, 0x1a, 0x00, 0x01, 0x87, 0x04, 0xa2, 0x64,
   0x6a, 0x73, 0x6f, 0x6e, 0x70, 0x7b, 0x20, 0x22,
   0x75, 0x65, 0x69, 0x64, 0x22, 0x2c, 0x20, 0x22,
   0x78, 0x79, 0x7a, 0x22, 0x7d, 0x66, 0x73, 0x75,
   0x62, 0x73, 0x75, 0x62, 0xa1, 0x1a, 0x00, 0x01,
   0x86, 0xa2, 0x46, 0x14, 0x18, 0x13, 0x19, 0x10,
   0x01
};

/*  Get item in multi-level nesting in spNestedCBOR */
static int32_t DecodeNestedGetSubSub(QCBORDecodeContext *pDCtx)
{
   UsefulBufC String;

   uint8_t test_oemid_bytes[] = {0x14, 0x18, 0x13, 0x19, 0x10, 0x01};
   const struct q_useful_buf_c test_oemid = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(test_oemid_bytes);

   QCBORDecode_EnterMapFromMapN(pDCtx, 100100);
   QCBORDecode_EnterMap(pDCtx, NULL);
   QCBORDecode_EnterMapFromMapN(pDCtx, 100100);
   QCBORDecode_EnterMapFromMapSZ(pDCtx, "subsub");
   QCBORDecode_GetByteStringInMapN(pDCtx, 100002, &String);
   if(QCBORDecode_GetError(pDCtx)) {
      return 4001;
   }
   if(UsefulBuf_Compare(String, test_oemid)) {
      return 4002;
   }
   QCBORDecode_ExitMap(pDCtx);
   QCBORDecode_ExitMap(pDCtx);
   QCBORDecode_ExitMap(pDCtx);
   QCBORDecode_ExitMap(pDCtx);

   return 0;
}

/*  Iterations on the zero-length array in spNestedCBOR */
static int32_t DecodeNestedGetEmpty(QCBORDecodeContext *pDCtx)
{
   QCBORItem Item;
   QCBORError         uErr;

   QCBORDecode_EnterArrayFromMapN(pDCtx, 88);
   for(int x = 0; x < 20; x++) {
      uErr = QCBORDecode_GetNext(pDCtx, &Item);
      if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
         return 4100;

      }
   }
   QCBORDecode_ExitArray(pDCtx);
   if(QCBORDecode_GetError(pDCtx)) {
      return 4101;
   }

   return 0;
}

/* Various iterations on the array that contains a zero in spNestedCBOR */
static int32_t DecodeNestedGetZero(QCBORDecodeContext *pDCtx)
{
   QCBORError         uErr;

   QCBORDecode_EnterMapFromMapN(pDCtx, 100100);
   QCBORDecode_EnterMapFromMapSZ(pDCtx, "sub1");
   QCBORDecode_EnterArrayFromMapN(pDCtx, 10);
   int64_t nInt = 99;
   QCBORDecode_GetInt64(pDCtx, &nInt);
   if(nInt != 0) {
      return 4200;
   }
   for(int x = 0; x < 20; x++) {
      QCBORItem Item;
      uErr = QCBORDecode_GetNext(pDCtx, &Item);
      if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
         return 4201;

      }
   }
   QCBORDecode_ExitArray(pDCtx);
   if(QCBORDecode_GetAndResetError(pDCtx)) {
      return 4202;
   }
   QCBORDecode_EnterArrayFromMapN(pDCtx, 10);
   UsefulBufC dD;
   QCBORDecode_GetByteString(pDCtx, &dD);
   if(QCBORDecode_GetAndResetError(pDCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 4203;
   }
   for(int x = 0; x < 20; x++) {
      QCBORDecode_GetByteString(pDCtx, &dD);
      uErr = QCBORDecode_GetAndResetError(pDCtx);
      if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
         return 4204;
      }
   }
   QCBORDecode_ExitArray(pDCtx);
   QCBORDecode_ExitMap(pDCtx);
   QCBORDecode_ExitMap(pDCtx);

   return 0;
}

/* Repeatedly enter and exit maps and arrays, go off the end of maps
 and arrays and such. */
static int32_t DecodeNestedIterate(void)
{
   QCBORDecodeContext DCtx;
   int32_t            nReturn;
   QCBORError         uErr;

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNestedCBOR), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);

   for(int j = 0; j < 5; j++) {
      for(int i = 0; i < 20; i++) {
         nReturn = DecodeNestedGetSubSub(&DCtx);
         if(nReturn) {
            return nReturn;
         }
      }

      for(int i = 0; i < 20; i++) {
         nReturn = DecodeNestedGetEmpty(&DCtx);
         if(nReturn ) {
            return nReturn;
         }
      }

      for(int i = 0; i < 20; i++) {
         nReturn = DecodeNestedGetZero(&DCtx);
         if(nReturn ) {
            return nReturn;
         }
      }
   }

   QCBORDecode_ExitMap(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr) {
      return (int32_t)uErr + 4100;
   }

   return 0;
}


/*
   [
      23,
      6000,
      h'67616C6163746963',
      h'686176656E20746F6B656E'
   ]
 */
static const uint8_t spSimpleArray[] = {
   0x84,
   0x17,
   0x19, 0x17, 0x70,
   0x48, 0x67, 0x61, 0x6C, 0x61, 0x63, 0x74, 0x69, 0x63,
   0x4B, 0x68, 0x61, 0x76, 0x65, 0x6E, 0x20, 0x74, 0x6F, 0x6B, 0x65, 0x6E};

/* [h'', {}, [], 0] */
static const uint8_t spArrayOfEmpty[] = {0x84, 0x40, 0xa0, 0x80, 0x00};

/* {} */
static const uint8_t spEmptyMap[] = {0xa0};

/* [] */
static const uint8_t spEmptyArray[] = {0x80};

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
/* {} */
static const uint8_t spEmptyInDefinteLengthMap[] = {0xbf, 0xff};


/*
   {
      0: [],
      9: [
         [],
         []
      ],
      8: {
         1: [],
         2: {},
         3: []
      },
      4: {},
      5: [],
      6: [
         [],
         []
      ]
   }
 */
static const uint8_t spMapOfEmpty[] = {
   0xa6, 0x00, 0x80, 0x09, 0x82, 0x80, 0x80, 0x08,
   0xa3, 0x01, 0x80, 0x02, 0xa0, 0x03, 0x80, 0x04,
   0xa0, 0x05, 0x9f, 0xff, 0x06, 0x9f, 0x80, 0x9f,
   0xff, 0xff};

#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */


/*
 Too many tags
 Duplicate label
 Integer overflow
 Date overflow

   {
      1: 224(225(226(227(4(0))))),
      3: -18446744073709551616,
      4: 1(1.0e+300),
      5: 0,
      8: 8
    }
 */
static const uint8_t spRecoverableMapErrors[] = {
#ifndef QCBOR_DISABLE_TAGS
   0xa6,
   0x04, 0xc1, 0xfb, 0x7e, 0x37, 0xe4, 0x3c, 0x88, 0x00, 0x75, 0x9c,
   0x01, 0xd8, 0xe0, 0xd8, 0xe1, 0xd8, 0xe2, 0xd8, 0xe3, 0xd8, 0xe4, 0x00,
#else
   0xa4,
#endif
   0x03, 0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
   0x05, 0x00,
   0x05, 0x00,
   0x08, 0x08,
};

/* Bad break */
static const uint8_t spUnRecoverableMapError1[] = {
   0xa2, 0xff, 0x01, 0x00, 0x02, 0x00
};

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
/* No more items */
static const uint8_t spUnRecoverableMapError2[] = {
   0xbf, 0x02, 0xbf, 0xff, 0x01, 0x00, 0x02, 0x00
};

/* Hit end because string is too long */
static const uint8_t spUnRecoverableMapError3[] = {
   0xbf, 0x02, 0x69, 0x64, 0x64, 0xff
};

/* [[_ [1]], 0] */
static const uint8_t spIndefNestX[] = {0x82, 0x9F, 0x81, 0x01, 0xFF, 0x00};

#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

const unsigned char not_well_formed_submod_section[] = {
   0xa1, 0x14, 0x1f,
};


/* Array of length 3, but only two items. */
const unsigned char spBadConsumeInput[] = {
   0x83, 0x00, 0x00
};

/* Tag nesting too deep. */
const unsigned char spBadConsumeInput2[] = {
   0x81,
   0xD8, 0x37,
   0xD8, 0x2C,
      0xD8, 0x21,
         0xD6,
            0xCB,
               00
};


const unsigned char spBadConsumeInput4[] = {
   0x81, 0x9f, 0x00, 0xff
};

const unsigned char spBadConsumeInput5[] = {
   0xa1, 0x80, 0x00
};

/* An array of one item with no bytes for the item */
const unsigned char spBadConsumeInput6[] = {
   0x81
};

const unsigned char spOneInteger[] = {
   0x01
};


/*
 Lots of nesting for various nesting tests.
 { 1:1,
   2:{
      21:21,
      22:{
         221:[2111, 2112, 2113],
         222:222,
         223: {}
      },
      23: 23
    },
    3:3,
    4: [ {} ]
 }
 */
static const uint8_t spNested[] = {
0xA4,                            /* Map of 4                              */
   0x01, 0x01,                   /*   Map entry 1 : 1                     */
   0x02, 0xA3,                   /*   Map entry 2 : {, an array of 3      */
      0x15, 0x15,                /*     Map entry 21 : 21                 */
      0x16, 0xA3,                /*     Map entry 22 : {, a map of 3      */
         0x18, 0xDD, 0x83,       /*       Map entry 221 : [ an array of 3 */
            0x19, 0x08, 0x3F,    /*         Array item 2111               */
            0x19, 0x08, 0x40,    /*         Array item 2112               */
            0x19, 0x08, 0x41,    /*         Array item 2113               */
         0x18, 0xDE, 0x18, 0xDE, /*       Map entry 222 : 222             */
         0x18, 0xDF, 0xA0,       /*       Map entry 223 : {}              */
      0x17, 0x17,                /*     Map entry 23 : 23                 */
   0x03, 0x03,                   /*   Map entry 3 : 3                     */
   0x04, 0x81,                   /*   Map entry 4: [, an array of 1       */
      0xA0                       /*     Array entry {}, an empty map      */
};


/*
 {1: 1(1), 2: 1(2(2)), 3: 1(2(3(3)))}

 */
static const uint8_t spMapWithNestedTags[] = {
   0xA3,
      0x01, 0xc1, 0x01,
      0x02, 0xc1, 0xc2, 0x02,
      0x03, 0xc1, 0xc2, 0xc3, 0x03,
};



static int32_t EnterMapCursorTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item1;
   int64_t            nInt;
   QCBORError         uErr;

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNested), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetInt64InMapN (&DCtx, 3, &nInt);
   uErr = QCBORDecode_GetNext(&DCtx, &Item1);
   if(uErr != QCBOR_SUCCESS) {
      return 701;
   }
   if(Item1.uDataType != QCBOR_TYPE_INT64) {
      return 700;
   }


   int i;
   for(i = 0; i < 13; i++) {
      QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNested), 0);
      QCBORDecode_EnterMap(&DCtx, NULL);
      int j;
      /* Move travesal cursor */
      for(j = 0; j < i; j++) {
         QCBORDecode_GetNext(&DCtx, &Item1);
      }
      QCBORDecode_EnterMapFromMapN(&DCtx, 2);
      QCBORDecode_ExitMap(&DCtx);
      QCBORDecode_GetNext(&DCtx, &Item1);
      if(Item1.label.int64 != 3) {
         return 8000;
      }
   }

   for(i = 0; i < 13; i++) {
      QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNested), 0);
      QCBORDecode_EnterMap(&DCtx, NULL);
      int j;
      /* Move travesal cursor */
      for(j = 0; j < i; j++) {
         QCBORDecode_GetNext(&DCtx, &Item1);
      }
      QCBORDecode_EnterMapFromMapN(&DCtx, 2);
      QCBORDecode_EnterMapFromMapN(&DCtx, 22);
      QCBORDecode_ExitMap(&DCtx);
      QCBORDecode_GetNext(&DCtx, &Item1);
      if(Item1.label.int64 != 23) {
         return 8000;
      }
   }

   for(i = 0; i < 13; i++) {
      QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNested), 0);
      QCBORDecode_EnterMap(&DCtx, NULL);
      int j;
      /* Move travesal cursor */
      for(j = 0; j < i; j++) {
         QCBORDecode_GetNext(&DCtx, &Item1);
      }
      QCBORDecode_EnterMapFromMapN(&DCtx, 2);
      QCBORDecode_EnterMapFromMapN(&DCtx, 22);
      for(j = 0; j < i; j++) {
          QCBORDecode_GetNext(&DCtx, &Item1);
       }
      QCBORDecode_EnterArrayFromMapN(&DCtx, 221);
      QCBORDecode_ExitArray(&DCtx);
      QCBORDecode_ExitMap(&DCtx);
      QCBORDecode_GetNext(&DCtx, &Item1);
      if(Item1.label.int64 != 23) {
         return 8000;
      }
      QCBORDecode_ExitMap(&DCtx);
      QCBORDecode_GetNext(&DCtx, &Item1);
      if(Item1.label.int64 != 3) {
         return 8000;
      }
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spMapWithNestedTags), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);

#ifndef QCBOR_DISABLE_TAGS
   // TODO: map/array items counts and tag numbers
   QCBORDecode_SeekToLabelN(&DCtx, 1);
   uint64_t uTagNumber;
   QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uTagNumber != 1) {
      return 9001;
   }
   uErr = QCBORDecode_GetNext(&DCtx, &Item1); // int 1
   if(uErr != QCBOR_SUCCESS || Item1.val.int64 != 1) {
      return 9002;
   }


   QCBORDecode_SeekToLabelN(&DCtx, 2);
   QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uTagNumber != 1) {
      return 9001;
   }
   QCBORDecode_GetNextTagNumber(&DCtx, &uTagNumber);
   if(uTagNumber != 2) {
      return 9001;
   }
   uErr = QCBORDecode_GetNext(&DCtx, &Item1); // int 2
   if(uErr != QCBOR_SUCCESS || Item1.val.int64 != 2) {
      return 9002;
   }

#endif /* ! QCBOR_DISABLE_TAGS */
   return 0;
}


QCBORError CBTest(void *pCallbackCtx, const QCBORItem *pItem)
{
   (void)pCallbackCtx;
   (void)pItem;
   return QCBOR_SUCCESS;
}


struct CbTest2Ctx {
   bool found2;
   bool found4;
   bool error;
};

QCBORError CBTest2(void *pCallbackCtx, const QCBORItem *pItem)
{
   struct CbTest2Ctx *pCtx;

   pCtx = (struct CbTest2Ctx *)pCallbackCtx;

   if(pItem->uLabelType != QCBOR_TYPE_INT64) {
      pCtx->error = true;
      return QCBOR_SUCCESS;
   }

   switch(pItem->label.int64) {

      case 2:
         pCtx->found2 = true;
         break;

      case 4:
         pCtx->found4 = true;
         break;

      case 3:
         /* To test error return out of callback */
         return QCBOR_ERR_CALLBACK_FAIL;

      default:
         pCtx->error = true;

   }
   return QCBOR_SUCCESS;
}


static int32_t Uint64BitMapLabelsTest(void)
{
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBOREncodeContext   ECtx;
   QCBORDecodeContext   DCtx;
   MakeUsefulBufOnStack(OutputBuf, 100);
   UsefulBufC           Output;
   QCBORItem            Item;
   QCBORItem            Search[2];

   /* Make a map with a uint64_t labels */
   QCBOREncode_Init(&ECtx, OutputBuf);
   QCBOREncode_OpenMap(&ECtx);
   QCBOREncode_AddUInt64(&ECtx, UINT64_MAX);
   QCBOREncode_AddSZString(&ECtx, "biggest uint64 label");
   QCBOREncode_AddUInt64(&ECtx, ((uint64_t)INT64_MAX)+1);
   QCBOREncode_AddSZString(&ECtx, "smallest uint64 label");
   QCBOREncode_CloseMap(&ECtx);
   if(QCBOREncode_Finish(&ECtx, &Output) != QCBOR_SUCCESS) {
      return 80000;
   }

   /* Decode it into items */
   QCBORDecode_Init(&DCtx, Output, 0);
   QCBORDecode_VGetNext(&DCtx, &Item);
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_UINT64 &&
      Item.label.uint64 != UINT64_MAX) {
      return 80001;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_UINT64 &&
      Item.label.uint64 != ((uint64_t)INT64_MAX)+1) {
      return 80002;
   }

   /* Search map for uint64_t labels*/
   Search[0].label.uint64 = UINT64_MAX;
   Search[0].uLabelType   = QCBOR_TYPE_UINT64;
   Search[0].uDataType    = QCBOR_TYPE_ANY;
   Search[1].uLabelType   = QCBOR_TYPE_NONE;

   QCBORDecode_Init(&DCtx, Output, 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetItemsInMap(&DCtx, Search);
   if(Search[0].uDataType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Search[0].val.string, "biggest uint64 label")) {
      return 80003;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
   return 0;
}


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS

/* Makes a map with one entry that contains an array which contains
 * one entry which is an array, ... to an empty array.
 * 0xbf 0x02 0x81, 0x81... x80, 0xff.
 * Used by EnterMapTest().
 */
static UsefulBufC
MakeDeeplyNested(size_t uSize)
{
   size_t      i;
   UsefulBufC  TooDeepArrays;

   spBigBuf[0] = 0xbf;
   spBigBuf[1] = 0x02;
   for(i = 2; i < uSize; i++) {
      spBigBuf[i] = 0x81; /* encoded CBOR for an array of one */
   }
   spBigBuf[i++] = 0x80; /* encoded CBOR for array of zero */
   spBigBuf[i] = 0xff;   /* encoded CBOR for array of zero */

   TooDeepArrays.ptr = spBigBuf;
   TooDeepArrays.len = i;

   return TooDeepArrays;
}
#endif /* !QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */


static QCBORItem *
MakeGetItemQuery(size_t uNum, UsefulBuf Buffer)
{
   QCBORItem *pGetItems;
   size_t     i;
   size_t     uNeeded;

   /* uNum items plus the QCBOR_TYPE_NONE terminator */
   if(uNum > (SIZE_MAX / sizeof(QCBORItem)) - 1) {
      return NULL;
   }
   uNeeded = (uNum + 1) * sizeof(QCBORItem);

   if(Buffer.ptr == NULL || Buffer.len < uNeeded) {
      return NULL;
   }

   pGetItems = (QCBORItem *)Buffer.ptr;
   memset(pGetItems, 0, uNeeded);

   for(i = 0; i < uNum; i++) {
      pGetItems[i].uLabelType  = QCBOR_TYPE_INT64;
      pGetItems[i].label.int64 = (int64_t)i;
      pGetItems[i].uDataType   = QCBOR_TYPE_ANY;
   }
   pGetItems[uNum].uLabelType = QCBOR_TYPE_NONE;

   return pGetItems;
}


static int32_t
Get65ItemsTest(void)
{
   QCBORItem          *pGet65;
   QCBORDecodeContext  DCtx;

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xa1\x01\x01"), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterMap(&DCtx, NULL);

   /* First, success */
   pGet65 = MakeGetItemQuery(QCBOR_DECODE_MAX_GET_ITEMS, UsefulBuf_FROM_BYTE_ARRAY(spBigBuf));
   QCBORDecode_GetItemsInMap(&DCtx, pGet65);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4700;
   }

   /* Second, failure */
   pGet65 = MakeGetItemQuery(QCBOR_DECODE_MAX_GET_ITEMS + 1, UsefulBuf_FROM_BYTE_ARRAY(spBigBuf));
   QCBORDecode_GetItemsInMap(&DCtx, pGet65);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_TOO_MANY_GET_ITEMS) {
      return 4701;
   }

   return 0;
}



/* Public test entry point */
int32_t EnterMapTest(void)
{
   QCBORItem          Item1;
   QCBORDecodeContext DCtx;
   int32_t            nReturn;
   QCBORError         uErr;
   QCBORItem          SearchItems[4];

   nReturn = Get65ItemsTest();
   if(nReturn) {
      return nReturn;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spMapOfEmpty), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);


   QCBORDecode_EnterArray(&DCtx, NULL); // Label 0
   QCBORDecode_ExitArray(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL); // Label 9
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);

   QCBORDecode_EnterMap(&DCtx, NULL);  // Label 8
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_ExitMap(&DCtx);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitMap(&DCtx);

   QCBORDecode_EnterMap(&DCtx, NULL);  // Label4
   QCBORDecode_ExitMap(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL); // Label 5
   QCBORDecode_ExitArray(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL); // Label 6
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_ExitArray(&DCtx);

   QCBORDecode_ExitMap(&DCtx);

   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS){
      return 3011;
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   (void)pValidMapIndefEncoded;
   nReturn = SpiffyDecodeBasicMap(UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapIndefEncoded));
   if(nReturn) {
      return nReturn + 20000;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORItem          ArrayItem;

   nReturn = SpiffyDecodeBasicMap(UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded));
   if(nReturn) {
      return nReturn;
   }



   // These tests confirm the cursor is at the right place after entering
   // a map or array
   const UsefulBufC ValidEncodedMap = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded);

   // Confirm cursor is at right place
   QCBORDecode_Init(&DCtx, ValidEncodedMap, 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_INT64) {
      return 2001;
   }


   QCBORDecode_Init(&DCtx, ValidEncodedMap, 0);
   QCBORDecode_VGetNext(&DCtx, &Item1);
   QCBORDecode_VGetNext(&DCtx, &Item1);
   QCBORDecode_EnterArray(&DCtx, &ArrayItem);
   if(ArrayItem.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(ArrayItem.label.string,
                        UsefulBuf_FROM_SZ_LITERAL("an array of two strings"))) {
      return 2051;
   }
   QCBORDecode_GetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_TEXT_STRING) {
      return 2002;
   }
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_EnterMap(&DCtx, &ArrayItem);
   if(ArrayItem.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(ArrayItem.label.string,
                        UsefulBuf_FROM_SZ_LITERAL("map in a map"))) {
      return 2052;
   }


   QCBORDecode_Init(&DCtx, ValidEncodedMap, 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_EnterMapFromMapSZ(&DCtx, "map in a map");
   QCBORDecode_GetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_BYTE_STRING) {
      return 2003;
   }

   QCBORDecode_Init(&DCtx, ValidEncodedMap, 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_GetNext(&DCtx, &Item1);
   QCBORDecode_EnterArrayFromMapSZ(&DCtx, "an array of two strings");
   QCBORDecode_GetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_TEXT_STRING) {
      return 2004;
   }

   QCBORDecode_Init(&DCtx, ValidEncodedMap, 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_EnterArrayFromMapSZ(&DCtx, "an array of two strings");
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_GetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_MAP && Item1.uLabelAlloc != QCBOR_TYPE_TEXT_STRING) {
      return 2006;
   }
   QCBORDecode_ExitMap(&DCtx);
   if(QCBORDecode_GetNext(&DCtx, &Item1) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 2007;
   }
#endif /* !QCBOR_DISABLE_NON_INTEGER_LABELS */

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSimpleArray), 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   int64_t nDecodedInt2;

   UsefulBufC String;
   QCBORDecode_GetTextStringInMapN(&DCtx, 88, &String);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_MAP_NOT_ENTERED){
      return 2009;
   }
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int",  &nDecodedInt2);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_MAP_NOT_ENTERED){
      return 2008;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */


   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyMap), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   // This will fail because the map is empty.
   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int",  &nDecodedInt2);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_LABEL_NOT_FOUND){
      return 2010;
   }
   QCBORDecode_ExitMap(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS){
      return 2011;
   }


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyInDefinteLengthMap), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   // This will fail because the map is empty.
   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int",  &nDecodedInt2);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_LABEL_NOT_FOUND){
      return 2012;
   }
   QCBORDecode_ExitMap(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS){
      return 2013;
   }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */


   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spArrayOfEmpty), 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetByteString(&DCtx, &String);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_ExitMap(&DCtx);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_GetInt64(&DCtx, &nDecodedInt2);
   QCBORDecode_ExitArray(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS) {
      return 2014;
   }

   int64_t nInt;
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spRecoverableMapErrors), 0);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterMap(&DCtx, NULL);
#ifndef QCBOR_DISABLE_TAGS
   QCBORDecode_GetInt64InMapN(&DCtx, 0x01, &nInt);
   uErr = QCBORDecode_GetError(&DCtx);
#if QCBOR_MAX_TAGS_PER_ITEM <= 4
   if(uErr != QCBOR_ERR_TOO_MANY_TAGS) {
      return 2021;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != CBOR_TAG_INVALID64) {
      return 2121;
   }
   (void)QCBORDecode_GetAndResetError(&DCtx);
#else
   if(uErr != QCBOR_SUCCESS) {
      return 2021;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM <= 4 */
#endif /* ! QCBOR_DISABLE_TAGS */


#ifndef QCBOR_DISABLE_TAGS
   QCBORDecode_GetTEpochDateInMapN(&DCtx, 0x04, QCBOR_TAG_REQUIREMENT_TAG, &nInt);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_DATE_OVERFLOW)) {
      return 2024;
   }
#endif

   QCBORDecode_GetInt64InMapN(&DCtx, 0x05, &nInt);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_DECODE_DUPLICATE_LABEL) {
      return 2025;
   }

   QCBORDecode_GetInt64InMapN(&DCtx, 0x08, &nInt);

   QCBORDecode_ExitMap(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS) {
      return 2026;
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spUnRecoverableMapError1), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetInt64InMapN(&DCtx, 0x01, &nInt);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_BAD_BREAK) {
      return 2030;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spUnRecoverableMapError2), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetInt64InMapN(&DCtx, 0x01, &nInt);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
      return 2031;
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spUnRecoverableMapError3), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetInt64InMapN(&DCtx, 0x01, &nInt);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_HIT_END) {
      return 2032;
   }

   /* Encode CBOR nested 259 levels deep to test decoding too-deep nesting,
    * no matter what nesting depth is configured. */
   UsefulBufC         TooDeepArrays;
   TooDeepArrays = MakeDeeplyNested(QCBOR_MAX_MAX_ARRAY_NESTING + 4);

   QCBORDecode_Init(&DCtx, TooDeepArrays, 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   /* Search map for item that doesn't exist to trigger overflow error */
   QCBORDecode_EnterArrayFromMapN(&DCtx, 01);
   uErr = QCBORDecode_GetAndResetError(&DCtx);
   if(uErr != QCBOR_ERR_DECODE_NESTING_TOO_DEEP) {
      return 2033;
   }

   /* [[_ [1]], 0] */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spIndefNestX), 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_VGetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_INT64 && Item1.val.int64 != 1) {
      return 6700;
   }
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_VGetNext(&DCtx, &Item1);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 6702;
   }
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_VGetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_INT64 && Item1.val.int64 != 0) {
      return 6700;
   }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_MAP) {
      return 2401;
   }
   if(QCBORDecode_GetError(&DCtx)) {
      return 2402;
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);
   QCBORDecode_VGetNext(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_MAP ||
      Item1.val.uCount != 3 ||
      Item1.uNextNestLevel != 1) {
      return 2403;
   }
   if(QCBORDecode_GetError(&DCtx)) {
      return 2404;
   }
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_INT64 ||
      Item1.uNextNestLevel != 1 ||
      Item1.val.int64 != 42) {
      return 2405;
   }
   if(QCBORDecode_GetError(&DCtx)) {
      return 2406;
   }
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_ARRAY ||
      Item1.uNestingLevel != 1 ||
      Item1.uNextNestLevel != 1 ||
      Item1.val.uCount != 2) {
      return 2407;
   }
   if(QCBORDecode_GetError(&DCtx)) {
      return 2408;
   }
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_MAP ||
      Item1.uNestingLevel != 1 ||
      Item1.uNextNestLevel != 0 ||
      Item1.val.uCount != 4) {
      return 2409;
   }
   if(QCBORDecode_GetError(&DCtx)) {
      return 2410;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   nReturn = DecodeNestedIterate();


   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(not_well_formed_submod_section), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_EnterMapFromMapN(&DCtx, 20);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_BAD_INT) {
      return 2500;
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBadConsumeInput), 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 2600;
   }

#ifndef QCBOR_DISABLE_TAGS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBadConsumeInput2), 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
#define EXPECTED_ERR_INPUT2 (QCBOR_MAX_TAGS_PER_ITEM < 5 ? QCBOR_ERR_TOO_MANY_TAGS : QCBOR_SUCCESS)
   if(QCBORDecode_GetError(&DCtx) != EXPECTED_ERR_INPUT2) {
      return 2700;
   }

   /* Test enter error handling with too many tag numbers */
   QCBORDecode_Init(&DCtx, (UsefulBufC){"\xD8\xE0\xD8\xE1\xD8\xE2\xD8\xE3\xD8\xE4\x80", 11}, 0);
   QCBORDecode_EnterArray(&DCtx, &Item1);
#if QCBOR_MAX_TAGS_PER_ITEM <= 4
   if(Item1.uDataType != QCBOR_TYPE_NONE) {
      return 4800;
   }
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_TOO_MANY_TAGS) {
      return 4801;
   }
#else /* QCBOR_MAX_TAGS_PER_ITEM <= 4 */
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNPROCESSED_TAG_NUMBER) {
      return 4802;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM <= 4 */

   /* Again with a NULL pItem for extra check */
   QCBORDecode_Init(&DCtx, (UsefulBufC){"\xD8\xE0\xD8\xE1\xD8\xE2\xD8\xE3\xD8\xE4\x80", 11}, 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
#if QCBOR_MAX_TAGS_PER_ITEM <= 4
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_TOO_MANY_TAGS) {
      return 4803;
   }
#else /* QCBOR_MAX_TAGS_PER_ITEM <= 4 */
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNPROCESSED_TAG_NUMBER) {
      return 4804;
   }
#endif /* QCBOR_MAX_TAGS_PER_ITEM <= 4 */

#endif /* ! QCBOR_DISABLE_TAGS */


   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBadConsumeInput4), 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 2900;
   }
#else /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_INDEF_LEN_ARRAYS_DISABLED) {
      return 2901;
   }
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBadConsumeInput5), 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_MAP_LABEL_TYPE) {
      return 3000;
   }

   /* When consuming stops early, uNextNestLevel keeps the value
    * QCBORDecode_VGetNext() returned for the array */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBadConsumeInput6), 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 3001;
   }
   if(Item1.uDataType != QCBOR_TYPE_ARRAY || Item1.uNextNestLevel != 1) {
      return 3002;
   }

   /* When QCBORDecode_VGetNext() fails, QCBORDecode_VGetNextConsume()
    * must return without consuming, so the error isn't overwritten
    * with the success of consuming a QCBOR_TYPE_NONE item. Here the
    * first item is not well-formed (reserved additional info 28). */
   QCBORDecode_Init(&DCtx, (UsefulBufC){"\x1c", 1}, 0);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNSUPPORTED) {
      return 3003;
   }
   if(Item1.uDataType != QCBOR_TYPE_NONE || Item1.uLabelType != QCBOR_TYPE_NONE) {
      return 3004;
   }

   /* Same when the error is already set before the call. The error
    * must stay and nothing must be consumed. */
   QCBORDecode_Init(&DCtx, (UsefulBufC){"\x82\x00\x00", 3}, 0);
   QCBORDecode_SetError(&DCtx, QCBOR_ERR_FIRST_USER_DEFINED);
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_FIRST_USER_DEFINED) {
      return 3005;
   }
   if(Item1.uDataType != QCBOR_TYPE_NONE || Item1.uLabelType != QCBOR_TYPE_NONE) {
      return 3006;
   }
   QCBORDecode_VGetNextConsume(&DCtx, &Item1);
   if(Item1.uDataType != QCBOR_TYPE_ARRAY || Item1.val.uCount != 2) {
      return 3007;
   }
   if(QCBORDecode_Finish(&DCtx) != QCBOR_SUCCESS) {
      return 3008;
   }

   /* GetItemsInMap search for nothing on an item that isn't a map */
   memset(SearchItems, 0, sizeof SearchItems);
   SearchItems[0].uLabelType = QCBOR_TYPE_NONE;

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spOneInteger), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetItemsInMap(&DCtx, SearchItems);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_MAP_NOT_ENTERED) {
      return 3800;
   }
   if(SearchItems[0].uLabelType != QCBOR_TYPE_NONE) {
      return 3801;
   }

   /* GetItemsInMap search for nothing on an empty Map */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyMap), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   memset(SearchItems, 0, sizeof SearchItems);
   SearchItems[0].uLabelType = QCBOR_TYPE_NONE;
   QCBORDecode_GetItemsInMap(&DCtx, SearchItems);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 3810;
   }
   if(SearchItems[0].uLabelType != QCBOR_TYPE_NONE) {
      return 3811;
   }

   /* GetItemsInMap search for nothing on an empty array */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyArray), 0);
   QCBORDecode_EnterArray(&DCtx, NULL);

   memset(SearchItems, 0, sizeof SearchItems);
   SearchItems[0].uLabelType = QCBOR_TYPE_NONE;
   QCBORDecode_GetItemsInMap(&DCtx, SearchItems);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_MAP_NOT_ENTERED) {
      return 3820;
   }
   if(SearchItems[0].uLabelType != QCBOR_TYPE_NONE) {
      return 3821;
   }

   /* GetItems on an empty map */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyMap), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);

   SearchItems[0].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[0].label.int64 = 0;
   SearchItems[0].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[1].uLabelType  = QCBOR_TYPE_NONE;
   QCBORDecode_GetItemsInMap(&DCtx, SearchItems);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4000;
   }
   if(SearchItems[0].uDataType != QCBOR_TYPE_NONE) {
      return 4001;
   }

   /* Get Items with call back on empty map */
   SearchItems[0].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[0].label.int64 = 0;
   SearchItems[0].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[1].uLabelType  = QCBOR_TYPE_NONE;
   QCBORDecode_GetItemsInMapWithCallback(&DCtx, SearchItems, NULL, CBTest);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4002;
   }
   if(SearchItems[0].uDataType != QCBOR_TYPE_NONE) {
      return 4003;
   }

   /* Test exiting an empty map */
   QCBORDecode_ExitMap(&DCtx);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4702;
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNested), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);

   /* GetItems test */
   SearchItems[0].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[0].label.int64 = 3;
   SearchItems[0].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[1].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[1].label.int64 = 1;
   SearchItems[1].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[2].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[2].label.int64 = 99;
   SearchItems[2].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[3].uLabelType  = QCBOR_TYPE_NONE;
   QCBORDecode_GetItemsInMap(&DCtx, SearchItems);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4104;
   }
   if(SearchItems[0].uDataType != QCBOR_TYPE_INT64 ||
      SearchItems[1].uDataType != QCBOR_TYPE_INT64 ||
      SearchItems[0].val.int64 != 3 ||
      SearchItems[1].val.int64 != 1 ||
      SearchItems[2].uDataType != QCBOR_TYPE_NONE) {
      return 4103;
   }


   /* Test callback */
   SearchItems[0].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[0].label.int64 = 3;
   SearchItems[0].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[1].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[1].label.int64 = 1;
   SearchItems[1].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[2].uLabelType  = QCBOR_TYPE_NONE;

   struct CbTest2Ctx CTX;
   CTX.error  = false;
   CTX.found2 = false;
   CTX.found4 = false;
   QCBORDecode_GetItemsInMapWithCallback(&DCtx, SearchItems, &CTX, CBTest2);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4204;
   }
   if(!CTX.found2 || !CTX.found4) {
      return 4201;
   }

   if(SearchItems[0].uDataType != QCBOR_TYPE_INT64 || SearchItems[1].uDataType != QCBOR_TYPE_INT64) {
      return 4203;
   }

   /* Test error-exit from callback */
   SearchItems[0].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[0].label.int64 = 2;
   SearchItems[0].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[1].uLabelType  = QCBOR_TYPE_INT64;
   SearchItems[1].label.int64 = 1;
   SearchItems[1].uDataType   = QCBOR_TYPE_ANY;
   SearchItems[2].uLabelType  = QCBOR_TYPE_NONE;

   CTX.error  = false;
   CTX.found2 = false;
   CTX.found4 = false;
   QCBORDecode_GetItemsInMapWithCallback(&DCtx, SearchItems, &CTX, CBTest2);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_CALLBACK_FAIL) {
      return 4306;
   }

   /* Test while in error condition */
   QCBORDecode_GetItemsInMap(&DCtx, SearchItems);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_CALLBACK_FAIL) {
      return 4309;
   }

   /* Test QCBORDecode_GetItemInMapN (covered indireclty by many other tests) */
   QCBORItem Item;
   QCBORDecode_GetItemInMapN(&DCtx, 1, QCBOR_TYPE_ANY, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_CALLBACK_FAIL) {
      return 4311;
   }

   /* Test QCBORDecode_GetItemInMapN (covered indireclty by many other tests) */
   (void)QCBORDecode_GetAndResetError(&DCtx);
   QCBORDecode_GetItemInMapN(&DCtx, 1, QCBOR_TYPE_ANY, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4704;
   }
   if(Item.uDataType != QCBOR_TYPE_INT64 || Item.val.int64 != 1) {
      return 4707;
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetItemInMapSZ(&DCtx, "map in a map", QCBOR_TYPE_ANY, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4804;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 4) {
      return 4807;
   }

   QCBORDecode_GetItemInMapSZ(&DCtx, "xxx", QCBOR_TYPE_ANY, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 4754;
   }
   QCBORDecode_GetItemInMapSZ(&DCtx, "map in a map", QCBOR_TYPE_ANY, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 4754;
   }


#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   nReturn = Uint64BitMapLabelsTest();
   if(nReturn) {
      return nReturn;
   }

   nReturn = EnterMapCursorTest();

   return nReturn;
}

struct NumberConversion {
   char       *szDescription;
   UsefulBufC  CBOR;
   uint32_t    uToInt64Types;
   int64_t     nConvertedToInt64;
   QCBORError  uErrorInt64;
   uint32_t    uToUInt64Types;
   uint64_t    uConvertToUInt64;
   QCBORError  uErrorUint64;
   uint32_t    uToDoubleTypes;
   double      dConvertToDouble;
   QCBORError  uErrorDouble;
};

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
#define EXP_AND_MANTISSA_ERROR(x) x
#else /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */
#define EXP_AND_MANTISSA_ERROR(x) QCBOR_ERR_UNEXPECTED_TYPE
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */


#define CONVERT_ALL 0xffffUL /* See QCBORDecodeNumberConvert */

static const struct NumberConversion NumberConversions[] = {
#ifndef QCBOR_DISABLE_TAGS
   {
      "Big float: INT64_MIN * 2^-1 to test handling of INT64_MIN",
      {(uint8_t[]){0xC5, 0x82, 0x20, 0x3B, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 12},
      CONVERT_ALL,
      -4611686018427387904LL, /* INT64_MIN / 2 */
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_NUMBER_SIGN_CONVERSION),
      CONVERT_ALL,
      -4.6116860184273879E+18,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      /* -1 - 0x8000000000000000 == -(2^63 + 1), one too negative for
       * int64_t. As a double it rounds to exactly (double)INT64_MIN. */
      "negative bignum -9223372036854775809, one too negative for int64_t",
      {(uint8_t[]){0xc3, 0x48, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 10},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      (double)INT64_MIN,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      "most negative int that fits in int64_t (INT64_MIN)",
      {(uint8_t[]){0xc3, 0x48, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 10},
      CONVERT_ALL,
      INT64_MIN,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      (double)INT64_MIN,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      "negative bignum -1",
      {(uint8_t[]){0xc3, 0x41, 0x00}, 3},
      CONVERT_ALL,
      -1,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -1.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      /* The offset-of-one carries into a new byte here: the encoded
       * mantissa is 0xFFFF and the value is -65536 == -0x010000. */
      "negative bignum -65536, offset-of-one carries into a new byte",
      {(uint8_t[]){0xc3, 0x42, 0xff, 0xff}, 4},
      CONVERT_ALL,
      -65536,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -65536.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      "positive bignum UINT64_MAX, the largest that fits in uint64_t",
      {(uint8_t[]){0xc2, 0x48, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 10},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      UINT64_MAX,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      18446744073709551615.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      "positive bignum 18446744073709551616 (2^64), one too big for uint64_t",
      {(uint8_t[]){0xc2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 11},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      18446744073709551616.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      /* TODO: confirm. Leading zeros are legal in a tag 2 big number
       * (they are just not preferred serialization), so this should
       * decode as 7. */
      "positive bignum 7 with leading zero bytes",
      {(uint8_t[]){0xc2, 0x43, 0x00, 0x00, 0x07}, 5},
      CONVERT_ALL,
      7,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      7,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      7.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      "positive bignum 0, empty big number string",
      {(uint8_t[]){0xc2, 0x40}, 2},
      CONVERT_ALL,
      0,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      "Decimal Fraction with positive bignum 257 * 10^3",
      {(uint8_t[]){0xC4, 0x82, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
         0xC2, 0x42, 0x01, 0x01}, 15},
      CONVERT_ALL,
      257000,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      257000,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      257000.0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "bigfloat with negative bignum -258 * 2^3",
      {(uint8_t[]){0xC5, 0x82, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
         0xC3, 0x42, 0x01, 0x01}, 15},
      CONVERT_ALL,
      -2064,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_NUMBER_SIGN_CONVERSION),
      CONVERT_ALL,
      -2064.0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "bigfloat with positive bignum 257 * 2^3",
      {(uint8_t[]){0xC5, 0x82, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
         0xC2, 0x42, 0x01, 0x01}, 15},
      CONVERT_ALL,
      2056,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      2056,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      2056.0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "negative bignum 0xc349010000000000000000 -18446744073709551617",
      {(uint8_t[]){0xc3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 11},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -18446744073709551617.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
   {
      "Positive bignum 0x01020304 indefinite length string",
      {(uint8_t[]){0xC2, 0x5f, 0x42, 0x01, 0x02, 0x41, 0x03, 0x41, 0x04, 0xff}, 10},
      CONVERT_ALL,
      0x01020304,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0x01020304,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      16909060.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   {
      "Decimal Fraction with neg bignum [9223372036854775807, -4759477275222530853137]",
      {(uint8_t[]){0xC4, 0x82, 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
         0xC3, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10,}, 23},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_NUMBER_SIGN_CONVERSION),
      CONVERT_ALL,
      -INFINITY,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "big float [9223372036854775806, 9223372036854775806]",
      {(uint8_t[]){0xC5, 0x82, 0x1B, 0x7f, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
         0x1B, 0x7f, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE}, 20},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      INFINITY,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "Big float 3 * 2^2",
      {(uint8_t[]){0xC5, 0x82, 0x02, 0x03}, 4},
      CONVERT_ALL,
      12,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      12,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      12.0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "Decimal fraction 3/10",
      {(uint8_t[]){0xC4, 0x82, 0x20, 0x03}, 4},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0.30000000000000004,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "Decimal fraction -3/10",
      {(uint8_t[]){0xC4, 0x82, 0x20, 0x22}, 4},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_NUMBER_SIGN_CONVERSION),
      CONVERT_ALL,
      -0.30000000000000004,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "Decimal fraction -3/10, neg bignum mantissa",
      {(uint8_t[]){0xC4, 0x82, 0x20, 0xc3, 0x41, 0x02}, 6},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_NUMBER_SIGN_CONVERSION),
      CONVERT_ALL,
      -0.30000000000000004,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "Decimal fraction 100 * 10^-1 == 10, exact despite negative exponent",
      {(uint8_t[]){0xC4, 0x82, 0x20, 0x18, 0x64}, 5},
      CONVERT_ALL,
      10,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      10,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      CONVERT_ALL,
      10.0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "extreme pos bignum",
      {(uint8_t[]){0xc2, 0x59, 0x01, 0x90,
         // 50 rows of 8 is 400 digits.
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0},
         404},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      INFINITY,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
   },
   {
      "extreme neg bignum",
      {(uint8_t[]){0xc3, 0x59, 0x01, 0x90,
         // 50 rows of 8 is 400 digits.
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
         0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0},
         404},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -INFINITY,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      /* The array is [exponent, mantissa], so this is
       * 9223372036854775806 * 2^-9223372036854775807, which underflows
       * to zero. */
      "big float underflow [-9223372036854775807, 9223372036854775806]",
      {(uint8_t[]){
         0xC5, 0x82,
         0x3B, 0x7f, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
         0x1B, 0x7f, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE}, 20},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "bigfloat that evaluates to -INFINITY",
      {(uint8_t[]){
         0xC5, 0x82,
         0x1B, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
         0xC3, 0x42, 0x01, 0x01}, 15},
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW),
      CONVERT_ALL,
      0,
      EXP_AND_MANTISSA_ERROR(QCBOR_ERR_NUMBER_SIGN_CONVERSION),
      CONVERT_ALL,
      -INFINITY,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
   {
      "Positive bignum 0xffff",
      {(uint8_t[]){0xC2, 0x42, 0xff, 0xff}, 4},
      CONVERT_ALL,
      65536-1,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0xffff,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      65535.0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS)
   },
   {
      /* Type restriction: the input is a big number but only XINT64 is
       * allowed, so all three conversions must refuse it. */
      "Type error: big number input, big numbers not allowed",
      {(uint8_t[]){0xC2, 0x42, 0xff, 0xff}, 4},
      QCBOR_CONVERT_TYPE_XINT64,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_XINT64,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_XINT64,
      0.0,
      QCBOR_ERR_UNEXPECTED_TYPE,
   },
   {
      /* Type restriction: a decimal fraction with everything but
       * decimal fractions allowed. */
      "Type error: decimal fraction input, decimal fractions not allowed",
      {(uint8_t[]){0xC4, 0x82, 0x20, 0x03}, 4},
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_FLOAT | QCBOR_CONVERT_TYPE_BIG_NUM,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_FLOAT | QCBOR_CONVERT_TYPE_BIG_NUM,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_FLOAT | QCBOR_CONVERT_TYPE_BIG_NUM,
      0.0,
      QCBOR_ERR_UNEXPECTED_TYPE
   },
   {
      "Big float 3 * 2^2, only XINT64 and big floats allowed",
      {(uint8_t[]){0xC5, 0x82, 0x02, 0x03}, 4},
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_BIGFLOAT,
      12,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_BIGFLOAT,
      12,
      EXP_AND_MANTISSA_ERROR(QCBOR_SUCCESS),
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_BIGFLOAT,
      12.0,
      EXP_AND_MANTISSA_ERROR(FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS))
   },
#endif /* QCBOR_DISABLE_TAGS */
   {
      "Positive integer 18446744073709551615",
      {(uint8_t[]){0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      18446744073709551615ULL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      18446744073709551615.0,
      QCBOR_SUCCESS
   },

   {
      "Positive integer 0",
      {(uint8_t[]){0x0}, 1},
      CONVERT_ALL,
      0LL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0ULL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0.0,
      QCBOR_SUCCESS
   },
   {
      "Negative integer -9223372036854775808 (INT64_MIN)",
      {(uint8_t[]){0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, 9},
      CONVERT_ALL,
      -9223372036854775807LL-1, // INT64_MIN
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0ULL,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -9223372036854775808.0,
      QCBOR_SUCCESS
   },
   {
      "Negative integer -18446744073709551616 (-2^64)",
      {(uint8_t[]){0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0ULL,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -18446744073709551616.0,
      QCBOR_SUCCESS
   },
   {
      /* 2^53 + 1 is exact in an int64_t but not in a double. It is
       * halfway between 2^53 and 2^53 + 2 and the tie goes to the
       * even significand, 2^53. This pins down that a lossy integer
       * to double conversion is a success, not an error. */
      "Positive integer 9007199254740993 (2^53 + 1), not exact as a double",
      {(uint8_t[]){0x1b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, 9},
      CONVERT_ALL,
      9007199254740993LL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      9007199254740993ULL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      9007199254740992.0,
      QCBOR_SUCCESS
   },
   {
      /* 2^53 + 3 is halfway between 2^53 + 2 and 2^53 + 4. The tie
       * goes to the even significand, 2^53 + 4, so this rounds up. */
      "Positive integer 9007199254740995 (2^53 + 3), rounds up to 2^53 + 4",
      {(uint8_t[]){0x1b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}, 9},
      CONVERT_ALL,
      9007199254740995LL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      9007199254740995ULL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      9007199254740996.0,
      QCBOR_SUCCESS
   },
   {
      /* -(2^53 + 1) is a tie between -2^53 and -(2^53 + 2). Ties go to
       * the even significand, -2^53, the same as for positive values. */
      "Negative integer -9007199254740993 (-(2^53 + 1)), rounds to -2^53",
      {(uint8_t[]){0x3b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
      CONVERT_ALL,
      -9007199254740993LL,
      QCBOR_SUCCESS,
      CONVERT_ALL,
      0ULL,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -9007199254740992.0,
      QCBOR_SUCCESS
   },
   {
      /* -9223372036854778880 is -1 - 9223372036854778879. Its nearest
       * double is -9223372036854779904. Rounding 9223372036854778879
       * first and then subtracting 1 gives -9223372036854777856, one
       * step off, so this checks the 1 is added before rounding. */
      "Negative integer -9223372036854778880, a 65-bit negative that must round once",
      {(uint8_t[]){0x3b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0xff}, 9},
      CONVERT_ALL,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      CONVERT_ALL,
      0ULL,
      QCBOR_ERR_NUMBER_SIGN_CONVERSION,
      CONVERT_ALL,
      -9223372036854779904.0,
      QCBOR_SUCCESS
   },
   {
      "Double Floating point value 100.3",
      {(uint8_t[]){0xfb, 0x40, 0x59, 0x13, 0x33, 0x33, 0x33, 0x33, 0x33}, 9},
      CONVERT_ALL,
      100L,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
      CONVERT_ALL,
      100ULL,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
      CONVERT_ALL,
      100.3,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS),
   },
   {
      "Single-precision floating point value NaN 0xfa7fc00000",
      {(uint8_t[]){0xfa, 0x7f, 0xc0, 0x00, 0x00}, 5},
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      NAN,
      FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS),
   },
   {
      "half-precision Floating point value -4",
      {(uint8_t[]){0xf9, 0xc4, 0x00}, 3},
      CONVERT_ALL,
      -4,
      FLOAT_ERR_CODE_NO_PREF_FLOAT_NO_FLOAT_HW(QCBOR_SUCCESS),
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_PREF_FLOAT_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      -4.0,
      FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
   },
   {
      "+infinity single precision",
      {(uint8_t[]){0xfa, 0x7f, 0x80, 0x00, 0x00}, 5},
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      INFINITY,
      FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
   },
   {
      "-infinity single precision",
      {(uint8_t[]){0xfa, 0xff, 0x80, 0x00, 0x00}, 5},
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      0,
      FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
      CONVERT_ALL,
      -INFINITY,
      FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
   },
   {
      "Type error conversion for float",
      {(uint8_t[]){0xfa, 0xff, 0x80, 0x00, 0x00}, 5},
      QCBOR_CONVERT_TYPE_XINT64,
      0,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_UNEXPECTED_TYPE),
      QCBOR_CONVERT_TYPE_XINT64,
      0,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_UNEXPECTED_TYPE),
      QCBOR_CONVERT_TYPE_XINT64,
      0.0,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_UNEXPECTED_TYPE)
   },
   {
      "Type error conversion for double",
      {(uint8_t[]){0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
      QCBOR_CONVERT_TYPE_XINT64,
      1,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_UNEXPECTED_TYPE),
      QCBOR_CONVERT_TYPE_XINT64,
      1,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_UNEXPECTED_TYPE),
      QCBOR_CONVERT_TYPE_XINT64,
      0.0,
      FLOAT_ERR_CODE_NO_FLOAT(QCBOR_ERR_UNEXPECTED_TYPE)
   },
   {
      "Positive integer 100, only XINT64 allowed",
      {(uint8_t[]){0x18, 0x64}, 2},
      QCBOR_CONVERT_TYPE_XINT64,
      100,
      QCBOR_SUCCESS,
      QCBOR_CONVERT_TYPE_XINT64,
      100,
      QCBOR_SUCCESS,
      QCBOR_CONVERT_TYPE_XINT64,
      100.0,
      QCBOR_SUCCESS
   },
   {
      /* The item is a type 0 integer, which is exactly what all three
       * conversions handle natively, but XINT64 is not in the mask, so
       * every one of them must refuse it. This is the mirror of "Type
       * error conversion to int64 and uint64: double input, floats not
       * allowed" above. No float is decoded and no conversion is
       * attempted, so the error does not depend on any of the floating
       * point build options. */
      "Type error: positive integer 100 input, only floats allowed",
      {(uint8_t[]){0x18, 0x64}, 2},
      QCBOR_CONVERT_TYPE_FLOAT,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_FLOAT,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_FLOAT,
      0.0,
      QCBOR_ERR_UNEXPECTED_TYPE
   },
   {
      /* Same as above for a type 1 integer, so the negative path
       * through the type check is covered too. */
      "Type error: negative integer -100 input, only floats allowed",
      {(uint8_t[]){0x38, 0x63}, 2},
      QCBOR_CONVERT_TYPE_FLOAT,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_FLOAT,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_FLOAT,
      0.0,
      QCBOR_ERR_UNEXPECTED_TYPE
   },
   {
      "Type error: 9223372036854775808 (2^63) input, only floats allowed",
      {(uint8_t[]){0x1b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
      QCBOR_CONVERT_TYPE_FLOAT,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_FLOAT,
      0,
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_CONVERT_TYPE_FLOAT,
      0.0,
      QCBOR_ERR_UNEXPECTED_TYPE
   },
   {
      "9223372036854775808 (2^63), XINT64 allowed: int64 overflows, uint64 succeeds",
      {(uint8_t[]){0x1b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
      QCBOR_CONVERT_TYPE_XINT64,
      0,
      QCBOR_ERR_CONVERSION_UNDER_OVER_FLOW,
      QCBOR_CONVERT_TYPE_XINT64,
      9223372036854775808ULL,
      QCBOR_SUCCESS,
      QCBOR_CONVERT_TYPE_XINT64,
      9223372036854775808.0,
      QCBOR_SUCCESS
   },
   {
         "single precision 2^31, too large for a 32-bit long",
         {(uint8_t[]){0xfa, 0x4f, 0x00, 0x00, 0x00}, 5},
      CONVERT_ALL,
         2147483648LL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
      CONVERT_ALL,
         2147483648ULL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
      CONVERT_ALL,
         2147483648.0,
      FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "single precision -2^31",
         {(uint8_t[]){0xfa, 0xcf, 0x00, 0x00, 0x00}, 5},
         CONVERT_ALL,
         -2147483648LL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         -2147483648.0,
         FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "single precision largest value < 2^63",
         {(uint8_t[]){0xfa, 0x5e, 0xff, 0xff, 0xff}, 5},
         CONVERT_ALL,
         9223371487098961920LL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         9223371487098961920ULL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         9223371487098961920.0,
         FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "single precision 2^63, too large for int64_t",
         {(uint8_t[]){0xfa, 0x5f, 0x00, 0x00, 0x00}, 5},
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         9223372036854775808ULL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         9223372036854775808.0,
         FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "single precision -2^63, INT64_MIN",
         {(uint8_t[]){0xfa, 0xdf, 0x00, 0x00, 0x00}, 5},
         CONVERT_ALL,
         INT64_MIN,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         -9223372036854775808.0,
         FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "single precision -2^64, too small for int64_t",
         {(uint8_t[]){0xfa, 0xdf, 0x80, 0x00, 0x00}, 5},
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         -18446744073709551616.0,
         FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "single precision 2^64, too large for uint64_t",
         {(uint8_t[]){0xfa, 0x5f, 0x80, 0x00, 0x00}, 5},
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         18446744073709551616.0,
         FLOAT_ERR_CODE_NO_PREF_FLOAT(QCBOR_SUCCESS)
      },
      {
         "double precision -2.5, rounded away from zero",
         {(uint8_t[]){0xfb, 0xc0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
         CONVERT_ALL,
         -3,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         -2.5,
         FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS)
      },
      {
         "double precision largest value < 2^63",
         {(uint8_t[]){0xfb, 0x43, 0xdf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9},
         CONVERT_ALL,
         9223372036854774784LL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         9223372036854774784ULL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         9223372036854774784.0,
         FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS)
      },
      {
         "double precision 2^63, too large for int64_t",
         {(uint8_t[]){0xfb, 0x43, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         9223372036854775808ULL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         9223372036854775808.0,
         FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS)
      },
      {
         "double precision -2^63, INT64_MIN",
         {(uint8_t[]){0xfb, 0xc3, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
         CONVERT_ALL,
         INT64_MIN,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         -9223372036854775808.0,
         FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS)
      },
      {
         "double precision largest value < 2^64",
         {(uint8_t[]){0xfb, 0x43, 0xef, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9},
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         18446744073709549568ULL,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS),
         CONVERT_ALL,
         18446744073709549568.0,
         FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS)
      },
      {
         "double precision 2^64, too large for uint64_t",
         {(uint8_t[]){0xfb, 0x43, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9},
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         0,
         FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_ERR_FLOAT_EXCEPTION),
         CONVERT_ALL,
         18446744073709551616.0,
         FLOAT_ERR_CODE_NO_FLOAT(QCBOR_SUCCESS)
      },
};


static int32_t SetUpDecoder(QCBORDecodeContext *pDCtx, UsefulBufC CBOR, UsefulBuf Pool)
{
   QCBORDecode_Init(pDCtx, CBOR, QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(pDCtx);

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
   if(QCBORDecode_SetMemPool(pDCtx, Pool, 0)) {
      return 1;
   }
#else /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   (void)Pool;
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   return 0;
}


int32_t IntegerConvertTest(void)
{
   uint64_t uInt;


   const int nNumTests = C_ARRAY_COUNT(NumberConversions,
                                       struct NumberConversion);

   for(int nIndex = 0; nIndex < nNumTests; nIndex++) {
      const struct NumberConversion *pF = &NumberConversions[nIndex];

      // Set up the decoding context including a memory pool so that
      // indefinite length items can be checked
      QCBORDecodeContext DCtx;
      UsefulBuf_MAKE_STACK_UB(Pool, 100);

      /* ----- test conversion to int64_t ------ */
      if(SetUpDecoder(&DCtx, pF->CBOR, Pool)) {
         return (int32_t)(3333+nIndex);
      }

      if(nIndex == 16) {
         uInt = 99; // For break point only
      }

      int64_t nInt;
      QCBORDecode_GetInt64ConvertAll(&DCtx, pF->uToInt64Types, &nInt);
      if(QCBORDecode_GetError(&DCtx) != pF->uErrorInt64) {
         return (int32_t)(2000+nIndex);
      }
      if(pF->uErrorInt64 == QCBOR_SUCCESS && pF->nConvertedToInt64 != nInt) {
         return (int32_t)(3000+nIndex);
      }

      /* ----- test conversion to uint64_t ------ */
      if(SetUpDecoder(&DCtx, pF->CBOR, Pool)) {
         return (int32_t)(3333+nIndex);
      }

      QCBORDecode_GetUInt64ConvertAll(&DCtx, pF->uToUInt64Types, &uInt);
      if(QCBORDecode_GetError(&DCtx) != pF->uErrorUint64) {
         return (int32_t)(4000+nIndex);
      }
      if(pF->uErrorUint64 == QCBOR_SUCCESS && pF->uConvertToUInt64 != uInt) {
         return (int32_t)(5000+nIndex);
      }

      /* ----- test conversion to double ------ */
       if(SetUpDecoder(&DCtx, pF->CBOR, Pool)) {
         return (int32_t)(3333+nIndex);
      }

#ifndef USEFULBUF_DISABLE_ALL_FLOAT
      double d;
      QCBORDecode_GetDoubleConvertAll(&DCtx, pF->uToDoubleTypes, &d);
      if(QCBORDecode_GetError(&DCtx) != pF->uErrorDouble) {
         return (int32_t)(6000+nIndex);
      }
      if(pF->uErrorDouble == QCBOR_SUCCESS) {
         if(isnan(pF->dConvertToDouble)) {
            // NaN's can't be compared for equality. A NaN is
            // never equal to anything including another NaN
            if(!isnan(d)) {
               return (int32_t)(7000+nIndex);
            }
         } else {
            if(pF->dConvertToDouble != d) {
               return (int32_t)(8000+nIndex);
            }
         }
      }
#endif /* USEFULBUF_DISABLE_ALL_FLOAT */
   }

   return 0;
}


#if !defined(QCBOR_DISABLE_TAGS) && !defined(QCBOR_DISABLE_NON_INTEGER_LABELS)

/* Each value is under an integer label and a string label:
 * {1: 7,           "a": 7,
 *  2: 2(h'0100'),  "b": 2(h'0100'),
 *  3: 4([1, 3]),   "c": 4([1, 3]),
 *  4: 5([1, 3]),   "d": 5([1, 3])}
 */
static const uint8_t spNumbersInMap[] = {
   0xa8,
   0x01, 0x07,                    0x61, 0x61, 0x07,
   0x02, 0xc2, 0x42, 0x01, 0x00,  0x61, 0x62, 0xc2, 0x42, 0x01, 0x00,
   0x03, 0xc4, 0x82, 0x01, 0x03,  0x61, 0x63, 0xc4, 0x82, 0x01, 0x03,
   0x04, 0xc5, 0x82, 0x01, 0x03,  0x61, 0x64, 0xc5, 0x82, 0x01, 0x03
};


/* Calls all the ...ConvertAllInMapN() and ...ConvertAllInMapSZ()
 * functions on one value. Returns non-zero if a result isn't
 * uExpected. */
static int
ConvertAllInMap(QCBORDecodeContext *pDCtx,
                const int64_t       nLabel,
                const char         *szLabel,
                const uint64_t      uExpected)
{
   const enum QCBORDecodeNumberConvert uTypes = QCBOR_CONVERT_TYPE_XINT64 |
                                                QCBOR_CONVERT_TYPE_BIG_NUM;
   int64_t  nInt[2] = {0, 0};
   uint64_t uInt[2] = {0, 0};

   QCBORDecode_GetInt64ConvertAllInMapN(pDCtx, nLabel, uTypes, &nInt[0]);
   QCBORDecode_GetInt64ConvertAllInMapSZ(pDCtx, szLabel, uTypes, &nInt[1]);
   QCBORDecode_GetUInt64ConvertAllInMapN(pDCtx, nLabel, uTypes, &uInt[0]);
   QCBORDecode_GetUInt64ConvertAllInMapSZ(pDCtx, szLabel, uTypes, &uInt[1]);
#if !defined(USEFULBUF_DISABLE_ALL_FLOAT) && !defined(QCBOR_DISABLE_FLOAT_HW_USE)
   double dNum[2] = {0, 0};
   QCBORDecode_GetDoubleConvertAllInMapN(pDCtx, nLabel, uTypes, &dNum[0]);
   QCBORDecode_GetDoubleConvertAllInMapSZ(pDCtx, szLabel, uTypes, &dNum[1]);
   if(dNum[0] != (double)uExpected || dNum[1] != (double)uExpected) {
      return 1;
   }
#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT && ! QCBOR_DISABLE_FLOAT_HW_USE */

   return nInt[0] != (int64_t)uExpected || nInt[1] != (int64_t)uExpected ||
          uInt[0] != uExpected          || uInt[1] != uExpected;
}


/*
 * One call to each ...InMapN() and ...InMapSZ() function in
 * qcbor_number_decode.c. They are thin wrappers around functions
 * that are tested thoroughly elsewhere, so this is mostly for
 * coverage. Errors are sticky, so they are checked once after many
 * calls.
 */
int32_t NumberDecodeInMapTest(void)
{
   QCBORDecodeContext             DCtx;
   UsefulBufC                     BigNum[2];
   bool                           bNeg[2];
   int                            i;
   const enum QCBORDecodeTagReq   uTagReq = QCBOR_TAG_REQUIREMENT_TAG;
   static const uint8_t           spBig[] = {0x01, 0x00};
   UsefulBuf_MAKE_STACK_UB(       Buf, 16);

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNumbersInMap), 0);
   QCBORDecode_CompatibilityV1(&DCtx);
   QCBORDecode_EnterMap(&DCtx, NULL);

   /* An integer converts in the first, basic step */
   if(ConvertAllInMap(&DCtx, 1, "a", 7)) {
      return 1;
   }
   /* A big number falls through to the ...ConvertAll() step */
   if(ConvertAllInMap(&DCtx, 2, "b", 256)) {
      return 2;
   }

   /* Both results are the same value, so sharing Buf is OK */
   QCBORDecode_GetTBigNumberInMapN(&DCtx, 2, uTagReq, Buf, &BigNum[0], &bNeg[0]);
   QCBORDecode_GetTBigNumberInMapSZ(&DCtx, "b", uTagReq, Buf, &BigNum[1], &bNeg[1]);
   for(i = 0; i < 2; i++) {
      if(UsefulBuf_Compare(BigNum[i], UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBig)) || bNeg[i]) {
         return 3;
      }
   }

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
   /* All of these are mantissa 3, exponent 1 */
   int64_t              nMant[4], nExp[12];
   UsefulBufC           Mant[8];
   bool                 bMantNeg[8];
   static const uint8_t spThree[] = {0x03};

   QCBORDecode_GetTDecimalFractionInMapN(&DCtx, 3, uTagReq, &nMant[0], &nExp[0]);
   QCBORDecode_GetTDecimalFractionInMapSZ(&DCtx, "c", uTagReq, &nMant[1], &nExp[1]);
   QCBORDecode_GetTBigFloatInMapN(&DCtx, 4, uTagReq, &nMant[2], &nExp[2]);
   QCBORDecode_GetTBigFloatInMapSZ(&DCtx, "d", uTagReq, &nMant[3], &nExp[3]);
   QCBORDecode_GetTDecimalFractionBigMantissaInMapN(&DCtx, 3, uTagReq, Buf, &Mant[0], &bMantNeg[0], &nExp[4]);
   QCBORDecode_GetTDecimalFractionBigMantissaInMapSZ(&DCtx, "c", uTagReq, Buf, &Mant[1], &bMantNeg[1], &nExp[5]);
   QCBORDecode_GetTDecimalFractionBigMantissaRawInMapN(&DCtx, 3, uTagReq, Buf, &Mant[2], &bMantNeg[2], &nExp[6]);
   QCBORDecode_GetTDecimalFractionBigMantissaRawInMapSZ(&DCtx, "c", uTagReq, Buf, &Mant[3], &bMantNeg[3], &nExp[7]);
   QCBORDecode_GetTBigFloatBigMantissaInMapN(&DCtx, 4, uTagReq, Buf, &Mant[4], &bMantNeg[4], &nExp[8]);
   QCBORDecode_GetTBigFloatBigMantissaInMapSZ(&DCtx, "d", uTagReq, Buf, &Mant[5], &bMantNeg[5], &nExp[9]);
   QCBORDecode_GetTBigFloatBigMantissaRawInMapN(&DCtx, 4, uTagReq, Buf, &Mant[6], &bMantNeg[6], &nExp[10]);
   QCBORDecode_GetTBigFloatBigMantissaRawInMapSZ(&DCtx, "d", uTagReq, Buf, &Mant[7], &bMantNeg[7], &nExp[11]);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4;
   }
   for(i = 0; i < 12; i++) {
      if(nExp[i] != 1 || (i < 4 && nMant[i] != 3)) {
         return 5;
      }
      if(i < 8 && (UsefulBuf_Compare(Mant[i], UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spThree)) || bMantNeg[i])) {
         return 6;
      }
   }
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

   /* A missing label. The first call fails and every call after it
    * takes its early return on the error already set. */
   (void)ConvertAllInMap(&DCtx, 99, "z", 0);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 7;
   }

   return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS && ! QCBOR_DISABLE_NON_INTEGER_LABELS */


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS

int32_t CBORTestIssue134(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uCBORError;
   const uint8_t      spTestIssue134[] = { 0x5F, 0x40, 0xFF };

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTestIssue134),
                    QCBOR_DECODE_MODE_NORMAL);

   UsefulBuf_MAKE_STACK_UB(StringBuf, 200);
   QCBORDecode_SetMemPool(&DCtx, StringBuf, false);

   do {
      uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   } while (QCBOR_SUCCESS == uCBORError);

   uCBORError = QCBORDecode_Finish(&DCtx);

   return (int32_t)uCBORError;
}

#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */



static const uint8_t spSequenceTestInput[] = {
   /* 1. The valid date string "1985-04-12" */
   0x6a, '1','9','8','5','-','0','4','-','1','2', // Date string

   /* 2. */
   0x00,

   /* 3. A valid epoch date, 1400000000; Tue, 13 May 2014 16:53:20 GMT */
   0x1a, 0x53, 0x72, 0x4E, 0x00,

   /* 4. */
   0x62, 'h', 'i',
};


int32_t CBORSequenceDecodeTests(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uCBORError;
   size_t             uConsumed;

   // --- Test a sequence with extra bytes ---

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSequenceTestInput),
                    QCBOR_DECODE_MODE_NORMAL);

   // Get 1.
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uCBORError != QCBOR_SUCCESS) {
      return 1;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ) {
      return 2;
   }

   uCBORError = QCBORDecode_PartialFinish(&DCtx, &uConsumed);
   if(uCBORError != QCBOR_ERR_EXTRA_BYTES ||
      uConsumed != 11) {
      return 102;
   }

   // Get 2.
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uCBORError != QCBOR_SUCCESS) {
      return 66;
   }

   uCBORError = QCBORDecode_PartialFinish(&DCtx, &uConsumed);
   if(uCBORError != QCBOR_ERR_EXTRA_BYTES ||
      uConsumed != 12) {
      return 102;
   }

   // Get 3.
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uCBORError != QCBOR_SUCCESS) {
      return 2;
   }
   if(Item.uDataType != QCBOR_TYPE_INT64) {
      return 3;
   }

   // A sequence can have stuff at the end that may
   // or may not be valid CBOR. The protocol decoder knows
   // when to stop by definition of the protocol, not
   // when the top-level map or array is ended.
   // Finish still has to be called to know that
   // maps and arrays (if there were any) were closed
   // off correctly. When called like this it
   // must return the error QCBOR_ERR_EXTRA_BYTES.
   uCBORError = QCBORDecode_Finish(&DCtx);
   if(uCBORError != QCBOR_ERR_EXTRA_BYTES) {
      return 4;
   }

   // --- Test an empty input ----
   uint8_t empty[1];
   UsefulBufC Empty = {empty, 0};
   QCBORDecode_Init(&DCtx,
                    Empty,
                    QCBOR_DECODE_MODE_NORMAL);

   uCBORError = QCBORDecode_Finish(&DCtx);
   if(uCBORError != QCBOR_SUCCESS) {
      return 5;
   }


   // --- Sequence with unclosed indefinite length array ---
   static const uint8_t xx[] = {0x01, 0x9f, 0x02};

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(xx),
                    QCBOR_DECODE_MODE_NORMAL);

   // Get the first item
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uCBORError != QCBOR_SUCCESS) {
      return 7;
   }
   if(Item.uDataType != QCBOR_TYPE_INT64) {
      return 8;
   }

   // Get a second item
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   if(uCBORError != QCBOR_SUCCESS) {
      return 9;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return 10;
   }

   // Try to finish before consuming all bytes to confirm
   // that the still-open error is returned.
   uCBORError = QCBORDecode_Finish(&DCtx);
   if(uCBORError != QCBOR_ERR_ARRAY_OR_MAP_UNCONSUMED) {
      return 11;
   }
#else /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   if(uCBORError != QCBOR_ERR_INDEF_LEN_ARRAYS_DISABLED) {
      return 20;
   }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */


   // --- Sequence with a closed indefinite length array ---
   static const uint8_t yy[] = {0x01, 0x9f, 0xff};

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(yy),
                    QCBOR_DECODE_MODE_NORMAL);

   // Get the first item
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
   if(uCBORError != QCBOR_SUCCESS) {
      return 12;
   }
   if(Item.uDataType != QCBOR_TYPE_INT64) {
      return 13;
   }

   // Get a second item
   uCBORError = QCBORDecode_GetNext(&DCtx, &Item);
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS

   if(uCBORError != QCBOR_SUCCESS) {
      return 14;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return 15;
   }

   // Try to finish before consuming all bytes to confirm
   // that the still-open error is returned.
   uCBORError = QCBORDecode_Finish(&DCtx);
   if(uCBORError != QCBOR_SUCCESS) {
      return 16;
   }
#else /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
   if(uCBORError != QCBOR_ERR_INDEF_LEN_ARRAYS_DISABLED) {
      return 20;
   }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */


   return 0;
}



int32_t IntToTests(void)
{
   int nErrCode;
   int32_t n32;
   int16_t n16;
   int8_t n8;
   uint32_t u32;
   uint16_t u16;
   uint8_t u8;
   uint64_t u64;

   nErrCode = QCBOR_Int64ToInt32(1, &n32);
   if(nErrCode == -1 || n32 != 1) {
      return 1;
   }

   nErrCode = QCBOR_Int64ToInt32((int64_t)INT32_MAX, &n32);
   if(nErrCode == -1 || n32 != INT32_MAX) {
      return 2;
   }

   nErrCode = QCBOR_Int64ToInt32((int64_t)INT32_MIN, &n32);
   if(nErrCode == -1 || n32 != INT32_MIN) {
      return 3;
   }

   nErrCode = QCBOR_Int64ToInt32(((int64_t)INT32_MAX)+1, &n32);
   if(nErrCode != -1) {
      return 4;
   }

   nErrCode = QCBOR_Int64ToInt32(((int64_t)INT32_MIN)-1, &n32);
   if(nErrCode != -1) {
      return 5;
   }


   nErrCode = QCBOR_Int64ToInt16((int64_t)INT16_MAX, &n16);
   if(nErrCode == -1 || n16 != INT16_MAX) {
      return 6;
   }

   nErrCode = QCBOR_Int64ToInt16((int64_t)INT16_MIN, &n16);
   if(nErrCode == -1 || n16 != INT16_MIN) {
      return 7;
   }

   nErrCode = QCBOR_Int64ToInt16(1, &n16);
   if(nErrCode == -1 || n16 != 1) {
      return 8;
   }

   nErrCode = QCBOR_Int64ToInt16(((int64_t)INT16_MAX)+1, &n16);
   if(nErrCode != -1) {
      return 9;
   }

   nErrCode = QCBOR_Int64ToInt16(((int64_t)INT16_MIN)-1, &n16);
   if(nErrCode != -1) {
      return 10;
   }


   nErrCode = QCBOR_Int64ToInt8(1, &n8);
   if(nErrCode == -1 || n8 != 1) {
      return 11;
   }

   nErrCode = QCBOR_Int64ToInt8((int64_t)INT8_MAX, &n8);
   if(nErrCode == -1 || n8 != INT8_MAX) {
      return 12;
   }

   nErrCode = QCBOR_Int64ToInt8((int64_t)INT8_MIN, &n8);
   if(nErrCode == -1 || n8 != INT8_MIN) {
      return 13;
   }

   nErrCode = QCBOR_Int64ToInt8(((int64_t)INT8_MAX)+1, &n8);
   if(nErrCode != -1) {
      return 14;
   }

   nErrCode = QCBOR_Int64ToInt8(((int64_t)INT8_MIN)-1, &n8);
   if(nErrCode != -1) {
      return 15;
   }


   nErrCode = QCBOR_Int64ToUInt32(1, &u32);
   if(nErrCode == -1 || u32 != 1) {
      return 16;
   }

   nErrCode = QCBOR_Int64ToUInt32((int64_t)UINT32_MAX, &u32);
   if(nErrCode == -1 || u32 != UINT32_MAX) {
      return 17;
   }

   nErrCode = QCBOR_Int64ToUInt32((int64_t)0, &u32);
   if(nErrCode == -1 || u32 != 0) {
      return 18;
   }

   nErrCode = QCBOR_Int64ToUInt32(((int64_t)UINT32_MAX)+1, &u32);
   if(nErrCode != -1) {
      return 19;
   }

   nErrCode = QCBOR_Int64ToUInt32((int64_t)-1, &u32);
   if(nErrCode != -1) {
      return 20;
   }


   nErrCode = QCBOR_Int64ToUInt16((int64_t)UINT16_MAX, &u16);
   if(nErrCode == -1 || u16 != UINT16_MAX) {
      return 21;
   }

   nErrCode = QCBOR_Int64ToUInt16((int64_t)0, &u16);
   if(nErrCode == -1 || u16 != 0) {
      return 22;
   }

   nErrCode = QCBOR_Int64ToUInt16(1, &u16);
   if(nErrCode == -1 || u16 != 1) {
      return 23;
   }

   nErrCode = QCBOR_Int64ToUInt16(((int64_t)UINT16_MAX)+1, &u16);
   if(nErrCode != -1) {
      return 24;
   }

   nErrCode = QCBOR_Int64ToUInt16((int64_t)-1, &u16);
   if(nErrCode != -1) {
      return 25;
   }


   nErrCode = QCBOR_Int64ToUInt8((int64_t)UINT8_MAX, &u8);
   if(nErrCode == -1 || u8 != UINT8_MAX) {
      return 26;
   }

   nErrCode = QCBOR_Int64ToUInt8((int64_t)0, &u8);
   if(nErrCode == -1 || u8 != 0) {
      return 27;
   }

   nErrCode = QCBOR_Int64ToUInt8(1, &u8);
   if(nErrCode == -1 || u8 != 1) {
      return 28;
   }

   nErrCode = QCBOR_Int64ToUInt8(((int64_t)UINT16_MAX)+1, &u8);
   if(nErrCode != -1) {
      return 29;
   }

   nErrCode = QCBOR_Int64ToUInt8((int64_t)-1, &u8);
   if(nErrCode != -1) {
      return 30;
   }


   nErrCode = QCBOR_Int64ToUInt64(1, &u64);
   if(nErrCode == -1 || u64 != 1) {
      return 31;
   }

   nErrCode = QCBOR_Int64ToUInt64(INT64_MAX, &u64);
   if(nErrCode == -1 || u64 != INT64_MAX) {
      return 32;
   }

   nErrCode = QCBOR_Int64ToUInt64((int64_t)0, &u64);
   if(nErrCode == -1 || u64 != 0) {
      return 33;
   }

   nErrCode = QCBOR_Int64ToUInt64((int64_t)-1, &u64);
   if(nErrCode != -1) {
      return 34;
   }

   return 0;
}




/*
A sequence with
  A wrapping bstr
    containing a map
      1
      2
    A wrapping bstr
       containing an array
          3
          wrapping bstr
             4
          5
    6
  array
     7
     8
 */

static UsefulBufC EncodeBstrWrapTestData(UsefulBuf OutputBuffer)
{
   UsefulBufC         Encoded;
   QCBOREncodeContext EC;
   QCBORError         uErr;

   QCBOREncode_Init(&EC, OutputBuffer);

#ifndef QCBOR_DISABLE_TAGS
   QCBOREncode_AddTagNumber(&EC, CBOR_TAG_CBOR);
#endif /* ! QCBOR_DISABLE_TAGS */
   QCBOREncode_BstrWrap(&EC);
     QCBOREncode_OpenMap(&EC);
       QCBOREncode_AddInt64ToMapN(&EC, 100, 1);
       QCBOREncode_AddInt64ToMapN(&EC, 200, 2);
     QCBOREncode_CloseMap(&EC);
     QCBOREncode_BstrWrap(&EC);
       QCBOREncode_OpenArray(&EC);
         QCBOREncode_AddInt64(&EC, 3);
         QCBOREncode_BstrWrap(&EC);
           QCBOREncode_AddInt64(&EC, 4);
         QCBOREncode_CloseBstrWrap(&EC, NULL);
         QCBOREncode_AddInt64(&EC, 5);
       QCBOREncode_CloseArray(&EC);
     QCBOREncode_CloseBstrWrap(&EC, NULL);
     QCBOREncode_AddInt64(&EC, 6);
   QCBOREncode_CloseBstrWrap(&EC, NULL);
   QCBOREncode_OpenArray(&EC);
     QCBOREncode_AddInt64(&EC, 7);
     QCBOREncode_AddInt64(&EC, 8);
   QCBOREncode_CloseArray(&EC);

   uErr = QCBOREncode_Finish(&EC, &Encoded);
   if(uErr) {
      Encoded = NULLUsefulBufC;
   }

   return Encoded;
}

/* h'FF' */
static const uint8_t spBreakInByteString[] = {
   0x41, 0xff
};


static const uint8_t spEmptyBstr[] = {
   0x40, 0x00
};

static const uint8_t spEmptyBstrAtEnd[] = {
   0x40
};

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
static const uint8_t spMapWithBstrs[] = {
   0xa4, 0x00, 0x40, 0x61, 0x61, 0x40, 0x01, 0x60, 0x61, 0x62, 0x04
};
#endif /* ! #ifndef QCBOR_DISABLE_NON_INTEGER_LABELS */


#ifndef QCBOR_DISABLE_TAGS
static const uint8_t spPrecedingTag[] = {
   0xd8, 0x64, 0xd8, 0x18, 0x41, 0x00
};


#endif /* ! QCBOR_DISABLE_TAGS */



#ifndef QCBOR_DISABLE_TAGS

/* Fans out the tag number on bstr-wrapped CBOR against the tag
 * requirement. The result must be the same in v1 and v2 modes, and
 * whether or not an installed tag decoder has already processed the tag
 * number. See EnterBstrTest() for nesting and bad wrapped CBOR.
 *
 * The wrapped CBOR is always the integer 5. */
struct EnterBstrTagTestCase {
   const char            *szDescription;
   UsefulBufC             Input;
   enum QCBORDecodeTagReq uTagReq;
   QCBORError             uErr;
};

static const struct EnterBstrTagTestCase EnterBstrTagTestCases[] = {
   {"tag 24, CBOR, tag required",
      {"\xd8\x18\x41\x05", 4}, QCBOR_TAG_REQUIREMENT_TAG,
      QCBOR_SUCCESS},
   {"tag 24, CBOR, not a tag",
      {"\xd8\x18\x41\x05", 4}, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
      QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
   {"tag 24, CBOR, optional tag",
      {"\xd8\x18\x41\x05", 4}, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      QCBOR_SUCCESS},

   {"tag 63, CBOR sequence, tag required",
      {"\xd8\x3f\x41\x05", 4}, QCBOR_TAG_REQUIREMENT_TAG,
      QCBOR_SUCCESS},
   {"tag 63, CBOR sequence, not a tag",
      {"\xd8\x3f\x41\x05", 4}, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
      QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
   {"tag 63, CBOR sequence, optional tag",
      {"\xd8\x3f\x41\x05", 4}, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      QCBOR_SUCCESS},

   {"borrowed content, tag required",
      {"\x41\x05", 2}, QCBOR_TAG_REQUIREMENT_TAG,
      QCBOR_ERR_MISSING_TAG_NUMBER},
   {"borrowed content, not a tag",
      {"\x41\x05", 2}, QCBOR_TAG_REQUIREMENT_NOT_A_TAG,
      QCBOR_SUCCESS},
   {"borrowed content, optional tag",
      {"\x41\x05", 2}, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG,
      QCBOR_SUCCESS},
};


static int32_t EnterBstrTagTest(void)
{
   const struct EnterBstrTagTestCase *pTest;
   const uint32_t     uTestCount = (uint32_t)C_ARRAY_COUNT(EnterBstrTagTestCases, struct EnterBstrTagTestCase);
   uint32_t           uTestIndex;
   uint32_t           uSubTest;
   int                nConfig;
   int                nPlace;
   QCBORDecodeContext DCtx;
   QCBORError         uErr;
   UsefulOutBuf       UOB;
   UsefulBufC         Bstr;
   int64_t            nInside;
   int64_t            nAfter;
   UsefulBuf_MAKE_STACK_UB(InputBuf, 20);

   for(uTestIndex = 0; uTestIndex < uTestCount; uTestIndex++) {
      pTest = &EnterBstrTagTestCases[uTestIndex];

      for(nConfig = 0; nConfig < TAG_CONFIG_COUNT; nConfig++) {
         for(nPlace = 0; nPlace < 3; nPlace++) {
            uSubTest = (uint32_t)(nConfig * 100 + nPlace * 10);
            Bstr     = NULLUsefulBufC;
            nInside  = 0;
            nAfter   = 0;

            /* There's always a 6 after the wrapped CBOR. If the byte
             * string isn't entered, the 6 is what is decoded, not the 5. */
            UsefulOutBuf_Init(&UOB, InputBuf);
            switch(nPlace) {
               case 0: /* In an array: [wrapped, 6] */
                  UsefulOutBuf_AppendData(&UOB, "\x82", 1);
                  UsefulOutBuf_AppendUsefulBuf(&UOB, pTest->Input);
                  UsefulOutBuf_AppendData(&UOB, "\x06", 1);
                  TagTestInit(&DCtx, UsefulOutBuf_OutUBuf(&UOB), nConfig);
                  QCBORDecode_EnterArray(&DCtx, NULL);
                  QCBORDecode_EnterBstrWrapped(&DCtx, pTest->uTagReq, &Bstr);
                  break;

               case 1: /* In a map with an integer label: {1: wrapped, 2: 6} */
                  UsefulOutBuf_AppendData(&UOB, "\xa2\x01", 2);
                  UsefulOutBuf_AppendUsefulBuf(&UOB, pTest->Input);
                  UsefulOutBuf_AppendData(&UOB, "\x02\x06", 2);
                  TagTestInit(&DCtx, UsefulOutBuf_OutUBuf(&UOB), nConfig);
                  QCBORDecode_EnterMap(&DCtx, NULL);
                  QCBORDecode_EnterBstrWrappedFromMapN(&DCtx, 1, pTest->uTagReq, &Bstr);
                  break;

               case 2: /* In a map with a string label: {"a": wrapped, 2: 6} */
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
                  UsefulOutBuf_AppendData(&UOB, "\xa2\x61\x61", 3);
                  UsefulOutBuf_AppendUsefulBuf(&UOB, pTest->Input);
                  UsefulOutBuf_AppendData(&UOB, "\x02\x06", 2);
                  TagTestInit(&DCtx, UsefulOutBuf_OutUBuf(&UOB), nConfig);
                  QCBORDecode_EnterMap(&DCtx, NULL);
                  QCBORDecode_EnterBstrWrappedFromMapSZ(&DCtx, "a", pTest->uTagReq, &Bstr);
                  break;
#else
                  continue;
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
            }

            uErr = QCBORDecode_GetError(&DCtx);
            if(uErr != pTest->uErr) {
               return MakeTestResultCode(uTestIndex, uSubTest + 1, uErr);
            }
            if(uErr != QCBOR_SUCCESS) {
               continue;
            }

            QCBORDecode_GetInt64(&DCtx, &nInside);
            QCBORDecode_ExitBstrWrapped(&DCtx);
            if(nPlace == 0) {
               QCBORDecode_GetInt64(&DCtx, &nAfter);
               QCBORDecode_ExitArray(&DCtx);
            } else {
               QCBORDecode_GetInt64InMapN(&DCtx, 2, &nAfter);
               QCBORDecode_ExitMap(&DCtx);
            }
            uErr = QCBORDecode_Finish(&DCtx);
            if(uErr != QCBOR_SUCCESS) {
               return MakeTestResultCode(uTestIndex, uSubTest + 2, uErr);
            }
            if(nInside != 5 || nAfter != 6) {
               return MakeTestResultCode(uTestIndex, uSubTest + 3, uErr);
            }
            if(UsefulBuf_Compare(Bstr, UsefulBuf_FROM_SZ_LITERAL("\x05"))) {
               return MakeTestResultCode(uTestIndex, uSubTest + 4, uErr);
            }
         }
      }
   }

   return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS */


int32_t EnterBstrTest(void)
{
   QCBORDecodeContext        DC;
   UsefulBuf_MAKE_STACK_UB(  OutputBuffer, 100);
   int64_t                   n1, n2, n3, n4, n5, n6, n7, n8;
   UsefulBufC                TheBstr;
   QCBORError                uErr;
   QCBORItem                 Item;


   QCBORDecode_Init(&DC, EncodeBstrWrapTestData(OutputBuffer), 0);


#ifndef QCBOR_DISABLE_TAGS
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_TAG, NULL);
#else
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
#endif /* ! QCBOR_DISABLE_TAGS */
     QCBORDecode_EnterMap(&DC, NULL);
       QCBORDecode_GetInt64InMapN(&DC, 100, &n1);
       QCBORDecode_GetInt64InMapN(&DC, 200, &n2);
     QCBORDecode_ExitMap(&DC);
     QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
       QCBORDecode_EnterArray(&DC, NULL);
         QCBORDecode_GetInt64(&DC, &n3);
         QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
           QCBORDecode_GetInt64(&DC, &n4);
         QCBORDecode_ExitBstrWrapped(&DC);
         QCBORDecode_GetInt64(&DC, &n5);
       QCBORDecode_ExitArray(&DC);
     QCBORDecode_ExitBstrWrapped(&DC);
     QCBORDecode_GetInt64(&DC, &n6);
   QCBORDecode_ExitBstrWrapped(&DC);
   QCBORDecode_EnterArray(&DC, NULL);
     QCBORDecode_GetInt64(&DC, &n7);
     QCBORDecode_GetInt64(&DC, &n8);
   QCBORDecode_ExitArray(&DC);

   uErr = QCBORDecode_Finish(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return (int32_t)uErr;
   }


   /* Enter and exit byte string wrapped CBOR that is bad. It has just a break.
    * Successful because no items are fetched from byte string.
    */
   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBreakInByteString),
                    0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &TheBstr);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 100 + (int32_t)uErr;
   }
   if(TheBstr.len != 1 || UsefulBufC_NTH_BYTE(TheBstr, 0) != 0xff) {
      return 199;
   }

   QCBORDecode_ExitBstrWrapped(&DC);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 200 + (int32_t)uErr;
   }

   /* Try to get item that is a break out of a byte string wrapped CBOR.
    * It fails because there should be no break.
    */
   QCBORDecode_Init(&DC,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBreakInByteString),
                    0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_BAD_BREAK) {
      return 300 + (int32_t)uErr;
   }

   /* Try to enter some thing that is not a bstr */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spArrayOfEmpty), 0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &TheBstr);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 400 + (int32_t)uErr;
   }
   if(TheBstr.len != 0 || TheBstr.ptr != NULL) {
      return 499;
   }

   /* Try to enter some thing else that is not a bstr */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyMap), 0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 500 + (int32_t)uErr;
   }

#ifndef QCBOR_DISABLE_TAGS
   /* Try to enter something with a preceding tag number and fail */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spPrecedingTag), 0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_UNEXPECTED_TAG_NUMBER) {
      return 600 + (int32_t)uErr;
   }

   uint64_t                  uTagNumber;

   /* Try to enter something with a preceding tag number and succeed */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spPrecedingTag), 0);
   QCBORDecode_GetNextTagNumber(&DC, &uTagNumber);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 700 + (int32_t)uErr;
   }
#endif /* ! QCBOR_DISABLE_TAGS */

   /* Enter and exit an empty bstr. */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyBstr), 0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 800 + (int32_t)uErr;
   }
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
      return 900 + (int32_t)uErr;
   }
   QCBORDecode_ExitBstrWrapped(&DC);
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_SUCCESS) {
      return 1000 + (int32_t)uErr;
   }

   /* Enter and exit an empty bstr at the end of the input. */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyBstrAtEnd), 0);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 1100 + (int32_t)uErr;
   }
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
      return 1200 + (int32_t)uErr;
   }
   QCBORDecode_ExitBstrWrapped(&DC);
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
      return 1300 + (int32_t)uErr;
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spMapWithBstrs), 0);
   QCBORDecode_EnterMap(&DC, NULL);
   QCBORDecode_EnterBstrWrappedFromMapN(&DC, 0, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 1400 + (int32_t)uErr;
   }
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
      return 1500 + (int32_t)uErr;
   }
   QCBORDecode_ExitBstrWrapped(&DC);
   QCBORDecode_EnterBstrWrappedFromMapSZ(&DC, "a", QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 1600 + (int32_t)uErr;
   }
   uErr = QCBORDecode_GetNext(&DC, &Item);
   if(uErr != QCBOR_ERR_NO_MORE_ITEMS) {
      return 1700 + (int32_t)uErr;
   }
   QCBORDecode_ExitBstrWrapped(&DC);
   QCBORDecode_EnterBstrWrappedFromMapN(&DC, 1, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   uErr = QCBORDecode_GetAndResetError(&DC);
   if(uErr != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 1800 + (int32_t)uErr;
   }

   QCBORDecode_ExitBstrWrapped(&DC); /* It's the map that is to be exited */
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_EXIT_MISMATCH) {
      return 1900 + (int32_t)uErr;
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

#ifndef QCBOR_DISABLE_TAGS
   return EnterBstrTagTest();
#else
   return 0;
#endif
}


#ifndef QCBOR_DISABLE_TAGS

/* A tag content decoder that gives an epoch date a user-defined type */
static QCBORError
UserTypeDateDecoder(QCBORDecodeContext *pMe,
                    void               *pDecodersContext,
                    uint64_t            uTagNumber,
                    QCBORItem          *pDecodedItem)
{
   (void)pMe;
   (void)pDecodersContext;
   (void)uTagNumber;
   pDecodedItem->uDataType = QCBOR_TYPE_START_USER_DEFINED;
   return QCBOR_SUCCESS;
}

static const struct QCBORTagDecoderEntry UserTypeDateTable[] = {
   {CBOR_TAG_DATE_EPOCH, UserTypeDateDecoder},
   {CBOR_TAG_INVALID64, NULL}
};


/* An installed decoder may produce a type the spiffy decode function
 * doesn't know. The item then looks like borrowed content of the wrong
 * type because the tag number was consumed by the decoder. */
static int32_t TagUserTypeTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORError         uErr;
   int64_t            nTime;

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc1\x03"), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, UserTypeDateTable, NULL);
   QCBORDecode_GetTEpochDate(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, &nTime);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_MISSING_TAG_NUMBER) {
      return MakeTestResultCode(1, 1, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_SZ_LITERAL("\xc1\x03"), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, UserTypeDateTable, NULL);
   QCBORDecode_GetTEpochDate(&DCtx, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &nTime);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT) {
      return MakeTestResultCode(1, 2, uErr);
   }

  return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS */

static const uint8_t spTaggedTypes[] = {
   0xb2,

      // Date string
      0x00,
      0xc0, 0x74, 0x32, 0x30, 0x30, 0x33, 0x2D, 0x31, 0x32, 0x2D,
      0x31, 0x33, 0x54, 0x31, 0x38, 0x3A, 0x33, 0x30, 0x3A, 0x30,
      0x32, 0x5A,

      0x01,
      0x74, 0x32, 0x30, 0x30, 0x33, 0x2D, 0x31, 0x32, 0x2D, 0x31,
      0x33, 0x54, 0x31, 0x38, 0x3A, 0x33, 0x30, 0x3A, 0x30, 0x32,
      0x5A,

      // Bignum
      10,
      0xC2, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
      0x09, 0x10,

      11,
      0xC3, 0x4A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
      0x09, 0x10,

      // URL
      20,
      0xd8, 0x20, 0x6f, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F,
      0x63, 0x62, 0x6F, 0x72, 0x2E, 0x6D, 0x65, 0x2F,

      21,
      0x6f, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x63, 0x62,
      0x6F, 0x72, 0x2E, 0x6D, 0x65, 0x2F,

      // B64
      0x18, 0x1e,
      0xd8, 0x22, 0x6c, 0x63, 0x47, 0x78, 0x6C, 0x59, 0x58, 0x4E,
      0x31, 0x63, 0x6D, 0x55, 0x75,

      0x18, 0x1f,
      0x6c, 0x63, 0x47, 0x78, 0x6C, 0x59, 0x58, 0x4E, 0x31, 0x63,
      0x6D, 0x55, 0x75,

      // B64URL
      0x18, 0x28,
      0xd8, 0x21, 0x6c, 0x63, 0x47, 0x78, 0x6C, 0x59, 0x58, 0x4E,
      0x31, 0x63, 0x6D, 0x55, 0x75,

      0x18, 0x29,
      0x6c, 0x63, 0x47, 0x78, 0x6C, 0x59, 0x58, 0x4E, 0x31, 0x63,
      0x6D, 0x55, 0x75,

      // Regex
      0x18, 0x32,
      0xd8, 0x23, 0x68, 0x31, 0x30, 0x30, 0x5C, 0x73, 0x2A, 0x6D,
      0x6B,

      0x18, 0x33,
      0x68, 0x31, 0x30, 0x30, 0x5C, 0x73, 0x2A, 0x6D, 0x6B,

      // MIME
      0x18, 0x3c,
      0xd8, 0x24, 0x72, 0x4D, 0x49, 0x4D, 0x45, 0x2D, 0x56, 0x65,
      0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x31, 0x2E, 0x30,
      0x0A,

      0x18, 0x3d,
      0x72, 0x4D, 0x49, 0x4D, 0x45, 0x2D, 0x56, 0x65, 0x72, 0x73,
      0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x31, 0x2E, 0x30, 0x0A,

      0x18, 0x3e,
      0xd9, 0x01, 0x01, 0x52, 0x4D, 0x49, 0x4D, 0x45, 0x2D, 0x56,
      0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x31, 0x2E,
      0x30, 0x0A,

      0x18, 0x3f,
      0x52, 0x4D, 0x49, 0x4D, 0x45, 0x2D, 0x56, 0x65, 0x72, 0x73,
      0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x31, 0x2E, 0x30, 0x0A,

      // UUID
      0x18, 0x46,
      0xd8, 0x25, 0x50, 0x53, 0x4D, 0x41, 0x52, 0x54, 0x43, 0x53,
      0x4C, 0x54, 0x54, 0x43, 0x46, 0x49, 0x43, 0x41, 0x32,

      0x18, 0x47,
      0x50, 0x53, 0x4D, 0x41, 0x52, 0x54, 0x43, 0x53, 0x4C, 0x54,
      0x54, 0x43, 0x46, 0x49, 0x43, 0x41, 0x32
};

int32_t DecodeTaggedTypeTests(void)
{
   QCBORDecodeContext DC;
   QCBORError         uErr;

   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTaggedTypes), 0);
   QCBORDecode_CompatibilityV1(&DC);

   UsefulBufC String;
   bool       bNeg;

   QCBORDecode_EnterMap(&DC, NULL);
   QCBORDecode_GetTDateStringInMapN(&DC, 0, QCBOR_TAG_REQUIREMENT_TAG, &String);
   QCBORDecode_GetTDateStringInMapN(&DC, 0, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &String);
   if(QCBORDecode_GetError(&DC) != QCBOR_SUCCESS) {
      return 1;
   }
   QCBORDecode_GetTDateStringInMapN(&DC, 0, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_UNEXPECTED_TAG_NUMBER) {
      return 2;
   }
   QCBORDecode_GetTDateStringInMapN(&DC, 1, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_MISSING_TAG_NUMBER) {
      return 3;
   }
   QCBORDecode_GetTDateStringInMapN(&DC, 1, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &String);
   QCBORDecode_GetTDateStringInMapN(&DC, 1, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 4;
   }
   QCBORDecode_GetTDateStringInMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 5;
   }

   QCBORDecode_GetBignumInMapN(&DC, 10, QCBOR_TAG_REQUIREMENT_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS ||
      bNeg != false) {
      return 10;
   }
   QCBORDecode_GetBignumInMapN(&DC, 11, QCBOR_TAG_REQUIREMENT_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS ||
      bNeg != true) {
      return 11;
   }
   QCBORDecode_GetBignumInMapN(&DC, 11, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_UNEXPECTED_TAG_NUMBER) {
      return 12;
   }
   QCBORDecode_GetBignumInMapN(&DC, 14, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 13;
   }
   QCBORDecode_GetBignumInMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 14;
   }

   QCBORDecode_GetTURIInMapN(&DC, 20, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 20;
   }
   QCBORDecode_GetTURIInMapN(&DC, 21, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 21;
   }
   QCBORDecode_GetTURIInMapN(&DC, 22, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 22;
   }
   QCBORDecode_GetTURIInMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 23;
   }

   QCBORDecode_GetTB64InMapN(&DC, 30, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 30;
   }
   QCBORDecode_GetTB64InMapN(&DC, 31, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 31;
   }
   QCBORDecode_GetTB64InMapN(&DC, 32, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 32;
   }
   QCBORDecode_GetTB64InMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 33;
   }

   QCBORDecode_GetTB64URLInMapN(&DC, 40, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 40;
   }
   QCBORDecode_GetTB64URLInMapN(&DC, 41, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 41;
   }
   QCBORDecode_GetTB64URLInMapN(&DC, 42, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 42;
   }
   QCBORDecode_GetTB64URLInMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 43;
   }

   QCBORDecode_GetTRegexInMapN(&DC, 50, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 50;
   }
   QCBORDecode_GetTRegexInMapN(&DC, 51, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 51;
   }
   QCBORDecode_GetTRegexInMapN(&DC, 52, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 52;
   }
   QCBORDecode_GetTRegexInMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 53;
   }

   // MIME
   bool bIsNot7Bit;
   QCBORDecode_GetTMIMEMessageInMapN(&DC, 60, QCBOR_TAG_REQUIREMENT_TAG, &String, &bIsNot7Bit);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS ||
      bIsNot7Bit == true) {
      return 60;
   }
   QCBORDecode_GetTMIMEMessageInMapN(&DC, 61, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String, &bIsNot7Bit);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS ||
      bIsNot7Bit == true) {
      return 61;
   }
   QCBORDecode_GetTMIMEMessageInMapN(&DC, 62, QCBOR_TAG_REQUIREMENT_TAG, &String, &bIsNot7Bit);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS ||
      bIsNot7Bit == false) {
      return 62;
   }
   QCBORDecode_GetTMIMEMessageInMapN(&DC, 63, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String, &bIsNot7Bit);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS ||
      bIsNot7Bit == false) {
      return 63;
   }
   QCBORDecode_GetTMIMEMessageInMapN(&DC, 64, QCBOR_TAG_REQUIREMENT_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 64;
   }
   QCBORDecode_GetTMIMEMessageInMapSZ(&DC, "zzz", QCBOR_TAG_REQUIREMENT_TAG, &String, &bNeg);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 65;
   }


   QCBORDecode_GetTBinaryUUIDInMapN(&DC, 70, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 70;
   }

   QCBORDecode_GetTBinaryUUIDInMapN(&DC, 71, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_SUCCESS) {
      return 71;
   }
   QCBORDecode_GetTBinaryUUIDInMapN(&DC, 72, QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 72;
   }
   QCBORDecode_GetTBinaryUUIDInMapSZ(&DC, "xxx", QCBOR_TAG_REQUIREMENT_TAG, &String);
   if(QCBORDecode_GetAndResetError(&DC) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 73;
   }

   // Improvement: add some more error test cases

   QCBORDecode_ExitMap(&DC);

   uErr = QCBORDecode_Finish(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 100;
   }
#ifndef QCBOR_DISABLE_TAGS
   return TagUserTypeTest();
#else
   return 0;
#endif
}




/*
   [
      "aaaaaaaaaa",
      {}
   ]
 */
static const uint8_t spTooLarge1[] = {
   0x9f,
   0x6a, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
   0xa0,
   0xff
};

/*
   [
      {
         0: "aaaaaaaaaa"
      }
    ]
 */
static const uint8_t spTooLarge2[] = {
   0x9f,
   0xa1,
   0x00,
   0x6a, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
   0xff
};

/*
   h'A1006A61616161616161616161'

   {
      0: "aaaaaaaaaa"
   }
 */
static const uint8_t spTooLarge3[] = {
   0x4d,
   0xa1,
   0x00,
   0x6a, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
};

int32_t TooLargeInputTest(void)
{
   QCBORDecodeContext DC;
   QCBORError         uErr;
   UsefulBufC         String;

   /* These tests require a build with QCBOR_MAX_SIZE set
    * to 10. There's not really any way to test this error
    * condition. The error condition is not complex, so setting
    * QCBOR_MAX_SIZE gives an OK test.
    *
    * The input CBOR is only too large because the
    * QCBOR_MAX_SIZE is 10.
    *
    * This test is disabled for the normal test runs because of the
    * special build requirement.
    */


   /* Tests the start of a map being too large */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTooLarge1), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterArray(&DC, NULL);
   QCBORDecode_GetTextString(&DC, &String);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 1;
   }
   QCBORDecode_EnterMap(&DC, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_INPUT_TOO_LARGE) {
      return 2;
   }

   /* Tests the end of a map being too large */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTooLarge2), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterArray(&DC, NULL);
   QCBORDecode_EnterMap(&DC, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_SUCCESS) {
      return 3;
   }
   QCBORDecode_ExitMap(&DC);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_INPUT_TOO_LARGE) {
      return 4;
   }

   /* Tests the entire input CBOR being too large when processing bstr wrapping */
   QCBORDecode_Init(&DC, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTooLarge3), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterBstrWrapped(&DC, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   uErr = QCBORDecode_GetError(&DC);
   if(uErr != QCBOR_ERR_INPUT_TOO_LARGE) {
      return 5;
   }

   return 0;
}


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS

/*
 An array of three map entries
 1) Indefinite length string label for indefinite length byte string
 2) Indefinite length string label for an integer
 3) Indefinite length string label for an indefinite-length negative big num
 */
static const uint8_t spMapWithIndefLenStrings[] = {
   0xa3,
      0x7f, 0x61, 'l', 0x64, 'a', 'b', 'e', 'l' , 0x61, '1', 0xff,
      0x5f, 0x42, 0x01, 0x02, 0x43, 0x03, 0x04, 0x05, 0xff,
      0x7f, 0x62, 'd', 'y', 0x61, 'm', 0x61, 'o', 0xff,
      0x03,
      0x7f, 0x62, 'l', 'a', 0x63, 'b', 'e', 'l', 0x61, '2', 0xff,
      0xc3,
          0x5f, 0x42, 0x00, 0x01, 0x42, 0x00, 0x01, 0x41, 0x01, 0xff,
};

int32_t SpiffyIndefiniteLengthStringsTests(void)
{
   QCBORDecodeContext DCtx;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spMapWithIndefLenStrings),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_CompatibilityV1(&DCtx);

   UsefulBuf_MAKE_STACK_UB(StringBuf, 200);
   QCBORDecode_SetMemPool(&DCtx, StringBuf, false);

   UsefulBufC ByteString;
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetByteStringInMapSZ(&DCtx, "label1", &ByteString);

#ifndef QCBOR_DISABLE_TAGS
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 1;
   }

   const uint8_t pExectedBytes[] = {0x01, 0x02, 0x03, 0x04, 0x05};
   if(UsefulBuf_Compare(ByteString, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pExectedBytes))) {
      return 2;
   }

   uint64_t uInt;
   QCBORDecode_GetUInt64InMapSZ(&DCtx, "dymo", &uInt);
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 3;
   }
   if(uInt != 3) {
      return 4;
   }

#ifndef USEFULBUF_DISABLE_ALL_FLOAT
   double uDouble;
   QCBORDecode_GetDoubleConvertAllInMapSZ(&DCtx,
                                          "label2",
                                          0xff,
                                          &uDouble);

#ifndef QCBOR_DISABLE_FLOAT_HW_USE
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 5;
   }
   if(uDouble != -16777474) {
      return 6;
   }
#else /* QCBOR_DISABLE_FLOAT_HW_USE */
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_HW_FLOAT_DISABLED) {
      return 7;
   }
#endif /* QCBOR_DISABLE_FLOAT_HW_USE */
#endif /* USEFULBUF_DISABLE_ALL_FLOAT */

   QCBORDecode_ExitMap(&DCtx);

   if(QCBORDecode_Finish(&DCtx)) {
      return 99;
   }

#else /* QCBOR_DISABLE_TAGS */
   /* The big num in the input is a CBOR tag and you can't do
    * map lookups in a map with a tag so this test does very little
    * when tags are disabled. That is OK, the test coverage is still
    * good when they are not.
    */
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_TAGS_DISABLED) {
      return 1002;
   }
#endif /*QCBOR_DISABLE_TAGS */

   return 0;
}
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */


static const uint8_t spStringsTest[] = {
   0x63, 'a', 'b', 'c',
   0x43, 'd', 'e', 'f'
};

static const uint8_t spNotWellFormed[] = {
   0xff
};

int32_t SpiffyStringTest(void)
{
   QCBORDecodeContext DC;
   UsefulBufC         String;

   QCBORDecode_Init(&DC, ByteArrayLiteralToUsefulBufC(spStringsTest), 0);

   QCBORDecode_GetTextString(&DC, &String);
   if(QCBORDecode_GetError(&DC) != QCBOR_SUCCESS &&
      UsefulBuf_Compare(String,  SZLiteralToUsefulBufC("abc"))) {
      return 1;
   }

   QCBORDecode_GetByteString(&DC, &String);
   if(QCBORDecode_GetError(&DC) != QCBOR_SUCCESS &&
      UsefulBuf_Compare(String,  SZLiteralToUsefulBufC("def"))) {
      return 2;
   }

   QCBORDecode_Init(&DC, ByteArrayLiteralToUsefulBufC(spStringsTest), 0);
   QCBORDecode_GetByteString(&DC, &String);
   if(QCBORDecode_GetError(&DC) != QCBOR_ERR_UNEXPECTED_TYPE &&
      !UsefulBuf_IsNULLC(String)) {
      return 3;
   }

   QCBORDecode_Init(&DC, ByteArrayLiteralToUsefulBufC(spNotWellFormed), 0);
   QCBORDecode_GetByteString(&DC, &String);
   if(QCBORDecode_GetError(&DC) != QCBOR_ERR_BAD_BREAK &&
      !UsefulBuf_IsNULLC(String)) {
      return 4;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
   return SpiffyIndefiniteLengthStringsTests();
#else
   return 0;
#endif

}



#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
/*
 * An array of an integer and an array. The second array contains
 * a bstr-wrapped map.
 *
 * [7, [h'A36D6669... (see next lines) 73']]
 *
 * {"first integer": 42,
 *   "an array of two strings": ["string1", "string2"],
 *    "map in a map":
 *      { "bytes 1": h'78787878',
 *        "bytes 2": h'79797979',
 *        "another int": 98,
 *        "text 2": "lies, damn lies and statistics"
 *      }
 *   }
 */

static const uint8_t pValidWrappedMapEncoded[] = {
   0x82, 0x07, 0x81, 0x58, 0x97,
   0xa3, 0x6d, 0x66, 0x69, 0x72, 0x73, 0x74, 0x20, 0x69, 0x6e,
   0x74, 0x65, 0x67, 0x65, 0x72, 0x18, 0x2a, 0x77, 0x61, 0x6e,
   0x20, 0x61, 0x72, 0x72, 0x61, 0x79, 0x20, 0x6f, 0x66, 0x20,
   0x74, 0x77, 0x6f, 0x20, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x73, 0x82, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x31,
   0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x32, 0x6c, 0x6d,
   0x61, 0x70, 0x20, 0x69, 0x6e, 0x20, 0x61, 0x20, 0x6d, 0x61,
   0x70, 0xa4, 0x67, 0x62, 0x79, 0x74, 0x65, 0x73, 0x20, 0x31,
   0x44, 0x78, 0x78, 0x78, 0x78, 0x67, 0x62, 0x79, 0x74, 0x65,
   0x73, 0x20, 0x32, 0x44, 0x79, 0x79, 0x79, 0x79, 0x6b, 0x61,
   0x6e, 0x6f, 0x74, 0x68, 0x65, 0x72, 0x20, 0x69, 0x6e, 0x74,
   0x18, 0x62, 0x66, 0x74, 0x65, 0x78, 0x74, 0x20, 0x32, 0x78,
   0x1e, 0x6c, 0x69, 0x65, 0x73, 0x2c, 0x20, 0x64, 0x61, 0x6d,
   0x6e, 0x20, 0x6c, 0x69, 0x65, 0x73, 0x20, 0x61, 0x6e, 0x64,
   0x20, 0x73, 0x74, 0x61, 0x74, 0x69, 0x73, 0x74, 0x69, 0x63,
   0x73
};

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS

/* As above, but the arrays are indefinite length */
static const uint8_t pValidIndefWrappedMapEncoded[] = {
   0x9f, 0x07, 0x9f, 0x58, 0x97,
   0xa3, 0x6d, 0x66, 0x69, 0x72, 0x73, 0x74, 0x20, 0x69, 0x6e,
   0x74, 0x65, 0x67, 0x65, 0x72, 0x18, 0x2a, 0x77, 0x61, 0x6e,
   0x20, 0x61, 0x72, 0x72, 0x61, 0x79, 0x20, 0x6f, 0x66, 0x20,
   0x74, 0x77, 0x6f, 0x20, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x73, 0x82, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x31,
   0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x32, 0x6c, 0x6d,
   0x61, 0x70, 0x20, 0x69, 0x6e, 0x20, 0x61, 0x20, 0x6d, 0x61,
   0x70, 0xa4, 0x67, 0x62, 0x79, 0x74, 0x65, 0x73, 0x20, 0x31,
   0x44, 0x78, 0x78, 0x78, 0x78, 0x67, 0x62, 0x79, 0x74, 0x65,
   0x73, 0x20, 0x32, 0x44, 0x79, 0x79, 0x79, 0x79, 0x6b, 0x61,
   0x6e, 0x6f, 0x74, 0x68, 0x65, 0x72, 0x20, 0x69, 0x6e, 0x74,
   0x18, 0x62, 0x66, 0x74, 0x65, 0x78, 0x74, 0x20, 0x32, 0x78,
   0x1e, 0x6c, 0x69, 0x65, 0x73, 0x2c, 0x20, 0x64, 0x61, 0x6d,
   0x6e, 0x20, 0x6c, 0x69, 0x65, 0x73, 0x20, 0x61, 0x6e, 0x64,
   0x20, 0x73, 0x74, 0x61, 0x74, 0x69, 0x73, 0x74, 0x69, 0x63,
   0x73,
   0xff, 0xff
};
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

static const uint8_t pWithEmptyMap[] = {0x82, 0x18, 0x64, 0xa0};


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
static const uint8_t pWithEmptyMapInDef[] = {0x9f, 0x18, 0x64, 0xbf, 0xff, 0xff};
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
/*
 * An array of one that contains a byte string that is an indefinite
 * length string that CBOR wraps an array of three numbers [42, 43,
 * 44]. The byte string is an implicit tag 24.
 *
 * [
 *   (_ h'83', h'18', h'2A182B', h'182C')
 * ]
 */
static const uint8_t pWrappedByIndefiniteLength[] = {
   0x81,
   0x5f,
   0x41, 0x83,
   0x41, 0x18,
   0x43, 0x2A, 0x18, 0x2B,
   0x42, 0x18, 0x2C,
   0xff
};
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */

#endif

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
int32_t PeekAndRewindTest(void)
{
   QCBORItem          Item;
   QCBORError         nCBORError;
   QCBORDecodeContext DCtx;

   // Improvement: rework this test to use only integer labels.

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return 100+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 200;
   }

   QCBORDecode_VPeekNext(&DCtx, &Item);
   if((nCBORError = QCBORDecode_GetError(&DCtx))) {
      return 150+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 250;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 300;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return 400 + (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 500;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 600;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return 900 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 42 ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "first integer")) {
      return 1000;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 1100 + (int32_t)nCBORError;
   }

   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 42 ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "first integer")) {
      return 1200;
   }


   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 1300 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 2) {
      return 1400;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 1500 + (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string1")) {
      return 1600;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return 1700 + (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string2")) {
      return 1800;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string2")) {
      return 1900;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string2")) {
      return 2000;
   }


   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 2100 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "map in a map") ||
      Item.uDataType != QCBOR_TYPE_MAP ||
      Item.val.uCount != 4) {
      return 2100;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 2200 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("bytes 1"))||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "xxxx")) {
      return 2300;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return 2400 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "bytes 2") ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "yyyy")) {
      return 2500;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 2600 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBufCompareToSZ(Item.label.string, "bytes 2") ||
      Item.uDataType != QCBOR_TYPE_BYTE_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "yyyy")) {
      return 2700;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 2800 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "another int") ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 98) {
      return 2900;
   }

   if((nCBORError = QCBORDecode_PeekNext(&DCtx, &Item))) {
      return 3000 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("text 2"))||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "lies, damn lies and statistics")) {
      return 3100;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 3200 + (int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FromSZ("text 2"))||
      Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "lies, damn lies and statistics")) {
      return 3300;
   }

   nCBORError = QCBORDecode_PeekNext(&DCtx, &Item);
   if(nCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
      return 3300 + (int32_t)nCBORError;
   }

   QCBORDecode_VPeekNext(&DCtx, &Item);
   nCBORError = QCBORDecode_GetError(&DCtx);
   if(nCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
      return 3400 + (int32_t)nCBORError;
   }

   QCBORDecode_VPeekNext(&DCtx, &Item);
   nCBORError = QCBORDecode_GetError(&DCtx);
   if(nCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
      return 3500 + (int32_t)nCBORError;
   }


   // Rewind to top level after entering several maps
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return (int32_t)nCBORError;
    }
    if(Item.uDataType != QCBOR_TYPE_MAP ||
       Item.val.uCount != 3) {
       return 400;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 4000+(int32_t)nCBORError;
    }

    if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataType != QCBOR_TYPE_INT64 ||
       Item.val.int64 != 42 ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.label.string, "first integer")) {
       return 4100;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 4100+(int32_t)nCBORError;
    }
    if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
       Item.uDataType != QCBOR_TYPE_ARRAY ||
       Item.val.uCount != 2) {
       return 4200;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 4200+(int32_t)nCBORError;
    }
    if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.val.string, "string1")) {
       return 4300;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 4300+(int32_t)nCBORError;
    }
    if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.val.string, "string2")) {
       return 4400;
    }

   QCBORDecode_Rewind(&DCtx);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 4400+(int32_t)nCBORError;
    }
    if(Item.uDataType != QCBOR_TYPE_MAP ||
       Item.val.uCount != 3) {
       return 4500;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return (int32_t)nCBORError;
    }

    if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataType != QCBOR_TYPE_INT64 ||
       Item.val.int64 != 42 ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.label.string, "first integer")) {
       return 4600;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return (int32_t)nCBORError;
    }
    if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
       Item.uDataType != QCBOR_TYPE_ARRAY ||
       Item.val.uCount != 2) {
       return 4700;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return (int32_t)nCBORError;
    }
    if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.val.string, "string1")) {
       return 4800;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 4900+(int32_t)nCBORError;
    }
    if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.val.string, "string2")) {
       return 5000;
    }


   // Rewind an entered map
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);

   QCBORDecode_EnterMap(&DCtx, NULL);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 5100+(int32_t)nCBORError;
   }

   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataType != QCBOR_TYPE_INT64 ||
       Item.val.int64 != 42 ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.label.string, "first integer")) {
       return 5200;
    }

    if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 5200+(int32_t)nCBORError;
    }
    if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
       Item.uDataAlloc ||
       Item.uLabelAlloc ||
       UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
       Item.uDataType != QCBOR_TYPE_ARRAY ||
       Item.val.uCount != 2) {
       return -5300;
    }

   QCBORDecode_Rewind(&DCtx);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
       return 5300+(int32_t)nCBORError;
   }

   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataType != QCBOR_TYPE_INT64 ||
      Item.val.int64 != 42 ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "first integer")) {
      return 5400;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 5400+(int32_t)nCBORError;
   }
   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.label.string, "an array of two strings") ||
      Item.uDataType != QCBOR_TYPE_ARRAY ||
      Item.val.uCount != 2) {
      return 5500;
   }


   // Rewind and entered array inside an entered map
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded), 0);

   QCBORDecode_EnterMap(&DCtx, NULL);

   QCBORDecode_EnterArrayFromMapSZ(&DCtx, "an array of two strings");

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 5600+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string1")) {
      return 5700;
   }

   QCBORDecode_Rewind(&DCtx);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 5700+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string1")) {
      return 5800;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string2")) {
      return 5900;
   }

   QCBORDecode_Rewind(&DCtx);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 5900+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_TEXT_STRING ||
      Item.uDataAlloc ||
      Item.uLabelAlloc ||
      UsefulBufCompareToSZ(Item.val.string, "string1")) {
      return 6000;
   }


   // Rewind a byte string inside an array inside an array
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidWrappedMapEncoded), 0);

   QCBORDecode_EnterArray(&DCtx, NULL);

   uint64_t i;
   QCBORDecode_GetUInt64(&DCtx, &i);

   QCBORDecode_EnterArray(&DCtx, NULL);

   QCBORDecode_EnterBstrWrapped(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   if(QCBORDecode_GetError(&DCtx)) {
      return 6100;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return (int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 6200;
   }

   QCBORDecode_Rewind(&DCtx);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 6300+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 6400;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   // Rewind a byte string inside an indefinite-length array inside
   // indefinite-length array

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidIndefWrappedMapEncoded), 0);

   QCBORDecode_EnterArray(&DCtx, NULL);

   QCBORDecode_GetUInt64(&DCtx, &i);

   QCBORDecode_EnterArray(&DCtx, NULL);

   QCBORDecode_EnterBstrWrapped(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   if(QCBORDecode_GetError(&DCtx)) {
      return 6500;
   }

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 6600+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 6700;
   }

   QCBORDecode_Rewind(&DCtx);

   if((nCBORError = QCBORDecode_GetNext(&DCtx, &Item))) {
      return 6800+(int32_t)nCBORError;
   }
   if(Item.uDataType != QCBOR_TYPE_MAP || Item.val.uCount != 3) {
      return 6900;
   }
#endif

   // Rewind an empty map
   // [100, {}]
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pWithEmptyMap), 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 100) {
      return 7010;
   }
   QCBORDecode_EnterMap(&DCtx, NULL);

   /* Do it 5 times to be sure multiple rewinds work */
   for(int n = 0; n < 5; n++) {
      nCBORError = QCBORDecode_GetNext(&DCtx, &Item);
      if(nCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
         return 7000 + n;
      }
      QCBORDecode_Rewind(&DCtx);
   }
   QCBORDecode_ExitMap(&DCtx);
   QCBORDecode_Rewind(&DCtx);
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 100) {
      return 7010;
   }
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_Rewind(&DCtx);
   QCBORDecode_EnterArray(&DCtx, NULL);
   i = 9;
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 100) {
      return 7020;
   }
   if(QCBORDecode_GetError(&DCtx)){
      return 7030;
   }

   // Rewind an empty indefinite length map
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pWithEmptyMapInDef), 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 100) {
      return 7810;
   }
   QCBORDecode_EnterMap(&DCtx, NULL);

   /* Do it 5 times to be sure multiple rewinds work */
   for(int n = 0; n < 5; n++) {
      nCBORError = QCBORDecode_GetNext(&DCtx, &Item);
      if(nCBORError != QCBOR_ERR_NO_MORE_ITEMS) {
         return 7800 + n;
      }
      QCBORDecode_Rewind(&DCtx);
   }
   QCBORDecode_ExitMap(&DCtx);
   QCBORDecode_Rewind(&DCtx);
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 100) {
      return 7810;
   }
   QCBORDecode_ExitArray(&DCtx);
   QCBORDecode_Rewind(&DCtx);
   QCBORDecode_EnterArray(&DCtx, NULL);
   i = 9;
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 100) {
      return 7820;
   }
   if(QCBORDecode_GetError(&DCtx)){
      return 7830;
   }
#endif /* QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   // Rewind an indefnite length byte-string wrapped sequence
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pWrappedByIndefiniteLength),
                    0);
   UsefulBuf_MAKE_STACK_UB(Pool, 100);
   QCBORDecode_SetMemPool(&DCtx, Pool, 0);

   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterBstrWrapped(&DCtx, 2, NULL);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_CANNOT_ENTER_ALLOCATED_STRING) {
      return 7300;
   }

   /*
    Improvement: Fix QCBORDecode_EnterBstrWrapped() so it can work on
    allocated strings. This is a fairly big job because of all the
    UsefulBuf internal book keeping that needs tweaking.
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 42) {
      return 7110;
   }
   QCBORDecode_Rewind(&DCtx);
   QCBORDecode_GetUInt64(&DCtx, &i);
   if(i != 42) {
      return 7220;
   }
    */

#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */


   // Rewind an indefnite length byte-string wrapped sequence

   return 0;
}

#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */


static const uint8_t spBooleansInMap[] =
{
   0xa1, 0x08, 0xf5
};

static const uint8_t spBooleansInMapWrongType[] =
{
   0xa1, 0x08, 0xf6
};

static const uint8_t spBooleansInMapNWF[] =
{
   0xa1, 0x08, 0x1a
};

static const uint8_t spNullInMap[] =
{
   0xa1, 0x08, 0xf6
};

static const uint8_t spUndefinedInMap[] =
{
   0xa1, 0x08, 0xf7
};


#if ! defined(QCBOR_DISABLE_TAGS) && QCBOR_MAX_TAGS_PER_ITEM > 2
static const uint8_t spTaggedSimples[] =
{
   0xd8, 0x58, 0xd8, 0x2c, 0xd6, 0xf5,
   0xd9, 0x0f, 0xA0, 0xf7
};
#endif /* ! QCBOR_DISABLE_TAGS */



int32_t BoolTest(void)
{
   QCBORDecodeContext DCtx;
   bool               b;

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetBool(&DCtx, &b);
   if(QCBORDecode_GetAndResetError(&DCtx) || !b) {
      return 1;
   }

   QCBORDecode_GetBoolInMapN(&DCtx, 7, &b);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
       return 2;
   }

   QCBORDecode_GetBoolInMapN(&DCtx, 8, &b);
   if(QCBORDecode_GetAndResetError(&DCtx) || !b) {
      return 3;
   }


   QCBORDecode_GetBoolInMapSZ(&DCtx, "xx", &b);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
       return 4;
    }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMapWrongType),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetBool(&DCtx, &b);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 5;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMapNWF),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetBool(&DCtx, &b);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_HIT_END) {
      return 6;
   }


   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNullInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNull(&DCtx);
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 7;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNull(&DCtx);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 8;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spNullInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNullInMapN(&DCtx, 8);
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 9;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetNullInMapN(&DCtx, 8);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 10;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMapNWF),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetUndefined(&DCtx);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_HIT_END) {
      return 11;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spUndefinedInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetUndefined(&DCtx);
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 12;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetUndefined(&DCtx);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 13;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spUndefinedInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetUndefinedInMapN(&DCtx, 8);
   if(QCBORDecode_GetAndResetError(&DCtx)) {
      return 14;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetUndefinedInMapN(&DCtx, 8);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 15;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBooleansInMapNWF),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetUndefined(&DCtx);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_ERR_HIT_END) {
      return 15;
   }

#if ! defined(QCBOR_DISABLE_TAGS) && QCBOR_MAX_TAGS_PER_ITEM > 2
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spTaggedSimples),
                    0);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_GetBool(&DCtx, &b);
   if(QCBORDecode_GetAndResetError(&DCtx) != QCBOR_SUCCESS) {
      return 410;
   }   
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 22) {
      return 401;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != 44) {
      return 402;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 2) != 88) {
      return 403;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 3) != CBOR_TAG_INVALID64) {
      return 404;
   }
   QCBORDecode_GetUndefined(&DCtx);
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != 4000) {
      return 405;
   }
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 1) != CBOR_TAG_INVALID64) {
      return 406;
   }
   QCBORDecode_GetNull(&DCtx); /* Off the end */
   if(QCBORDecode_GetNthTagOfLast(&DCtx, 0) != CBOR_TAG_INVALID64) {
      return 407;
   }
#endif /* ! QCBOR_DISABLE_TAGS */

   return 0;
}


/* The expected error code varies with the compile time options */
#ifndef USEFULBUF_DISABLE_ALL_FLOAT
  #ifndef QCBOR_DISABLE_PREFERRED_FLOAT
    #define DCBOR_FLOAT_ERR    QCBOR_ERR_FLOAT_NOT_REDUCED
    #define HALF_FLOAT_ERR     QCBOR_ERR_FLOAT_NOT_REDUCED
    #define HALF_NAN_PAYLOAD   QCBOR_ERR_NAN_PAYLOAD
    #define NOT_SHORTEST_FLOAT QCBOR_ERR_NOT_SHORTEST_FLOAT
    #define NAN_PAYLOAD        QCBOR_ERR_NAN_PAYLOAD
    #define HALF_FLOAT_OK      QCBOR_SUCCESS
    #define DCBOR_FLOAT_OK     QCBOR_SUCCESS

  #else /* ! QCBOR_DISABLE_PREFERRED_FLOAT */
    #define DCBOR_FLOAT_ERR    QCBOR_ERR_CANT_CHECK_CONFORMANCE
    #define HALF_FLOAT_ERR     QCBOR_ERR_PREFERRED_FLOAT_DISABLED
    #define HALF_NAN_PAYLOAD   QCBOR_ERR_PREFERRED_FLOAT_DISABLED
    #define NOT_SHORTEST_FLOAT QCBOR_ERR_CANT_CHECK_CONFORMANCE
    #define NAN_PAYLOAD        QCBOR_ERR_CANT_CHECK_CONFORMANCE
    #define HALF_FLOAT_OK      QCBOR_ERR_PREFERRED_FLOAT_DISABLED
    #define DCBOR_FLOAT_OK     QCBOR_ERR_CANT_CHECK_CONFORMANCE

  #endif /* ! QCBOR_DISABLE_PREFERRED_FLOAT */
#else /* ! USEFULBUF_DISABLE_ALL_FLOAT */
  #define DCBOR_FLOAT_ERR    QCBOR_ERR_ALL_FLOAT_DISABLED
  #define HALF_FLOAT_ERR     QCBOR_ERR_ALL_FLOAT_DISABLED
  #define HALF_NAN_PAYLOAD   QCBOR_ERR_ALL_FLOAT_DISABLED
  #define NOT_SHORTEST_FLOAT QCBOR_ERR_ALL_FLOAT_DISABLED
  #define NAN_PAYLOAD        QCBOR_ERR_ALL_FLOAT_DISABLED
  #define HALF_FLOAT_OK      QCBOR_ERR_ALL_FLOAT_DISABLED
  #define DCBOR_FLOAT_OK     QCBOR_ERR_ALL_FLOAT_DISABLED

#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT */


/* These are all well-formed and valid CBOR, but fail
 * conformance with preferred, deterministic or dCBOR.
 */
static const struct DecodeFailTestInput DecodeConformanceFailures[] = {
   /* --- Major type 0 and 1 not shortest-form --- */
   { "zero encoded in 2 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x18\x00", 2},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "23 encoded in 2 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x18\x17", 2},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "255 encoded in 3 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x19\x00\xff", 3},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "65535 encoded in 5 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x1a\x00\x00\xff\xff", 5},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "4294967295 encoded in 9 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x1b\x00\x00\x00\x00\xff\xff\xff\xff", 9},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "-24 encoded in 2 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x38\x17", 2},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "-256 encoded in 3 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x39\x00\xff", 3},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "-65536 encoded in 5 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x3a\x00\x00\xff\xff", 5},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "-4294967296 encoded in 9 bytes",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\x3b\x00\x00\x00\x00\xff\xff\xff\xff", 9},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   /* TODO: what to do about this test?
    { "65-bit negative not allowed in dCBOR",
    QCBOR_DECODE_MODE_DCBOR,
    {"\x3b\xff\xff\xff\xff\xff\xff\xff\xff", 9},
    QCBOR_ERR_DCBOR_CONFORMANCE
    },*/

   /* --- Simple values not allowed in dCBOR --- */
   { "undefined not allowed in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xf7", 1},
      QCBOR_ERR_NOT_BASIC_SIMPLE_VALUE
   },
   { "Simple value 0 not allowed in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xe0", 1},
      QCBOR_ERR_NOT_BASIC_SIMPLE_VALUE
   },
   { "Simple value 19 not allowed in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xf3", 1},
      QCBOR_ERR_NOT_BASIC_SIMPLE_VALUE
   },
   { "Simple value 32 not allowed in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xF8\x20", 2},
      QCBOR_ERR_NOT_BASIC_SIMPLE_VALUE
   },
   { "Simple value 255 not allowed in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xF8\xff", 2},
      QCBOR_ERR_NOT_BASIC_SIMPLE_VALUE
   },

   /* --- Floats not in shortest-form --- */
   { "1.5 single should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfa\x3f\xc0\x00\x00", 5},
      NOT_SHORTEST_FLOAT
   },
   { "1.5 double should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00", 9},
      NOT_SHORTEST_FLOAT
   },
   { "8388607.0 double should be single",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xFB\x41\x5F\xFF\xFF\xC0\x00\x00\x00", 9},
      NOT_SHORTEST_FLOAT
   },
   { "3.0517578125E-5 double should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xFB\x3F\x00\x00\x00\x00\x00\x00\x00", 9},
      NOT_SHORTEST_FLOAT
   },
   { "255.875 single should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfa\x43\x7f\xe0\x00", 5},
      NOT_SHORTEST_FLOAT
   },
   { "INFINITY single should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfa\x7f\x80\x00\x00", 5},
      NOT_SHORTEST_FLOAT
   },
   { "INFINITY double should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfb\x7f\xf0\x00\x00\x00\x00\x00\x00", 9},
      NOT_SHORTEST_FLOAT
   },
   { "-INFINITY single should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfa\xff\x80\x00\x00", 5},
      NOT_SHORTEST_FLOAT
   },
   { "-INFINITY double should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfb\xff\xf0\x00\x00\x00\x00\x00\x00", 9},
      NOT_SHORTEST_FLOAT
   },
   { "NAN single should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfa\x7f\xc0\x00\x00", 5},
      NOT_SHORTEST_FLOAT
   },
   { "NAN double should be half",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xfb\x7f\xf8\x00\x00\x00\x00\x00\x00", 9},
      NOT_SHORTEST_FLOAT
   },
   { "NAN half with payload (signaling)",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xf9\x7e\x01", 3},
      HALF_NAN_PAYLOAD
   },
   { "NAN single with payload (signaling)",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xfa\x7f\xc0\x00\x01", 5},
      NAN_PAYLOAD
   },
   { "NAN double with payload (signaling)",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xfb\x7f\xf8\x00\x00\x00\x00\x00\x01", 9},
      NAN_PAYLOAD
   },
   { "NAN half with some payload",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xf9\x7e\x80", 3},
      HALF_NAN_PAYLOAD
   },
   { "NAN single with some payload",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xfa\x7f\xc4\x00\x00", 5},
      NAN_PAYLOAD
   },
   { "NAN double with some payload",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xfb\x7f\xf8\x01\x01\x00\x00\x00\x00", 9},
      NAN_PAYLOAD
   },

   /* --- Floats that should be integers --- */
   { "0 half not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xf9\x00\x00", 3},
      HALF_FLOAT_ERR
   },
   { "0 double not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xfb\x00\x00\x00\x00\x00\x00\x00\x00", 9},
      DCBOR_FLOAT_ERR
   },
   { "-0 half not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xf9\x80\x00", 3},
      HALF_FLOAT_ERR
   },
   { "18446744073709550000 double not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xFB\x43\xEF\xFF\xFF\xFF\xFF\xFF\xFF", 9},
      DCBOR_FLOAT_ERR
   },
   { "4294967295 double not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xFB\x41\xEF\xFF\xFF\xFF\xE0\x00\x00", 9},
      DCBOR_FLOAT_ERR
   },
   { "65535 single not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xFA\x47\x7F\xFF\x00", 5},
      DCBOR_FLOAT_ERR
   },
   { "255 half not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xF9\x5C\x00", 3},
      HALF_FLOAT_ERR
   },
   { "-1 half not an integer in dCBOR",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xF9\xBC\x00", 3},
      HALF_FLOAT_ERR
   },
   /* --- Various big numbers ---*/
#ifndef QCBOR_DISABLE_TAGS
   { "Empty string big number",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xc2\x40", 2},
      QCBOR_ERR_NOT_PREFERRED_BIGNUM
   },
   { "Zero encodes as a big number",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xc2\x41\x00", 3},
      QCBOR_ERR_NOT_PREFERRED_BIGNUM
   },
#else
   { "Zero encodes as a big number",
      QCBOR_DECODE_MODE_PREFERRED_PLUS,
      {"\xc2\x41\x00", 3},
      QCBOR_ERR_TAGS_DISABLED
   },
#endif /* ! QCBOR_DISABLE_TAGS */


   /* --- Various non-shortest-form CBOR arguments ---*/
   { "byte string length not-shortest form",
      QCBOR_DECODE_MODE_DCBOR,
      {"\x59\x00\x01\x99", 4},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "array length not-shortest form",
      QCBOR_DECODE_MODE_DCBOR,
      {"\x9a\x00\x00\x00\x02\x05\x06", 7},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },
   { "tag number not shortest-form",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xd9\x00\xff\x00", 4},
      QCBOR_ERR_NOT_SHORTEST_CBOR_ARGUMENT
   },

   /* --- Indefinite lengths --- */
   { "indefinite-length byte string",
      QCBOR_DECODE_MODE_DCBOR,
      {"\x5f\x62\x68\x69\xff", 5},
      QCBOR_ERR_INDEF_LENGTH
   },
   { "indefinite-length text string",
      QCBOR_DECODE_MODE_DCBOR,
      {"\x7f\x62\x68\x69\xff", 5},
      QCBOR_ERR_INDEF_LENGTH
   },
   { "indefinite-length array",
      QCBOR_DECODE_MODE_DCBOR,
      {"\x9f\xff", 2},
      QCBOR_ERR_INDEF_LENGTH
   },
   { "indefinite-length map",
      QCBOR_DECODE_MODE_DCBOR,
      {"\xbf\xff", 2},
      QCBOR_ERR_INDEF_LENGTH
   },

   /* --- Unsorted maps --- */
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   { "simple unsorted map with text labels",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa2\x61\x62\x00\x61\x61\x01", 7},
      QCBOR_ERR_UNSORTED
   },
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
   { "reverse sorted map with integer labels",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa5\x19\x03\xE8\xf6\x18\x64\xf6\x00\xf6\x29\xf6\x3A\x00\x01\x86\x9f\xf6", 18},
      QCBOR_ERR_UNSORTED
   },
   {"map with out-of-order labels that are arrays",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xA3\x83\x00\x01\x02\x61\x63\x83\x00\x01\x00\x61\x61\x83\x00\x01\x01\x61\x62", 19},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
#if !defined(QCBOR_DISABLE_PREFERRED_FLOAT)
   { "unsorted map with labels of all types including arrays and maps",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xA8\x80\x07\xC1\x18\x58\x02\x64\x74\x65\x78\x74\x03\x01\x01\xA0\x04"
         "\x42\x78\x78\x05\xF5\x06\xFB\x40\x21\x8A\x3D\x70\xA3\xD7\x0A\x07", 33},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "unsorted map with labels of all non-aggregate types",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xA5\x64\x74\x65\x78\x74\x03\x01\x01"
         "\x42\x78\x78\x05\xF5\x06\xFB\x40\x21\x8A\x3D\x70\xA3\xD7\x0A\x07", 29},
      QCBOR_ERR_UNSORTED
   },

#endif

   /* --- Maps with dup labels --- */
   { "simple map with dup integer labels",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa2\x00\x00\x00\x00", 5},
      QCBOR_ERR_DECODE_DUPLICATE_LABEL
   },
   {"map with dup map labels",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xA3\xA1\x03\x03\x61\x61\xA1\x02\x02\x61\x62\xA1\x03\x03\x61\x63", 16},
      QCBOR_ERR_MAP_LABEL_TYPE
   },

   /* --- Maps with bad labels --- */
#if 0
   // TODO: fix this test
   { "map with invalid label",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa1\x1c\x01", 3},
      QCBOR_ERR_UNSUPPORTED
   },
#endif

   { "map with array label with invalid parts",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa1\x81\x1c\x01", 4},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "map with map label ",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa1\xa1\x00\x01\x02", 5},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "map with map label with non-preferred part",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa1\xa1\x19\x00\x00\x01\x02", 7},
      QCBOR_ERR_MAP_LABEL_TYPE
   },
   { "map without enough entries",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa2\x00\x00", 3},
      QCBOR_ERR_NO_MORE_ITEMS
   },
   { "map without enough entries II",
      QCBOR_DECODE_MODE_DETERMINISTIC,
      {"\xa1\x00", 2},
      QCBOR_ERR_HIT_END
   }
};


static const UsefulBufC CorrectlySorted[] = {
   /* Super simple map with two items, labeled 0 and 1 */
   {"\xa2\x00\x00\x01\x01", 5},
   /* This one is correctly sorted, but is not correct preferred serialization. QCBOR checks
    * the sort order of the map without checking the preferred serialization of the
    * map items, so this test passes. */
#if !defined(QCBOR_DISABLE_PREFERRED_FLOAT) && !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS)
   {"\xa4\x01\x61\x61\xf9\x3C\x00\x61\x62\xFA\x3F\x80\x00\x00\x61\x63\xFB\x3F\xF0\x00\x00\x00\x00\x00\x00\x61\x64", 27},
   {"\xA3\xE0\x61\x61\xF5\x61\x62\xFB\x3F\xF1\x99\x99\x99\x99\x99\x9A\x61\x63", 18},
#endif
   {"\xa0", 1},
   {"\xa1\x00\xa0", 3},
#if !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS)
   {"\xbf\xff", 2},
   {"\xbf\x00\xbf\xff\xff", 5},
   {"\xbf\x00\xbf\xff\xff", 5},
   {"\xa1\x00\xbf\xff", 4},
#endif /* !defined(QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS) */
   NULLUsefulBufCConst
};


/* Floats that are valid dCBOR because they aren't whole numbers and
 * are in their shortest form. Each one gets through the reduced-float
 * check for its precision in QCBOR_DECODE_MODE_DCBOR. */
struct DCBORValidFloat {
   const char *szDescription;
   UsefulBufC  Input;
   QCBORError  uExpectedErr;  /* Depends on float support in the build */
   uint64_t    uExpectedBits; /* The double it decodes to, as bits */
};

static const struct DCBORValidFloat DCBORValidFloats[] = {
   { "1.5 half",
      {"\xf9\x3e\x00", 3},
      HALF_FLOAT_OK, 0x3FF8000000000000
   },
   { "-infinity half",
      {"\xf9\xfc\x00", 3},
      HALF_FLOAT_OK, 0xFFF0000000000000
   },
   { "NaN half",
      {"\xf9\x7e\x00", 3},
      HALF_FLOAT_OK, 0x7FF8000000000000
   },
   { "1.1 single (not exact as half)",
      {"\xfa\x3f\x8c\xcc\xcd", 5},
      DCBOR_FLOAT_OK, 0x3FF19999A0000000
   },
   { "1.1 double (not exact as single)",
      {"\xfb\x3f\xf1\x99\x99\x99\x99\x99\x9a", 9},
      DCBOR_FLOAT_OK, 0x3FF199999999999A
   }
};


int32_t 
DecodeConformanceTests(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uErr;
   uint32_t           uIndex;

   for(uIndex = 0; !UsefulBuf_IsNULLC(CorrectlySorted[uIndex]); uIndex++) {
      QCBORDecode_Init(&DCtx, CorrectlySorted[uIndex], QCBOR_DECODE_MODE_ONLY_SORTED_MAPS);

      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != QCBOR_SUCCESS) {
         return MakeTestResultCode(1, uIndex, uErr);
      }
   }

   for(uIndex = 0; uIndex < C_ARRAY_COUNT(DCBORValidFloats, struct DCBORValidFloat); uIndex++) {
      const struct DCBORValidFloat *pF = &DCBORValidFloats[uIndex];

      QCBORDecode_Init(&DCtx, pF->Input, QCBOR_DECODE_MODE_DCBOR);
      uErr = QCBORDecode_GetNext(&DCtx, &Item);
      if(uErr != pF->uExpectedErr) {
         return MakeTestResultCode(2, uIndex, uErr);
      }
#ifndef USEFULBUF_DISABLE_ALL_FLOAT
      if(uErr == QCBOR_SUCCESS &&
         (Item.uDataType != QCBOR_TYPE_DOUBLE ||
          UsefulBufUtil_CopyDoubleToUint64(Item.val.dfnum) != pF->uExpectedBits)) {
         return MakeTestResultCode(3, uIndex, 0);
      }
#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT */
   }

   /* Make sure EnterMap is handling errors too */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_SZ_LITERAL("\xa2\x00\x00\x00\x00"),
                    QCBOR_DECODE_MODE_DETERMINISTIC);
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_DECODE_DUPLICATE_LABEL) {
      return -5000;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_SZ_LITERAL("\x45\xa2\x00\x00\x00\x00"),
                    QCBOR_DECODE_MODE_DETERMINISTIC);
   QCBORDecode_EnterBstrWrapped(&DCtx, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, NULL);
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_DECODE_DUPLICATE_LABEL) {
      return -5000;
   }


   /* See about a nested map */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_SZ_LITERAL("\xa1\x04\xa2\x01\x00\x00\x00"),
                    QCBOR_DECODE_MODE_ONLY_SORTED_MAPS);
   QCBORDecode_EnterMap(&DCtx, &Item);
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNSORTED) {
      return -5001;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   /* See about a nested map */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_SZ_LITERAL("\xbf\x04\xbf\x01\x00\x00\x00\xff\xff"),
                    QCBOR_DECODE_MODE_ONLY_SORTED_MAPS);
   QCBORDecode_EnterMap(&DCtx, &Item);
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNSORTED) {
      return -5002;
   }
#endif /* !QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Make sure QCBORDecode_ProcessBigNumber is doing confirmance */
   QCBORItem  BN;
   MakeUsefulBufOnStack(Buf, 100);
   UsefulBufC BBB;
   bool bIsNegative;

   /* Empty string is not conformant ; other non-conformat tests elsewhere */
   BN.uDataType = QCBOR_TYPE_POSBIGNUM;
   BN.val.bigNum = UsefulBuf_FROM_SZ_LITERAL("");

   uErr = QCBORDecode_ProcessBigNumber(BN, true, Buf, &BBB, &bIsNegative);
   if(uErr != QCBOR_ERR_NOT_PREFERRED_BIGNUM) {
      return -6000;
   }

   return ProcessDecodeFailures(DecodeConformanceFailures,
                                C_ARRAY_COUNT(DecodeConformanceFailures, struct DecodeFailTestInput));

}





#if !defined(USEFULBUF_DISABLE_ALL_FLOAT) && !defined(QCBOR_DISABLE_PREFERRED_FLOAT)

struct PreciseNumberConversion {
   char       *szDescription;
   UsefulBufC  CBOR;
   QCBORError  uError;
   uint8_t     qcborType;
   struct {
      int64_t  int64;
      uint64_t uint64;
      double   d;
   } number;
};


static const struct PreciseNumberConversion PreciseNumberConversions[] = {
   {
      "-0.00",
      {"\xf9\x80\x00", 3},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {0, 0, 0}
   },
   {
      "0.0000000000",
      {"\xfb\x00\x00\00\00\00\00\00\00", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {0, 0, 0}
   },
   {
      "NaN",
      {"\xf9\x7e\x00", 3},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, NAN}
   },
   {
      "NaN payload",
      {"\xfb\x7f\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, NAN}
   },
   {
      "65536.0 single",
      {"\xfa\x47\x80\x00\x00", 5},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {65536, 0, 0}
   },
   {
      "Infinity",
      {"\xf9\x7c\x00", 3},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, INFINITY}
   },
   {
      "1.0",
      {"\xf9\x3c\x00", 3},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {1, 0, 0}
   },
   {
      "UINT64_MAX",
      {"\x1b\xff\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_UINT64,
      {0, UINT64_MAX, 0}
   },
   {
      "Largest float that is also representable as int64_t",
      {"\x3b\x7f\xff\xff\xff\xff\xff\xfb\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {-9223372036854774784LL, 0, 0}
   },
   {
      "-9223372036854775807",
      {"\x3b\x7f\xff\xff\xff\xff\xff\xff\xfe", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {-9223372036854775807LL, 0, 0}
   },
   {
      "Largest representable in int64_t (INT64_MIN)",
      {"\x3b\x7f\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {INT64_MIN, 0, 0}
   },
   {
      "-9223372036854775809 First encoded as 65-bit neg",
      {"\x3b\x80\x00\x00\x00\x00\x00\x00\x00", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_65BIT_NEG_INT,
      {0, 0, 0}
   },

   {
      "-9223372036854777856 First float not representable as int64_t",
      {"\x3b\x80\x00\x00\x00\x00\x00\x07\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, -9223372036854777856.0}
   },

   {
      "18446742974197923840",
      {"\xfb\x43\xEF\xFF\xFF\xE0\x00\x00\x00", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_UINT64,
      {0, 18446742974197923840ULL, 0}
   },

   {
      "-18446744073709547522 65-bit neg lots of precision",
      {"\x3b\xff\xff\xff\xff\xff\xff\xef\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, -18446744073709547522.0}
   },

   {
      "-18446744073709549568 Next to largest float encodable as 65-bit neg",
      {"\x3b\xff\xff\xff\xff\xff\xff\xf7\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, -18446744073709549568.0}
   },

   {
      "-18446744073709551616 Largest possible encoded 65-bit neg",
      {"\x3b\xff\xff\xff\xff\xff\xff\xff\xff", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, -18446744073709551616.0}
   },
   {
      "-18446744073709551617 First value representable only as a tag 3 big num",
      {"\xc3\x49\x01\x00\x00\x00\x00\x00\x00\x00\x00", 11},
#ifndef QCBOR_DISABLE_TAGS
      QCBOR_ERR_UNEXPECTED_TYPE,
#else
      QCBOR_ERR_TAGS_DISABLED,
#endif /* ! QCBOR_DISABLE_TAGS */
      QCBOR_TYPE_NONE,
      {0, 0, -0}
   },
   {
      "-1 as half-precision",
      {"\xf9\xbc\x00", 3},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {-1, 0, 0}
   },

   {
      "-18446744073709555712 First whole integer that must be encoded as float in DCBOR",
      {"\xfb\xc3\xf0\x00\x00\x00\x00\x00\x01", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, -18446744073709555712.0}
   },

   {
      "65-bit neg very precise",
      {"\x3b\xff\xff\xff\xff\xff\xff\xf8\x00", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_65BIT_NEG_INT,
      {0, 18446744073709549568ULL, 0.0}
   },
   {
      "65-bit neg too precise",
      {"\x3b\xff\xff\xff\xff\xff\xff\xfc\x00", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_65BIT_NEG_INT,
      {0, 18446744073709550592ULL, 0.0}
   },
   {
      "65-bit neg, power of two",
      {"\x3b\x80\x00\x00\x00\x00\x00\x00\x00", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_65BIT_NEG_INT,
      {0, 9223372036854775808ULL, 0.0}
   },
   {
      "Zero",
      {"\x00", 1},
      QCBOR_SUCCESS,
      QCBOR_TYPE_INT64,
      {0, 0, 0}
   },
   {
      "Pi",
      {"\xfb\x40\x09\x2a\xdb\x40\x2d\x16\xb9", 9},
      QCBOR_SUCCESS,
      QCBOR_TYPE_DOUBLE,
      {0, 0, 3.145926}
   },
   {
      "String",
      {"\x60", 1},
      QCBOR_ERR_UNEXPECTED_TYPE,
      QCBOR_TYPE_NONE,
      {0, 0, 0}
   },
   {
      "Not well formed integer",
      {"\x18", 1},
      QCBOR_ERR_HIT_END,
      QCBOR_TYPE_NONE,
      {0, 0, 0}
   }
};


int32_t
PreciseNumbersDecodeTest(void)
{
   unsigned           uTestIndex;
   unsigned           uTestCount;
   QCBORError         uErr;
   QCBORItem          Item;
   QCBORDecodeContext DCtx;
   const struct PreciseNumberConversion *pTest;

   uTestCount = C_ARRAY_COUNT(PreciseNumberConversions, struct PreciseNumberConversion);
   for(uTestIndex = 0; uTestIndex < uTestCount; uTestIndex++) {
      pTest = &PreciseNumberConversions[uTestIndex];

      if(uTestIndex == 3) {
         uErr = 99; // For break point only
      }

      QCBORDecode_Init(&DCtx, pTest->CBOR, QCBOR_DECODE_MODE_ALLOW_NAN_PAYLOADS);
      QCBORDecode_CompatibilityV1(&DCtx);

      QCBORDecode_GetNumberConvertPrecisely(&DCtx, &Item);

      uErr = QCBORDecode_GetError(&DCtx);

      if(uErr != pTest->uError) {
         return MakeTestResultCode(uTestIndex, 1, uErr);
      }

      if(pTest->qcborType != Item.uDataType) {
         return MakeTestResultCode(uTestIndex, 2, 0);
      }

      if(pTest->qcborType == QCBOR_TYPE_NONE) {
         continue;
      }

      switch(pTest->qcborType) {
         case QCBOR_TYPE_INT64:
            if(Item.val.int64 != pTest->number.int64) {
               return MakeTestResultCode(uTestIndex, 3, 0);
            }
            break;

         case QCBOR_TYPE_UINT64:
         case QCBOR_TYPE_NEGBIGNUM:
            if(Item.val.uint64 != pTest->number.uint64) {
               return MakeTestResultCode(uTestIndex, 4, 0);
            }
            break;

         case QCBOR_TYPE_DOUBLE:
            if(isnan(pTest->number.d)) {
               if(!isnan(Item.val.dfnum)) {
                  return MakeTestResultCode(uTestIndex, 5, 0);
               }
            } else {
               if(Item.val.dfnum != pTest->number.d) {
                  return MakeTestResultCode(uTestIndex, 6, 0);
               }
            }
            break;
      }
   }
   return 0;
}

#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT && ! QCBOR_DISABLE_PREFERRED_FLOAT */



#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
static const uint8_t spExpectedArray2s[] = {
   0x82, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x31, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x32};

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
static const uint8_t spExpectedArray2sIndef[] = {
   0x9f, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x31, 0x67, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
   0x32, 0xff};
#endif

static const uint8_t spExpectedMap4[] = {
   0xa4, 0x67, 0x62, 0x79, 0x74, 0x65, 0x73, 0x20,
   0x31, 0x44, 0x78, 0x78, 0x78, 0x78, 0x67, 0x62,
   0x79, 0x74, 0x65, 0x73, 0x20, 0x32, 0x44, 0x79,
   0x79, 0x79, 0x79, 0x6b, 0x61, 0x6e, 0x6f, 0x74,
   0x68, 0x65, 0x72, 0x20, 0x69, 0x6e, 0x74, 0x18,
   0x62, 0x66, 0x74, 0x65, 0x78, 0x74, 0x20, 0x32,
   0x78, 0x1e, 0x6c, 0x69, 0x65, 0x73, 0x2c, 0x20,
   0x64, 0x61, 0x6d, 0x6e, 0x20, 0x6c, 0x69, 0x65,
   0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x73, 0x74,
   0x61, 0x74, 0x69, 0x73, 0x74, 0x69, 0x63, 0x73};


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS

static const uint8_t spExpectedMap4Indef[] = {
   0xbf, 0x67, 0x62, 0x79, 0x74, 0x65, 0x73, 0x20,
   0x31, 0x44, 0x78, 0x78, 0x78, 0x78, 0x67, 0x62,
   0x79, 0x74, 0x65, 0x73, 0x20, 0x32, 0x44, 0x79,
   0x79, 0x79, 0x79, 0x6b, 0x61, 0x6e, 0x6f, 0x74,
   0x68, 0x65, 0x72, 0x20, 0x69, 0x6e, 0x74, 0x18,
   0x62, 0x66, 0x74, 0x65, 0x78, 0x74, 0x20, 0x32,
   0x78, 0x1e, 0x6c, 0x69, 0x65, 0x73, 0x2c, 0x20,
   0x64, 0x61, 0x6d, 0x6e, 0x20, 0x6c, 0x69, 0x65,
   0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x73, 0x74,
   0x61, 0x74, 0x69, 0x73, 0x74, 0x69, 0x63, 0x73,
   0xff};

/*
 * [[[[[0, []]]]], 0]
 */
static const uint8_t spDefAndIndef[] = {
   0x82,
      0x9f, 0x9f, 0x9f, 0x82, 0x00, 0x9f, 0xff, 0xff, 0xff, 0xff, 0x00
};

/* CBOR sequence of indefinite array [1,2,3] followed by integer 9 */
static const uint8_t spSeq9[] = {0x9F, 0x01, 0x02, 0x03, 0xFF, 0x09};

#endif /* !QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

#ifndef QCBOR_DISABLE_TAGS
/* An exp / mant tag in two nested arrays */
static const uint8_t spExpMant[] = {0x81, 0x81, 0xC4, 0x82, 0x20, 0x03};
#endif /* !QCBOR_DISABLE_TAGS */
#endif

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS

static const uint8_t spInvalid[] = {0xf8, 0x01};

static const uint8_t spArrayWithNotWellFormed[] = {0x81, 0xff, 0xff};


int32_t GetMapAndArrayTest(void)
{
   QCBORDecodeContext DCtx;
   size_t             uPosition ;
   QCBORItem          Item;
   UsefulBufC         ReturnedEncodedCBOR;

   // Improvement: rework so it can run with QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);

   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_VGetNextConsume(&DCtx, &Item);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 1;
   }
   if(Item.val.uCount != 2) {
      return 2;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedArray2s))) {
      return 3;
   }

   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FROM_SZ_LITERAL("an array of two strings"))) {
      return 4;
   }

   uPosition = QCBORDecode_Tell(&DCtx);


   QCBORDecode_GetMap(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 10;
   }
   if(Item.val.uCount != 4) {
      return 11;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedMap4))) {
      return 12;
   }
   uPosition = QCBORDecode_Tell(&DCtx);
   QCBORDecode_GetArrayFromMapSZ(&DCtx,
                                 "an array of two strings",
                                 &Item,
                                 &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 20;
   }
   if(Item.val.uCount != 2) {
      return 21;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedArray2s))) {
      return 22;
   }
   if(uPosition != QCBORDecode_Tell(&DCtx)) {
      return 23;
   }

   QCBORDecode_Rewind(&DCtx);

   uPosition = QCBORDecode_Tell(&DCtx);
   QCBORDecode_GetMapFromMapSZ(&DCtx, "map in a map", &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 30;
   }
   if(Item.val.uCount != 4) {
      return 31;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedMap4))) {
      return 32;
   }
   if(uPosition != QCBORDecode_Tell(&DCtx)) {
      return 33;
   }

   uPosition = QCBORDecode_Tell(&DCtx);
   QCBORDecode_GetArrayFromMapSZ(&DCtx, "map in a map", &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 40;
   }
   if(UINT32_MAX != QCBORDecode_Tell(&DCtx)) {
      return 41;
   }
   QCBORDecode_GetAndResetError(&DCtx);
   if(uPosition != QCBORDecode_Tell(&DCtx)) {
      return 42;
   }


#ifndef QCBOR_DISABLE_TAGS
   UsefulBufC ExpMant = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpMant);
   QCBORDecode_Init(&DCtx, ExpMant, 0);
   QCBORDecode_CompatibilityV1(&DCtx);

   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 200;
   }
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      return 201;
   }
   if(Item.val.uCount != 2) {
      return 201;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_Tail(ExpMant, 2))) {
      return 205;
   }
#endif /* !QCBOR_DISABLE_TAGS */


#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSeq9), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);

   /* Slice MUST contain 0xFF to be re-decodable CBOR. It does not. */
   const uint8_t last = ((const uint8_t*)ReturnedEncodedCBOR.ptr)[ReturnedEncodedCBOR.len - 1];
   if(last != 0xFF){
       return 1;
   }


   UsefulBufC DefAndIndef = UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDefAndIndef);
   QCBORDecode_Init(&DCtx, DefAndIndef, 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 50;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_Tail(UsefulBuf_Head(DefAndIndef, 11), 1))) {
      return 51;
   }

   QCBORDecode_Init(&DCtx, DefAndIndef, 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 52;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_Tail(UsefulBuf_Head(DefAndIndef, 10), 2))) {
      return 53;
   }

   QCBORDecode_Init(&DCtx, DefAndIndef, 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 54;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_Tail(UsefulBuf_Head(DefAndIndef, 9), 3))) {
      return 55;
   }
   QCBORDecode_Init(&DCtx, DefAndIndef, 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 56;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_Tail(UsefulBuf_Head(DefAndIndef, 8), 4))) {
      return 57;
   }

   QCBORDecode_Init(&DCtx, DefAndIndef, 0);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_EnterArray(&DCtx, NULL);
   QCBORDecode_VGetNextConsume(&DCtx, &Item);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 58;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_Tail(UsefulBuf_Head(DefAndIndef, 8), 6))) {
      return 59;
   }


   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapIndefEncoded),
                    0);

   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_VGetNextConsume(&DCtx, &Item);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 60;
   }
   if(Item.val.uCount != UINT16_MAX) {
      return 61;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedArray2sIndef))) {
      return 62;
   }

   if(Item.uLabelType != QCBOR_TYPE_TEXT_STRING ||
      UsefulBuf_Compare(Item.label.string, UsefulBuf_FROM_SZ_LITERAL("an array of two strings"))) {
      return 63;
   }

   uPosition = QCBORDecode_Tell(&DCtx);


   QCBORDecode_GetMap(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 70;
   }
   if(Item.val.uCount != UINT16_MAX) {
      return 71;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedMap4Indef))) {
      return 72;
   }


   uPosition = QCBORDecode_Tell(&DCtx);
   QCBORDecode_GetArrayFromMapSZ(&DCtx,
                                 "an array of two strings",
                                 &Item,
                                 &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 80;
   }
   if(Item.val.uCount != UINT16_MAX) {
      return 81;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedArray2sIndef))) {
      return 82;
   }
   if(uPosition != QCBORDecode_Tell(&DCtx)) {
      return 83;
   }

   QCBORDecode_Rewind(&DCtx);

   uPosition = QCBORDecode_Tell(&DCtx);
   QCBORDecode_GetMapFromMapSZ(&DCtx, "map in a map", &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx)) {
      return 90;
   }
   if(Item.val.uCount != UINT16_MAX) {
      return 91;
   }
   if(UsefulBuf_Compare(ReturnedEncodedCBOR, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spExpectedMap4Indef))) {
      return 92;
   }
   if(uPosition != QCBORDecode_Tell(&DCtx)) {
      return 93;
   }

   uPosition = QCBORDecode_Tell(&DCtx);
   QCBORDecode_GetArrayFromMapSZ(&DCtx, "map in a map", &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 100;
   }
   if(UINT32_MAX != QCBORDecode_Tell(&DCtx)) {
      return 101;
   }
   QCBORDecode_GetAndResetError(&DCtx);
   if(uPosition != QCBORDecode_Tell(&DCtx)) {
      return 102;
   }
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Try to get map by label and fail */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyMap),
                    0);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetArrayFromMapSZ(&DCtx, "xx", &Item, &ReturnedEncodedCBOR);

   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_LABEL_NOT_FOUND) {
      return 106;
   }

   /* Trying to get an array when CBOR is invalid */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spInvalid),
                    0);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_BAD_TYPE_7) {
      return 107;
   }

   /* Trying to get an array and it's not an array */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spEmptyMap),
                    0);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_UNEXPECTED_TYPE) {
      return 108;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spArrayWithNotWellFormed),
                    0);
   QCBORDecode_GetArray(&DCtx, &Item, &ReturnedEncodedCBOR);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_ERR_BAD_BREAK) {
      return 109;
   }

   return 0;
}
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   
int32_t
ErrorHandlingTests(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uError;
   int64_t            integer;

   /* Test QCBORDecode_SetError() */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    QCBOR_DECODE_MODE_NORMAL);

   QCBORDecode_SetError(&DCtx, QCBOR_ERR_FIRST_USER_DEFINED);

   QCBORDecode_VGetNext(&DCtx, &Item);

   uError = QCBORDecode_GetError(&DCtx);

   if(uError != QCBOR_ERR_FIRST_USER_DEFINED) {
      return -1;
   }

   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_NONE) {
      return -2;
   }


   /* Test data type returned from previous error */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64(&DCtx, &integer);
   uError = QCBORDecode_GetError(&DCtx);
   if(uError != QCBOR_ERR_UNEXPECTED_TYPE) {
      return -3;
   }

   QCBORDecode_VGetNext(&DCtx, &Item);
   if(Item.uLabelType != QCBOR_TYPE_NONE ||
      Item.uDataType != QCBOR_TYPE_NONE) {
      return -2;
   }
   uError = QCBORDecode_GetError(&DCtx);
   if(uError != QCBOR_ERR_UNEXPECTED_TYPE) {
      return -3;
   }


   /* Test error classification functions */

   if(!QCBORDecode_IsUnrecoverableError(QCBOR_ERR_INDEFINITE_STRING_CHUNK)) {
      return -10;
   }
   if(QCBORDecode_IsUnrecoverableError(QCBOR_SUCCESS)) {
      return -11;
   }
   if(!QCBORDecode_IsUnrecoverableError(QCBOR_ERR_INDEFINITE_STRING_CHUNK)) {
      return -12;
   }
   if(QCBORDecode_IsUnrecoverableError(QCBOR_ERR_DECODE_DUPLICATE_LABEL)) {
      return -13;
   }

   if(!QCBORDecode_IsNotWellFormedError(QCBOR_ERR_BAD_TYPE_7)) {
      return -20;
   }
   if(!QCBORDecode_IsNotWellFormedError(QCBOR_ERR_BAD_BREAK)) {
      return -21;
   }
   if(QCBORDecode_IsNotWellFormedError(QCBOR_SUCCESS)) {
      return -22;
   }
   if(QCBORDecode_IsNotWellFormedError(QCBOR_ERR_ARRAY_DECODE_TOO_LONG)) {
      return -23;
   }

   /* Test error strings */
   const char *szErrString;

   szErrString = qcbor_err_to_str(QCBOR_ERR_ARRAY_DECODE_TOO_LONG);
   if(szErrString == NULL) {
      return -100;
   }
   if(strcmp(szErrString, "QCBOR_ERR_ARRAY_DECODE_TOO_LONG")) {
      return -101;
   }

   szErrString = qcbor_err_to_str(QCBOR_SUCCESS);
   if(szErrString == NULL) {
      return -102;
   }
   if(strcmp(szErrString, "QCBOR_SUCCESS")) {
      return -103;
   }

   szErrString = qcbor_err_to_str(100);
   if(szErrString == NULL) {
      return -104;
   }
   if(strcmp(szErrString, "Unidentified QCBOR error")) {
      return -105;
   }

   szErrString = qcbor_err_to_str(QCBOR_ERR_FIRST_USER_DEFINED+1);
   if(szErrString == NULL) {
      return -106;
   }
   if(strcmp(szErrString, "USER_DEFINED_231")) {
      return -107;
   }

   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    QCBOR_DECODE_MODE_NORMAL);

   UsefulBufC Xx = QCBORDecode_RetrieveUndecodedInput(&DCtx);
   if(Xx.ptr != pValidMapEncoded) {
      return -200;
   }
   if(Xx.len != sizeof(pValidMapEncoded)) {
      return -201;
   }

   return 0;
}




#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS

int32_t CursorTests(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   uint32_t           uPosition;
   int                nIndex;
   int64_t            nDecodedInt;
   int32_t            nErr;


   // Improvement: rewrite so this can run with only integer labels
   static const uint32_t aPos[] =
       {0, 1, 17, 42, 50, 58, 72, 85, 98, 112, 151};
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   for(nIndex = 0; ; nIndex++) {
      uPosition = QCBORDecode_Tell(&DCtx);
      if(uPosition != aPos[nIndex]) {
         return nIndex;
      }

      if(QCBORDecode_EndCheck(&DCtx)) {
         break;
      }

      QCBORDecode_VGetNext(&DCtx, &Item);
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   static const uint32_t aPosIndef[] =
       {0, 1, 17, 42, 50, 59, 73, 86, 99, 113, 154};
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapIndefEncoded),
                    0);

   for(nIndex = 0; ; nIndex++) {
      uPosition = QCBORDecode_Tell(&DCtx);
      if(uPosition != aPosIndef[nIndex]) {
         return nIndex + 100;
      }

      if(QCBORDecode_EndCheck(&DCtx)) {
         break;
      }

      QCBORDecode_VGetNext(&DCtx, &Item);
   }
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Next, some tests with entered maps and arrays */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_Tell(&DCtx) != 1) {
      return 1001;
   }
   QCBORDecode_GetInt64InMapSZ(&DCtx, "first integer", &nDecodedInt);
   if(QCBORDecode_Tell(&DCtx) != 1) {
      return 1002;
   }
   QCBORDecode_EnterMapFromMapSZ(&DCtx, "map in a map");
   if(QCBORDecode_Tell(&DCtx) != 72) {
      return 1003;
   }

   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int", &nDecodedInt);
   if(nDecodedInt != 98) {
      return 1004;
   }
   /* Getting non-aggregate types doesn't affect cursor position. */
   if(QCBORDecode_Tell(&DCtx) != 72) {
      return 1005;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_Tell(&DCtx) != 85) {
      return 1006;
   }
   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int", &nDecodedInt);
   if(nDecodedInt != 98) {
      return 1007;
   }
   /* Getting non-aggregate types doesn't affect cursor position. */
   if(QCBORDecode_Tell(&DCtx) != 85) {
      return 1008;
   }

   QCBORDecode_ExitMap(&DCtx);
   if(QCBORDecode_Tell(&DCtx) != 151) {
      return 1009;
   }
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 1010;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   /* Next, some tests with entered maps and arrays */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapIndefEncoded),
                    0);
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_Tell(&DCtx) != 1) {
      return 2000;
   }
   QCBORDecode_GetInt64InMapSZ(&DCtx, "first integer", &nDecodedInt);
   if(QCBORDecode_Tell(&DCtx) != 1) {
      return 2001;
   }
   QCBORDecode_EnterMapFromMapSZ(&DCtx, "map in a map");
   if(QCBORDecode_Tell(&DCtx) != 73) {
      return 2002;
   }

   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int", &nDecodedInt);
   if(nDecodedInt != 98) {
      return 2003;
   }
   /* Getting non-aggregate types doesn't affect cursor position. */
   if(QCBORDecode_Tell(&DCtx) != 73) {
      return 2004;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_Tell(&DCtx) != 86) {
      return 2005;
   }
   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int", &nDecodedInt);
   if(nDecodedInt != 98) {
      return 2006;
   }
   /* Getting non-aggregate types doesn't affect cursor position. */
   if(QCBORDecode_Tell(&DCtx) != 86) {
      return 2007;
   }

   QCBORDecode_ExitMap(&DCtx);
   if(QCBORDecode_Tell(&DCtx) != 154) {
      return 2008;
   }
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 2010;
   }
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */



   /* Error state test */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   /* Cause an error */
   QCBORDecode_GetInt64InMapSZ(&DCtx, "another int", &nDecodedInt);
   if(QCBORDecode_Tell(&DCtx) != UINT32_MAX) {
      return 3000;
   }
   if(QCBORDecode_EndCheck(&DCtx) != QCBOR_ERR_MAP_NOT_ENTERED) {
      return 3001;
   }


   /* Empties tests */
   const uint8_t pMinimalCBOR[] = {0xa0}; // One empty map
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pMinimalCBOR),0);
   if(QCBORDecode_Tell(&DCtx) != 0) {
      return 4000;
   }
   if(QCBORDecode_EndCheck(&DCtx) != QCBOR_SUCCESS) {
      return 4008;
   }
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4001;
   }
   if(QCBORDecode_Tell(&DCtx) != 1) {
      return 4002;
   }
   QCBORDecode_ExitMap(&DCtx);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4003;
   }
   if(QCBORDecode_Tell(&DCtx) != 1) {
      return 4004;
   }
   if(QCBORDecode_EndCheck(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 4005;
   }
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 4010;
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   const uint8_t pMinimalIndefCBOR[] = {0xbf, 0xff}; // One empty map
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pMinimalIndefCBOR),0);
   if(QCBORDecode_Tell(&DCtx) != 0) {
      return 4100;
   }
   QCBORDecode_EnterMap(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4101;
   }
   if(QCBORDecode_Tell(&DCtx) != 2) {
      return 4102;
   }
   QCBORDecode_ExitMap(&DCtx);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 4103;
   }
   if(QCBORDecode_Tell(&DCtx) != 2) {
      return 4104;
   }
   if(QCBORDecode_EndCheck(&DCtx) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 4005;
   }
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 4110;
   }
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Test on a CBOR sequence */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spSequenceTestInput),0);
   if(QCBORDecode_Tell(&DCtx) != 0) {
      return 5000;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 5001;
   }
   if(QCBORDecode_Tell(&DCtx) != 11) {
      return 5002;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 5003;
   }
   if(QCBORDecode_Tell(&DCtx) != 12) {
      return 5004;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 5005;
   }
   if(QCBORDecode_Tell(&DCtx) != 17) {
      return 5006;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 5007;
   }
   if(QCBORDecode_Tell(&DCtx) != 20) {
      return 5008;
   }
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 5010;
   }


   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   QCBORDecode_EnterMap(&DCtx, &Item);
   QCBORDecode_EnterArrayFromMapSZ(&DCtx, "an array of two strings");
   if(QCBORDecode_Tell(&DCtx) != 42) {
      return 6001;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_Tell(&DCtx) != 50) {
      return 6002;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   if(QCBORDecode_Tell(&DCtx) != 58) {
      return 6008;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   (void)QCBORDecode_GetAndResetError(&DCtx);
   if(QCBORDecode_Tell(&DCtx) != 58) {
      return 6003;
   }
   QCBORDecode_ExitArray(&DCtx);
   if(QCBORDecode_Tell(&DCtx) != 58) {
      return 6004;
   }

   static const uint32_t aEmptiesPos[] =
       {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 15};
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(sEmpties),
                    0);
   for(nIndex = 0; ; nIndex++) {
      uPosition = QCBORDecode_Tell(&DCtx);
      if(uPosition != aEmptiesPos[nIndex]) {
         return nIndex + 200;
      }

      if(QCBORDecode_EndCheck(&DCtx)) {
         break;
      }

      QCBORDecode_VGetNext(&DCtx, &Item);
   }

#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
   static const uint32_t aIndefEmptiesPos[] =
       {0, 1, 2, 4, 5, 7, 8, 10, 12, 13, 16, 19, 25};
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(sEmptiesIndef),
                    0);
   for(nIndex = 0; ; nIndex++) {
      uPosition = QCBORDecode_Tell(&DCtx);
      if(uPosition != aIndefEmptiesPos[nIndex]) {
         return nIndex + 300;
      }

      if(QCBORDecode_EndCheck(&DCtx)) {
         break;
      }

      QCBORDecode_VGetNext(&DCtx, &Item);
   }
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS */

   /* Basic test of save-restore */
   /* Save; decode some stuff; restore; decode again */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   QCBORDecode_EnterMap(&DCtx, &Item);
   QCBORSavedDecodeCursor SaveCursor;
   QCBORDecode_SaveCursor(&DCtx, &SaveCursor);
   QCBORDecode_EnterMap(&DCtx, &Item); /* Causes error */
   QCBORDecode_GetInt64InMapSZ(&DCtx, "first integer" , &nDecodedInt);
   if(QCBORDecode_GetError(&DCtx) == QCBOR_SUCCESS) {
      return 10000;
   }
   QCBORDecode_RestoreCursor(&DCtx, &SaveCursor);
   QCBORDecode_GetInt64InMapSZ(&DCtx, "first integer" , &nDecodedInt);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS) {
      return 10001;
   }

   /* Decode whole thing; go back to start; no errors involved. */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   QCBORDecode_SaveCursor(&DCtx, &SaveCursor);
   nErr = ParseValidMap(&DCtx);
   if(nErr) {
      return 10002;
   }
   QCBORDecode_RestoreCursor(&DCtx, &SaveCursor);
   nErr = ParseValidMap(&DCtx);
   if(nErr) {
      return 10003;
   }

   /* Test saving state at end.  */
   QCBORDecode_Init(&DCtx,
                    UsefulBuf_FROM_BYTE_ARRAY_LITERAL(pValidMapEncoded),
                    0);
   nErr = ParseValidMap(&DCtx);
   if(nErr) {
      return 10002;
   }
   QCBORDecode_SaveCursor(&DCtx, &SaveCursor);
   QCBORDecode_VGetNext(&DCtx, &Item);
   QCBORDecode_RestoreCursor(&DCtx, &SaveCursor);
   if(QCBORDecode_GetNext(&DCtx, &Item) != QCBOR_ERR_NO_MORE_ITEMS) {
      return 10003;
   }

#if ! defined( QCBOR_DISABLE_TAGS) && QCBOR_MAX_TAGS_PER_ITEM > 2
   uint64_t           uTagNumber;
   QCBORSavedDecodeCursor SaveCursor2;


   QCBORDecode_Init(&DCtx,
                     UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spCSRWithTags),
                     QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);

   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   if(uTagNumber != 55799) {
      return 6000;
   }
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_SaveCursor(&DCtx, &SaveCursor2);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber); // 585983...
   QCBORDecode_SaveCursor(&DCtx, &SaveCursor);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber); // 7
   if(uTagNumber != 7) {
      return 6003;
   }
   QCBORDecode_RestoreCursor(&DCtx, &SaveCursor);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber); // 7 again
   if(uTagNumber != 7) {
      return 6005;
   }
   QCBORDecode_VGetNext(&DCtx, &Item);
   QCBORDecode_RestoreCursor(&DCtx, &SaveCursor2);
   uTagNumber = QCBORDecode_NthTagNumberOfLast(&DCtx, 1);
   if(uTagNumber != 55799) {
      return 6004;
   }
#endif /* ! QCBOR_DISABLE_TAGS */

   // TODO: more tag tests, test of all the various state
   // that is saved.

   return 0;
}
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */




/* This fully fans out all the cases for tag number decoding.
 * There are 12 decoder configurations that each input in the
 * list below are checked against:
 *    3: tag required, not required, optional
 *    2: allow additional tags
 *    2: QCBOR v2 versus v1
 *
 * The test all use QCBORDecode_GetEpochDate() which calls into
 * QCBORDecode_Private_ProcessTagItem() which is the real target
 * of the tests. The inputs use a "tag of interest", tag 1 for
 * epoch dates and a "tag not of interest" which is 255, but
 * could be any tag except 1. All the combinations of no
 * tag number, the tag of interest and the tag not of interest
 * are in the inputs below.
 *
 * This tests has been run against the QCBOR v1 code base to confirm
 * it is the same. It the same success or fail, but not the same
 * exact error codes -- a small incompatibility between v1 and v2.
 *
 * This is for testing the spiffy decode functions to Get a
 * particular tag. This is not for testing basic tag number
 * consumption or for testing tag content decoder callbacks.
 * This is kind of the next layer above those. The Get
 * functions work both when a tag content decoder is installed,
 * in which case the tag content may already be decoded,
 * or when it is not installed, in which case the tag content
 * decoder must be called.
 */
struct TagTestCase {
   const char *szDescription;
   UsefulBufC  Input;

   QCBORError  v1[2][3]; /* Expected error or success in v1 mode */
   QCBORError  v2[2][3]; /* Expected error or success in v2 mode */
};

struct TagTestCase TagFanOutTestCases[] = {
#ifndef QCBOR_DISABLE_TAGS
   { "0. Untagged",
      {"\x03", 1},
      {{QCBOR_ERR_MISSING_TAG_NUMBER, QCBOR_SUCCESS, QCBOR_SUCCESS},
         {QCBOR_ERR_MISSING_TAG_NUMBER, QCBOR_SUCCESS, QCBOR_SUCCESS}},
      {{QCBOR_ERR_MISSING_TAG_NUMBER, QCBOR_SUCCESS, QCBOR_SUCCESS},
         {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED}},
   },
   { "1. With tag of interest",
      {"\xc1\x03", 2},
      {{QCBOR_SUCCESS, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_SUCCESS},
         {QCBOR_SUCCESS, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_SUCCESS}},
      {{QCBOR_SUCCESS, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_SUCCESS},
         {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED}},
   },
   { "2. With tag NOT of interest",
      {"\xd8\xff\x03", 3},
      {{QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER}, 
         {QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_SUCCESS, QCBOR_SUCCESS}},
      {{QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER}, 
         {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED}},
   },
   { "3. Two tags, inner is NOT of interest",
      {"\xc1\xd8\xff\x03", 4},
      {{QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
         {QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_SUCCESS, QCBOR_SUCCESS}},
      {{QCBOR_ERR_UNPROCESSED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER},
         {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED}},
   },
   { "4. Two tags, outer is NOT of interest",
      {"\xd8\xff\xc1\x03", 4},
      {{QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
         {QCBOR_SUCCESS, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_SUCCESS}},
      {{QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER},
         {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED}},
   },
   { "5. Double tags of interest",
      {"\xc1\xc1\x03", 3},
      {{QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT, QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT, QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT},
         {QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT, QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT, QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT}},
      {{QCBOR_ERR_UNPROCESSED_TAG_NUMBER, QCBOR_ERR_UNEXPECTED_TAG_NUMBER, QCBOR_ERR_UNPROCESSED_TAG_NUMBER},
         {QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED, QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED}},
     }
#else /* ! QCBOR_DISABLE_TAGS */
   { "0. Untagged",
      {"\x03", 1},
      {{QCBOR_ERR_TAGS_DISABLED, QCBOR_SUCCESS, QCBOR_SUCCESS},
         {QCBOR_ERR_TAGS_DISABLED, QCBOR_SUCCESS, QCBOR_SUCCESS}},
      {{QCBOR_ERR_TAGS_DISABLED, QCBOR_SUCCESS, QCBOR_SUCCESS},
         {QCBOR_ERR_TAGS_DISABLED, QCBOR_SUCCESS, QCBOR_SUCCESS}},
   },
#endif /* ! QCBOR_DISABLE_TAGS */
};

static const enum QCBORDecodeTagReq TRs[]  = {QCBOR_TAG_REQUIREMENT_TAG, QCBOR_TAG_REQUIREMENT_NOT_A_TAG, QCBOR_TAG_REQUIREMENT_OPTIONAL_TAG};
static const enum QCBORDecodeTagReq TAAs[] = {0, QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS};

int32_t TagModesFanOutTest(void)
{
   unsigned            uTestCount = (int)C_ARRAY_COUNT(TagFanOutTestCases, struct TagTestCase);
   unsigned            uTestIndex;
   struct TagTestCase *pTest;
   QCBORDecodeContext  DCtx;
   int64_t             nTime;
   QCBORError          uExpectedErr;
   QCBORError          uActualErr;
   enum QCBORDecodeTagReq uTagReq;

   for(uTestIndex = 0; uTestIndex < uTestCount; uTestIndex++) {
      pTest = &TagFanOutTestCases[uTestIndex];

      if(uTestIndex == 5) {
         uActualErr = 99; /* Just a line to set a break point on */
      }

      for(unsigned nTRIndex = 0; nTRIndex < C_ARRAY_COUNT(TAAs, enum QCBORDecodeTagReq); nTRIndex++) {
         for(unsigned nTAIndex = 0; nTAIndex < C_ARRAY_COUNT(TRs, enum QCBORDecodeTagReq); nTAIndex++) {
            uTagReq = TRs[nTAIndex] | TAAs[nTRIndex];

            /* -- Test v1 behavior -- */
            QCBORDecode_Init(&DCtx, pTest->Input, 0);
            QCBORDecode_CompatibilityV1(&DCtx);

            QCBORDecode_GetEpochDate(&DCtx, uTagReq, &nTime);

            uExpectedErr = pTest->v1[nTRIndex][nTAIndex];
            uActualErr = QCBORDecode_GetError(&DCtx);
            if(uActualErr != uExpectedErr) {
               return MakeTestResultCode(uTestIndex, nTRIndex + 10 * nTAIndex + 100, uActualErr);
            }

            /* -- Test v2 behavior -- */
            QCBORDecode_Init(&DCtx, pTest->Input, 0);

            QCBORDecode_GetEpochDate(&DCtx, uTagReq, &nTime);

            uExpectedErr = pTest->v2[nTRIndex][nTAIndex];
            uActualErr = QCBORDecode_GetError(&DCtx);
            if(uActualErr != uExpectedErr) {
               return MakeTestResultCode(uTestIndex, nTRIndex+10*nTAIndex, uActualErr);
            }
         }
      }
   }

   return 0;
}



/* Decode an item. If nExpected is not QCBOR_SUCCESS, the decode
 *  should fail with a decode check error. The tests cases
 * used with this are always well-formed and valid. */
typedef int (SrlDecodeCB)(QCBORDecodeContext *CB, QCBORError nExpected);

struct SrlDecExample {
   const char *description;

   SrlDecodeCB *DecodeCBs[10];

   // Don't include the EDN, since it isn't useful
   UsefulBufC general_serializations[10];
   UsefulBufC preferred_plus_serializations[10];
   UsefulBufC deterministic_serializations[10];
};


static int
SrlDec_Zero(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   int64_t    nValue;

   QCBORDecode_GetInt64ConvertAll(pDCtx, QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_BIG_NUM, &nValue);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
      if(nValue != 0) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_Three(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   int64_t    nValue;

   QCBORDecode_GetInt64ConvertAll(pDCtx, QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_BIG_NUM, &nValue);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
      if(nValue != 3) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_Minus25(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   int64_t    nValue;

   QCBORDecode_GetInt64ConvertAll(pDCtx, QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_BIG_NUM, &nValue);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
      if(nValue != -25) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_65BitNeg(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   QCBORItem  Item;

   /* VGetNext doesn't peform the check for integer unification on
    * big numbers when in checking mode. Is this OK? It could,
    * even though it doesn't translate and GetRaw doesn't perform the
    * check. */
   QCBORDecode_VGetNext(pDCtx, &Item);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
      if(Item.uDataType == QCBOR_TYPE_65BIT_NEG_INT) {
         if(Item.val.uint64 != 18446742974197923839ULL) {
            return 1;
         }
      } else if(Item.uDataType == QCBOR_TYPE_NEGBIGNUM) {
         if(!UsefulBuf_Compare(UsefulBuf_SkipLeading(Item.val.bigNum, 0), SZLiteralToUsefulBufC("\xff\xff\xfe\xff\xff\xff\xff\xff"))) {
            return 1;
         }
      } else {
         return 1;
      }

   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_Bytes(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   UsefulBufC Bytes;

   /* This can decode both definite an indefinite length strings
    * because the MemPool is installed. */
   QCBORDecode_GetByteString(pDCtx, &Bytes);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(UsefulBuf_Compare(Bytes, SZLiteralToUsefulBufC("\x01\x02\x03"))) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_TextString(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   UsefulBufC Bytes;

   /* This can decode both definite an indefinite length strings
    * because the MemPool is installed. */
   QCBORDecode_GetTextString(pDCtx, &Bytes);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(UsefulBuf_Compare(Bytes, SZLiteralToUsefulBufC("hi there"))) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_Array(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   int64_t    nValue;
   QCBORItem  Item;

   /* This decodes both definite and indefinite-length arrays */
   QCBORDecode_EnterArray(pDCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_ARRAY) {
      if(nResult == QCBOR_SUCCESS) {
         return 1;
      } else {
         return 0; /* Supposed to fail */
      }
   }
   QCBORDecode_GetInt64(pDCtx, &nValue);
   QCBORDecode_GetInt64(pDCtx, &nValue);
   QCBORDecode_GetInt64(pDCtx, &nValue);
   QCBORDecode_ExitArray(pDCtx);

   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(nValue != 3) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_Map(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   QCBORItem  Item;
   UsefulBufC TextString;

   /* This decodes both definite and indefinite-length maps */
   QCBORDecode_EnterMap(pDCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_MAP) {
      if(nResult == QCBOR_SUCCESS) {
         return 1;
      } else {
         return 0; /* Supposed to fail */
      }
   }

   QCBORDecode_GetTextStringInMapN(pDCtx, 2, &TextString);

   QCBORDecode_ExitMap(pDCtx);

   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(UsefulBuf_Compare(TextString, SZLiteralToUsefulBufC("y"))) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
static int
SrlDec_MapSz(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   QCBORItem  Item;
   int64_t    nInt;

   /* This decodes both definite and indefinite-length maps */
   QCBORDecode_EnterMap(pDCtx, &Item);
   if(Item.uDataType != QCBOR_TYPE_MAP) {
      if(nResult == QCBOR_SUCCESS) {
         return 1;
      } else {
         return 0; /* Supposed to fail */
      }
   }

   QCBORDecode_GetInt64InMapSZ(pDCtx, "def", &nInt);

   QCBORDecode_ExitMap(pDCtx);

   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(nInt != 2) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

#ifndef QCBOR_DISABLE_TAGS

static int
SrlDec_PosBigNum(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
  QCBORError uErr;
  UsefulBufC Bytes;
  MakeUsefulBufOnStack(BN, 100);
  bool bIsNegative;

  /* This can decode both definite an indefinite length strings
   * because the MemPool is installed. */
  QCBORDecode_GetTBigNumber(pDCtx, QCBOR_TAG_REQUIREMENT_TAG, BN, &Bytes, &bIsNegative);
  uErr = QCBORDecode_GetError(pDCtx);
  if(nResult == QCBOR_SUCCESS) {
     if(uErr != QCBOR_SUCCESS) {
        return 3;
     }
     if(UsefulBuf_Compare(Bytes, SZLiteralToUsefulBufC("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"))) {
        return 1;
     }
     if(bIsNegative) {
        return 3;
     }
  } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
  }

  return 0;
}

static int
SrlDec_NegBigNum(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
  QCBORError uErr;
  UsefulBufC Bytes;
  MakeUsefulBufOnStack(BN, 100);
  bool bIsNegative;

  /* This can decode both definite an indefinite length strings
   * because the MemPool is installed. */
  QCBORDecode_GetTBigNumber(pDCtx, QCBOR_TAG_REQUIREMENT_TAG, BN, &Bytes, &bIsNegative);
  uErr = QCBORDecode_GetError(pDCtx);
  if(nResult == QCBOR_SUCCESS) {
     if(uErr != QCBOR_SUCCESS) {
        return 3;
     }
     if(UsefulBuf_Compare(Bytes, SZLiteralToUsefulBufC("\x01\x00\x00\x00\x00\x00\x00\x00\x01"))) {
        return 1;
     }
     if(!bIsNegative) {
        return 3;
     }
  } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
  }

  return 0;
}


static int
SrlDec_NegBigNum2(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   QCBORItem Item;

  /* This can decode both definite an indefinite length strings
   * because the MemPool is installed. */
  QCBORDecode_VGetNext(pDCtx, &Item);
  uErr = QCBORDecode_GetError(pDCtx);
  if(nResult == QCBOR_SUCCESS) {
     if(uErr != QCBOR_SUCCESS) {
        return 3;
     }
     if(Item.uDataType != QCBOR_TYPE_NEGBIGNUM) {
        return 3;
     }
     if(UsefulBuf_Compare(UsefulBuf_SkipLeading(Item.val.string, 0), SZLiteralToUsefulBufC("\x01\x00\x00\x00\x00\x00\x00\x00\x00"))) {
        return 1;
     }

  } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
  }

  return 0;
}

static int
SrlDec_EpochDate(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   int64_t    nTime;

   QCBORDecode_GetTEpochDate(pDCtx, QCBOR_TAG_REQUIREMENT_TAG, &nTime);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(nTime != 1776614355) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_StringDate(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   UsefulBufC Date;

   QCBORDecode_GetTDateString(pDCtx, QCBOR_TAG_REQUIREMENT_TAG, &Date);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(UsefulBuf_Compare(Date, UsefulBuf_FromSZ("2026-04-19T03:59:15Z"))) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS */

static int
SrlDec_True(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   bool       b;

   QCBORDecode_GetBool(pDCtx, &b);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(b != true) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_Simple111(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   uint8_t   uSimple;

   QCBORDecode_GetSimple(pDCtx, &uSimple);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(uSimple != 111) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

#ifndef QCBOR_DISABLE_PREFERRED_FLOAT

static int
SrlDec_NegInfinity(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(dNum != -INFINITY) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_QuietNaN(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(!isnan(dNum)) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

/*
 Never called for preferred and deterministic because there are none.
 Suceeds for general.
 */
static int
SrlDec_NaNPayload(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;
   uint64_t   uNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(!isnan(dNum)) {
        return 1;
     }
      uNum = UsefulBufUtil_CopyDoubleToUint64(dNum);
      uint64_t uNaNPayload = (0x1ffULL << (52 - 10)) + /* Payload 0x01ff shifted for double */
                             (0x7ffULL << 52); /* exponent indiciating NaN */
      if(uNum != uNaNPayload) {
         return 4;
      }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_DoubleSubnormal(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
      if(dNum != -5.0e-324) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_Double(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
      if(dNum != 1.7976931348623157e+308) {
         return 1;
      }
   } else {
      if(uErr == QCBOR_SUCCESS) {
         return 2;
      }
   }

   return 0;
}

static int
SrlDec_HalfSubnormal(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(dNum != 3.0517578125E-5) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_Half(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(dNum != 65504.0) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_SingleSubnormal(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(dNum != 5.8774717541114375E-39) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_Single(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(dNum != -16777216.0) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}

static int
SrlDec_FloatZero(QCBORDecodeContext *pDCtx, QCBORError nResult)
{
   QCBORError uErr;
   double     dNum;

   QCBORDecode_GetDouble(pDCtx, &dNum);
   uErr = QCBORDecode_GetError(pDCtx);
   if(nResult == QCBOR_SUCCESS) {
      if(uErr != QCBOR_SUCCESS) {
         return 3;
      }
     if(dNum != 0.0) {
        return 1;
     }
   } else {
     if(uErr == QCBOR_SUCCESS) {
        return 2;
     }
   }

   return 0;
}
#endif /* ! QCBOR_DISABLE_PREFERRED_FLOAT */




static const struct SrlDecExample SrlDecExamples[] = {
   /* zero.edn */
   {
      .DecodeCBs = {SrlDec_Zero, NULL},

      .description = "The integer 0",
      .general_serializations = {
         { (uint8_t[]){0x00}, 1 },
         { (uint8_t[]){0x18, 0x00}, 2 },
         { (uint8_t[]){0x19, 0x00, 0x00}, 3 },
         { (uint8_t[]){0x1a, 0x00, 0x00, 0x00, 0x00}, 5 },
         { (uint8_t[]){0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
#ifndef QCBOR_DISABLE_TAGS
         { (uint8_t[]){0xc2, 0x42, 0x00, 0x00}, 4 },
         { (uint8_t[]){0xc2, 0x40}, 2 },
#endif
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0x00}, 1 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0x00}, 1 },
         { NULL, 0 },
      },
   },

   /* three.edn */
   {
      .DecodeCBs = {SrlDec_Three, NULL},

      .description = "The integer 3",
      .general_serializations = {
         { (uint8_t[]){0x03}, 1 },
         { (uint8_t[]){0x18, 0x03}, 2 },
         { (uint8_t[]){0x19, 0x00, 0x03}, 3 },
         { (uint8_t[]){0x1a, 0x00, 0x00, 0x00, 0x03}, 5 },
         { (uint8_t[]){0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}, 9 },
#ifndef QCBOR_DISABLE_TAGS
         { (uint8_t[]){0xc2, 0x42, 0x00, 0x03}, 4 },
#endif
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0x03}, 1 },
            { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0x03}, 1 },
         { NULL, 0 },
      },
   },

   /* minus_twenty_five.edn */
   {
      .DecodeCBs = { SrlDec_Minus25, NULL},

       .description = "The integer -25",
       .general_serializations = {
           { (uint8_t[]){0x38, 0x18}, 2 },
           { (uint8_t[]){0x39, 0x00, 0x18}, 3 },
           { (uint8_t[]){0x3a, 0x00, 0x00, 0x00, 0x18}, 5 },
           { (uint8_t[]){0x3b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18}, 9 },
#ifndef QCBOR_DISABLE_TAGS
           { (uint8_t[]){0xc3, 0x42, 0x00, 0x18}, 4 },
#endif
           { NULL, 0 },
       },
       .preferred_plus_serializations = {
           { (uint8_t[]){0x38, 0x18}, 2 },
           { NULL, 0 },
       },
       .deterministic_serializations = {
           { (uint8_t[]){0x38, 0x18}, 2 },
           { NULL, 0 },
       },
   },

   /* 65-bit-neg.edn */
   {
      .DecodeCBs = {SrlDec_65BitNeg, NULL},

      .description = "Large negative integer (doesn't fit in int64_t)",
      .general_serializations = {
         { (uint8_t[]){0x3b, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}, 9 },
#ifndef QCBOR_DISABLE_TAGS
         { (uint8_t[]){0xc3, 0x42, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}, 10 },
         { (uint8_t[]){0xc3, 0x42, 0x00, 0x00, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}, 12 },
#endif
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0x3b, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}, 9 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0x3b, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}, 9 },
         { NULL, 0 },
      },
   },

   /* byte_string.edn */
   {
      .DecodeCBs = {SrlDec_Bytes, NULL},

      .description = "The byte string of length 3: 0x010203",
      .general_serializations = {
         { (uint8_t[]){0x43, 0x01, 0x02, 0x03}, 4 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
         { (uint8_t[]){0x5f, 0x41, 0x01, 0x42, 0x02, 0x03, 0xff}, 7 },
         { (uint8_t[]){0x5f, 0x58, 0x01, 0x01, 0x5a, 0x00, 0x00, 0x00, 0x02, 0x02, 0x03, 0xff}, 12 },
#endif
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0x43, 0x01, 0x02, 0x03}, 4 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0x43, 0x01, 0x02, 0x03}, 4 },
         { NULL, 0 },
      },
   },

   /* text_string.edn */
   {
      .DecodeCBs = {SrlDec_TextString, NULL},

      .description = "The text string 'hi there'",
      .general_serializations = {
         { (uint8_t[]){0x68, 0x68, 0x69, 0x20, 0x74, 0x68, 0x65, 0x72, 0x65}, 9 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
         { (uint8_t[]){0x7f, 0x68, 0x68, 0x69, 0x20, 0x74, 0x68, 0x65, 0x72, 0x65, 0xff}, 11 },
         { (uint8_t[]){0x7f, 0x64, 0x68, 0x69, 0x20, 0x74, 0x64, 0x68, 0x65, 0x72, 0x65, 0xff}, 12 },
         { (uint8_t[]){0x7f, 0x79, 0x00, 0x04, 0x68, 0x69, 0x20, 0x74, 0x7B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x68, 0x65, 0x72, 0x65, 0xff}, 22 },
#endif

         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0x68, 0x68, 0x69, 0x20, 0x74, 0x68, 0x65, 0x72, 0x65}, 9 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0x68, 0x68, 0x69, 0x20, 0x74, 0x68, 0x65, 0x72, 0x65}, 9 },
         { NULL, 0 },
      },
   },

   /* array.edn */
   {
      .DecodeCBs = {SrlDec_Array, NULL},

      .description = "The array [1, 2, 3]",
      .general_serializations = {
         { (uint8_t[]){0x83, 0x01, 0x02, 0x03}, 4 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
         { (uint8_t[]){0x9f, 0x01, 0x02, 0x03, 0xff}, 5 },
#endif
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0x83, 0x01, 0x02, 0x03}, 4 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0x83, 0x01, 0x02, 0x03}, 4 },
         { NULL, 0 },
      },
   },

   /* map.edn */
   {
      .DecodeCBs = {SrlDec_Map, NULL},

      .description = "Map with three items. Note that map order is never significant in th data model in CBOR",
      .general_serializations = {
         { (uint8_t[]){0xa3, 0x01, 0x61, 0x78, 0x02, 0x61, 0x79, 0x03, 0x61, 0x7a}, 10 },
         { (uint8_t[]){0xa3, 0x01, 0x61, 0x78, 0x03, 0x61, 0x7a, 0x02, 0x61, 0x79}, 10 },
         { (uint8_t[]){0xa3, 0x02, 0x61, 0x79, 0x03, 0x61, 0x7a, 0x01, 0x61, 0x78}, 10 },
         { (uint8_t[]){0xa3, 0x02, 0x61, 0x79, 0x01, 0x61, 0x78, 0x03, 0x61, 0x7a}, 10 },
         { (uint8_t[]){0xa3, 0x03, 0x61, 0x7a, 0x01, 0x61, 0x78, 0x02, 0x61, 0x79}, 10 },
         { (uint8_t[]){0xa3, 0x03, 0x61, 0x7a, 0x02, 0x61, 0x79, 0x01, 0x61, 0x78}, 10 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
         { (uint8_t[]){0xbf, 0x03, 0x61, 0x7a, 0x02, 0x61, 0x79, 0x01, 0x61, 0x78, 0xff}, 11 },
#endif
         { (uint8_t[]){0xa3, 0x1a, 0x00, 0x00, 0x00, 0x03, 0x61, 0x7a, 0x19, 0x00, 0x02, 0x61, 0x79, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x61, 0x78}, 24 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xa3, 0x01, 0x61, 0x78, 0x02, 0x61, 0x79, 0x03, 0x61, 0x7a}, 10 },
         { (uint8_t[]){0xa3, 0x01, 0x61, 0x78, 0x03, 0x61, 0x7a, 0x02, 0x61, 0x79}, 10 },
         { (uint8_t[]){0xa3, 0x02, 0x61, 0x79, 0x03, 0x61, 0x7a, 0x01, 0x61, 0x78}, 10 },
         { (uint8_t[]){0xa3, 0x02, 0x61, 0x79, 0x01, 0x61, 0x78, 0x03, 0x61, 0x7a}, 10 },
         { (uint8_t[]){0xa3, 0x03, 0x61, 0x7a, 0x01, 0x61, 0x78, 0x02, 0x61, 0x79}, 10 },
         { (uint8_t[]){0xa3, 0x03, 0x61, 0x7a, 0x02, 0x61, 0x79, 0x01, 0x61, 0x78}, 10 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xa3, 0x01, 0x61, 0x78, 0x02, 0x61, 0x79, 0x03, 0x61, 0x7a}, 10 },
         { NULL, 0 },
      },
   },

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   /* map_strings.edn */
   {
      .DecodeCBs = {SrlDec_MapSz,  NULL},

      .description = "Three item map with string keys. Note that map order is never significant in the data model in CBOR",
      .general_serializations = {
         { (uint8_t[]){0xa3, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x67, 0x68, 0x69, 0x03}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x64, 0x65, 0x66, 0x02}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x67, 0x68, 0x69, 0x03}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x61, 0x62, 0x63, 0x01}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x64, 0x65, 0x66, 0x02}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x61, 0x62, 0x63, 0x01}, 16 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_ARRAYS
         { (uint8_t[]){0xbf, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x67, 0x68, 0x69, 0x03, 0xff}, 17 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
         { (uint8_t[]){0xbf, 0x7f, 0x61, 0x61, 0x62, 0x62, 0x63, 0xff, 0x01, 0x7f, 0x62, 0x64, 0x65, 0x61, 0x66, 0xff, 0x02, 0x7f, 0x63, 0x67, 0x68, 0x69, 0xff, 0x03, 0xff}, 25 },
#endif
#endif
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xa3, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x67, 0x68, 0x69, 0x03}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x64, 0x65, 0x66, 0x02}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x67, 0x68, 0x69, 0x03}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x61, 0x62, 0x63, 0x01}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x64, 0x65, 0x66, 0x02}, 16 },
         { (uint8_t[]){0xa3, 0x63, 0x67, 0x68, 0x69, 0x03, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x61, 0x62, 0x63, 0x01}, 16 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xa3, 0x63, 0x61, 0x62, 0x63, 0x01, 0x63, 0x64, 0x65, 0x66, 0x02, 0x63, 0x67, 0x68, 0x69, 0x03}, 16 },
         { NULL, 0 },
      },
   },
#endif

#ifndef QCBOR_DISABLE_TAGS

   /* positive_bignum.edn */
   {
      .DecodeCBs = {SrlDec_PosBigNum, NULL},

       .description = "The integer 2^96 -1, which can only be represented by a big number",
       .general_serializations = {
           { (uint8_t[]){0xc2, 0x4c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 14 },
           { (uint8_t[]){0xc2, 0x4e, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 16 },
           { NULL, 0 }, // TODO add one with indefinite length string
       },
       .preferred_plus_serializations = {
           { (uint8_t[]){0xc2, 0x4c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 14 },
           { NULL, 0 },
       },
       .deterministic_serializations = {
           { (uint8_t[]){0xc2, 0x4c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 14 },
           { NULL, 0 },
       },
   },

   /* negative_bignum.edn */
   {
     .DecodeCBs = {SrlDec_NegBigNum, SrlDec_NegBigNum2, NULL},

     .description = "-18446744073709551617",
     .general_serializations = {
        { (uint8_t[]){0xc3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 11 },
        { (uint8_t[]){0xc3, 0x4c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 14 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
        { (uint8_t[]){0xc3, 0x5f, 0x45, 0x00, 0x00, 0x00, 0x00, 0x01, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff}, 18 },
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
        { NULL, 0 },
     },
     .preferred_plus_serializations = {
        { (uint8_t[]){0xc3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 11 },
        { NULL, 0 },
     },
     .deterministic_serializations = {
        { (uint8_t[]){0xc3, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 11 },
        { NULL, 0 },
     },
  },

   /* date-epoch-tag.edn */
   {
      .DecodeCBs = {SrlDec_EpochDate, NULL},

      .description = "An epoch date",
      .general_serializations = {
         { (uint8_t[]){0xc1, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 6 },
         { (uint8_t[]){0xd8, 0x01, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 7 },
         { (uint8_t[]){0xd9, 0x00, 0x01, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 8 },
         { (uint8_t[]){0xda, 0x00, 0x00, 0x00, 0x01, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 10 },
         { (uint8_t[]){0xdb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 14 },
         { (uint8_t[]){0xc1, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x69, 0xe4, 0xfb, 0xd3}, 10 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xc1, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 6 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xc1, 0x1a, 0x69, 0xe4, 0xfb, 0xd3}, 6 },
         { NULL, 0 },
      },
   },

   /* date-string-tag.edn */
   {
      .DecodeCBs = {SrlDec_StringDate, NULL},

      .description = "A date string",
      .general_serializations = {
         { (uint8_t[]){0xc0, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 22 },
         { (uint8_t[]){0xd8, 0x00, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 23 },
         { (uint8_t[]){0xd9, 0x00, 0x00, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 24 },
         { (uint8_t[]){0xda, 0x00, 0x00, 0x00, 0x00, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 26 },
         { (uint8_t[]){0xdb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 30 },
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
         { (uint8_t[]){0xc0, 0x7f, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a, 0xff}, 24 },
         { (uint8_t[]){0xc0, 0x7f, 0x62, 0x32, 0x30, 0x72, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a, 0xff}, 25 },
#endif /* ! QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS */
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xc0, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 22 },
             { NULL, 0 },
         },
      .deterministic_serializations = {
          { (uint8_t[]){0xc0, 0x74, 0x32, 0x30, 0x32, 0x36, 0x2d, 0x30, 0x34, 0x2d, 0x31, 0x39, 0x54, 0x30, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x31, 0x35, 0x5a}, 22 },
            { NULL, 0 },
      },
   },
#endif /* ! QCBOR_DISABLE_TAGS */

   /* true.edn */
   {
      .DecodeCBs = {SrlDec_True, NULL},

      .description = "The simple value true",
      .general_serializations = {
         { (uint8_t[]){0xf5}, 1 },
         { NULL, 0 }
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf5}, 1 },
         { NULL, 0 }
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf5}, 1 },
         { NULL, 0 }
      },
   },

   /* simple111.edn */
   {
      .DecodeCBs = {SrlDec_Simple111, NULL},

      .description = "The simple value 111",
      .general_serializations = {
         { (uint8_t[]){0xf8, 0x6f}, 2 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf8, 0x6f}, 2 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf8, 0x6f}, 2 },
         { NULL, 0 },
      },
   },

#ifndef QCBOR_DISABLE_PREFERRED_FLOAT

   /* float_double_subnormal.edn */
   {
      .DecodeCBs = {SrlDec_DoubleSubnormal, NULL},

      .description = "Double-precision negative subnormal float",
      .general_serializations = {
         { (uint8_t[]){0xfb, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, 9 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xfb, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, 9 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xfb, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, 9 },
         { NULL, 0 },
      },
   },

   /* float_double.edn */
   {
      .DecodeCBs = {SrlDec_Double, NULL},

      .description = "Double-precision normal float",
      .general_serializations = {
         { (uint8_t[]){0xfb, 0x7f, 0xef, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xfb, 0x7f, 0xef, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xfb, 0x7f, 0xef, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9 },
         { NULL, 0 },
      },
   },

   /* float_half_subnormal.edn */
   {
      .DecodeCBs = {SrlDec_HalfSubnormal, NULL},

      .description = "Half-precision subnormal float",
      .general_serializations = {
         { (uint8_t[]){0xfb, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { (uint8_t[]){0xfa, 0x38, 0x00, 0x00, 0x00}, 5 },
         { (uint8_t[]){0xf9, 0x02, 0x00}, 3 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf9, 0x02, 0x00}, 3 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf9, 0x02, 0x00}, 3 },
         { NULL, 0 },
      },
   },

   /* float_half.edn */
   {
      .DecodeCBs = {SrlDec_Half, NULL},

      .description = "half-precision normal float",
      .general_serializations = {
         { (uint8_t[]){0xfb, 0x40, 0xef, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { (uint8_t[]){0xfa, 0x47, 0x7f, 0xe0, 0x00}, 5 },
         { (uint8_t[]){0xf9, 0x7b, 0xff}, 3 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf9, 0x7b, 0xff}, 3 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf9, 0x7b, 0xff}, 3 },
         { NULL, 0 },
      },
   },

   /* float_nan_payload.edn */
   {
      .DecodeCBs = {SrlDec_NaNPayload, NULL},

      .description = " Floating-point NaN with payload/significand 0x1ff",
      .general_serializations = {
         { (uint8_t[]){0xf9, 0x7d, 0xff}, 3 },
         { (uint8_t[]){0xfa, 0x7f, 0xbf, 0xe0, 0x00}, 5 },
         { (uint8_t[]){0xfb, 0x7f, 0xf7, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { NULL, 0 },
      },
   },

   /* float_neg_infinity.edn */
   {
      .DecodeCBs = {SrlDec_NegInfinity, NULL},

      .description = "Negative Infinity",
      .general_serializations = {
         { (uint8_t[]){0xf9, 0xfc, 0x00}, 3 },
         { (uint8_t[]){0xfa, 0xff, 0x80, 0x00, 0x00}, 5 },
         { (uint8_t[]){0xfb, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf9, 0xfc, 0x00}, 3 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf9, 0xfc, 0x00}, 3 },
         { NULL, 0 },
      },
   },

   /* float_quiet_nan.edn */
   {
      .DecodeCBs = {SrlDec_QuietNaN, NULL},

      .description = "Floating-point quiet NaN",
      .general_serializations = {
         { (uint8_t[]){0xf9, 0x7e, 0x00}, 3 },
         { (uint8_t[]){0xfa, 0x7f, 0xc0, 0x00, 0x00}, 5 },
         { (uint8_t[]){0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf9, 0x7e, 0x00}, 3 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf9, 0x7e, 0x00}, 3 },
         { NULL, 0 },
      },
   },

   /* float_single_subnormal.edn */
   {
      .DecodeCBs = {SrlDec_SingleSubnormal, NULL},

      .description = "Single-precision subnormal float",
      .general_serializations = {
         { (uint8_t[]){0xfb, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { (uint8_t[]){0xfa, 0x00, 0x40, 0x00, 0x00}, 5 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xfa, 0x00, 0x40, 0x00, 0x00}, 5 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xfa, 0x00, 0x40, 0x00, 0x00}, 5 },
         { NULL, 0 },
      },
   },

   /* float_single.edn */
   {
      .DecodeCBs = {SrlDec_Single, NULL},

      .description = "Single-precision normal float",
      .general_serializations = {
         { (uint8_t[]){0xfb, 0xc1, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { (uint8_t[]){0xfa, 0xcb, 0x80, 0x00, 0x00}, 5 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xfa, 0xcb, 0x80, 0x00, 0x00}, 5 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xfa, 0xcb, 0x80, 0x00, 0x00}, 5 },
         { NULL, 0 },
      },
   },

   /* float_zero.edn */
   {
      .DecodeCBs = {SrlDec_FloatZero, NULL},

      .description = "Floating-point positive zero",
      .general_serializations = {
         { (uint8_t[]){0xf9, 0x00, 0x00}, 3 },
         { (uint8_t[]){0xfa, 0x00, 0x00, 0x00, 0x00}, 5 },
         { (uint8_t[]){0xfb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 9 },
         { NULL, 0 },
      },
      .preferred_plus_serializations = {
         { (uint8_t[]){0xf9, 0x00, 0x00}, 3 },
         { NULL, 0 },
      },
      .deterministic_serializations = {
         { (uint8_t[]){0xf9, 0x00, 0x00}, 3 },
         { NULL, 0 },
      },
   },
#endif /* ! QCBOR_DISABLE_PREFERRED_FLOAT */

   /* End Marker */
   {
      .description = NULL,
   }
};



static int32_t
DecodeLooper(UsefulBufC *pTested, UsefulBufC *pAllowed, SrlDecodeCB *pfDecodeCallback, QCBORDecodeMode nMode)
{
   int                 nCallBackResult;
   QCBORError          uErr;
   QCBORDecodeContext  DCtx;
   int                 nTestInputIndex, nAllowedIndex;

   /* Loop over all the CBOR encoded test inputs */
   for(nTestInputIndex = 0; nTestInputIndex < 10; nTestInputIndex++) {
      UsefulBufC Ex = pTested[nTestInputIndex];
      if(Ex.len == 0) {
         return 0;
      }

      uErr = QCBOR_SUCCESS;
      /* Now determine if it is allowed or not */
      if(pAllowed != NULL) {
         for(nAllowedIndex = 0; nAllowedIndex < 10; nAllowedIndex++) {
            UsefulBufC Allowed = pAllowed[nAllowedIndex];
            if(Allowed.len == 0) {
               uErr = QCBOR_ERR_NOT_ALLOWED;
               break;
            }
            if(!UsefulBuf_Compare(Allowed, Ex)) {
               break;
            }
         }
      }

      QCBORDecode_Init(&DCtx, Ex, nMode);
#ifndef QCBOR_DISABLE_TAGS
      QCBORDecode_InstallTagDecoders(&DCtx, QCBORDecode_TagDecoderTablev1, NULL);
#endif
#ifndef QCBOR_DISABLE_INDEFINITE_LENGTH_STRINGS
      MakeUsefulBufOnStack(MemPool, 200);
      QCBORDecode_SetMemPool(&DCtx, MemPool, false);
#endif
      nCallBackResult = (*pfDecodeCallback)(&DCtx, uErr);
      if(nCallBackResult != 0) {
         return nCallBackResult;
      }
   }

   return 0;
}

int32_t
SerializationExampleDecode(void)
{
   size_t        nExampleIndex;
   size_t        nCallbackIndex;
   int           err;
   SrlDecodeCB  *pfDecodeCallback;

   /* Loop over all the examples */
   for(nExampleIndex = 0; ; nExampleIndex++) {
      struct SrlDecExample Exmpl = SrlDecExamples[nExampleIndex];
      if(Exmpl.description == NULL) {
         break;
      }

      if(nExampleIndex == 10) {
         err = 1;
      }

      /* Loop over all test call backs */
      for(nCallbackIndex = 0; ; nCallbackIndex++) {
         pfDecodeCallback = Exmpl.DecodeCBs[nCallbackIndex];
         if(pfDecodeCallback == NULL) {
            break;
         }

         /* Operate on each of the modes */
         /* General Serialization -- There's no checking mode here, but NaN payloads do have
          * to be allowed (QCBOR doesn't allow NaN payloads unless explicitly allowed) */
         err = DecodeLooper(Exmpl.general_serializations, NULL, pfDecodeCallback, QCBOR_DECODE_MODE_ALLOW_NAN_PAYLOADS);
         if(err) {
            return MakeTestResultCode((uint32_t)nExampleIndex, (uint32_t)nCallbackIndex, (QCBORError)err);
         }

#ifndef QCBOR_DISABLE_DECODE_CONFORMANCE
         /* Preferred-plus -- put it checking mode; run with general inputs; expect success or failure depending on whether preferred*/
         err = DecodeLooper(Exmpl.general_serializations, Exmpl.preferred_plus_serializations, pfDecodeCallback, QCBOR_DECODE_MODE_PREFERRED_PLUS);
         if(err) {
            return MakeTestResultCode((uint32_t)nExampleIndex, (uint32_t)nCallbackIndex, (QCBORError)err);
         }
         /* Deterministic  -- put it checking mode; run with general inputs; expect success or failure depending on whether deterministic */
         err = DecodeLooper(Exmpl.general_serializations, Exmpl.deterministic_serializations, pfDecodeCallback, QCBOR_DECODE_MODE_DETERMINISTIC);
         if(err) {
            return MakeTestResultCode((uint32_t)nExampleIndex, (uint32_t)nCallbackIndex, (QCBORError)err);
         }
#endif /* ! QCBOR_DISABLE_DECODE_CONFORMANCE */

      }
   }

   return 0;
}

#ifndef QCBOR_DISABLE_TAGS

/* 2(h'0102'), 258 */
static const uint8_t spConvPosBig[] = {0xc2, 0x42, 0x01, 0x02};
/* 3(h'0101'), -258 */
static const uint8_t spConvNegBig[] = {0xc3, 0x42, 0x01, 0x01};
/* {1: 2(h'0102'), 2: 3(h'0101')} */
static const uint8_t spConvMap[] = {
   0xa2, 0x01, 0xc2, 0x42, 0x01, 0x02, 0x02, 0xc3, 0x42, 0x01, 0x01};
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
/* {"a": 3(h'0101')} */
static const uint8_t spConvMapSZ[] = {0xa1, 0x61, 0x61, 0xc3, 0x42, 0x01, 0x01};
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
/* 24(h'01'), a tag number that isn't a number */
static const uint8_t spConvOtherTag[] = {0xd8, 0x18, 0x41, 0x01};
/* 55(2(h'0102')), an extra tag number outside the big number */
static const uint8_t spConvExtraTag[] = {0xd8, 0x37, 0xc2, 0x42, 0x01, 0x02};
/* {1: 55(2(h'0102'))} */
static const uint8_t spConvMapExtraTag[] = {0xa1, 0x01, 0xd8, 0x37, 0xc2, 0x42, 0x01, 0x02};
#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
/* 4([1, 25]), 250 */
static const uint8_t spConvDecFrac[] = {0xc4, 0x82, 0x01, 0x18, 0x19};
/* 5([2, 3]), 12 */
static const uint8_t spConvBigFloat[] = {0xc5, 0x82, 0x02, 0x03};
/* 4([0, 2(h'0102')]), 258 */
static const uint8_t spConvDecFracBigMant[] = {0xc4, 0x82, 0x00, 0xc2, 0x42, 0x01, 0x02};
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */


/*
 * The ConvertAll() functions decode big numbers, decimal fractions and
 * big floats without their tag content decoders installed, which is
 * the default in QCBOR v2.
 */
int32_t ConvertAllNoDecoderTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORError         uErr;
   QCBORError         uErr2;
   int64_t            nValue;
   uint64_t           uValue;
   uint64_t           uTagNumber;

   const enum QCBORDecodeNumberConvert uAll =
      QCBOR_CONVERT_TYPE_XINT64 | QCBOR_CONVERT_TYPE_FLOAT | QCBOR_CONVERT_TYPE_BIG_NUM |
      QCBOR_CONVERT_TYPE_DECIMAL_FRACTION | QCBOR_CONVERT_TYPE_BIGFLOAT;

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvPosBig), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != 258) {
      return MakeTestResultCode(1, 1, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvNegBig), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != -258) {
      return MakeTestResultCode(1, 2, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvPosBig), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetUInt64ConvertAll(&DCtx, uAll, &uValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || uValue != 258) {
      return MakeTestResultCode(1, 3, uErr);
   }

#if !defined(USEFULBUF_DISABLE_ALL_FLOAT) && !defined(QCBOR_DISABLE_FLOAT_HW_USE)
   double dValue;
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvNegBig), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetDoubleConvertAll(&DCtx, uAll, &dValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || dValue != -258.0) {
      return MakeTestResultCode(1, 4, uErr);
   }
#endif /* ! USEFULBUF_DISABLE_ALL_FLOAT && ! QCBOR_DISABLE_FLOAT_HW_USE */

   /* Map variants */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvMap), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetInt64ConvertAllInMapN(&DCtx, 1, uAll, &nValue);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS || nValue != 258) {
      return MakeTestResultCode(1, 5, QCBORDecode_GetError(&DCtx));
   }
   QCBORDecode_GetInt64ConvertAllInMapN(&DCtx, 2, uAll, &nValue);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS || nValue != -258) {
      return MakeTestResultCode(1, 6, QCBORDecode_GetError(&DCtx));
   }
   QCBORDecode_GetUInt64ConvertAllInMapN(&DCtx, 1, uAll, &uValue);
   if(QCBORDecode_GetError(&DCtx) != QCBOR_SUCCESS || uValue != 258) {
      return MakeTestResultCode(1, 7, QCBORDecode_GetError(&DCtx));
   }
   QCBORDecode_ExitMap(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS) {
      return MakeTestResultCode(1, 8, uErr);
   }

#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvMapSZ), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterMap(&DCtx, NULL);
   QCBORDecode_GetInt64ConvertAllInMapSZ(&DCtx, "a", uAll, &nValue);
   QCBORDecode_ExitMap(&DCtx);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != -258) {
      return MakeTestResultCode(1, 20, uErr);
   }
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */

   /* Big numbers still aren't converted unless requested */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvPosBig), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, QCBOR_CONVERT_TYPE_XINT64, &nValue);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_UNEXPECTED_TYPE) {
      return MakeTestResultCode(1, 9, uErr);
   }

   /* Other tag numbers are an error */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvOtherTag), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_UNEXPECTED_TAG_NUMBER) {
      return MakeTestResultCode(1, 10, uErr);
   }

   /* A tag number before the big number that the caller hasn't
    * consumed is an error. ConvertAll() takes 55 as the next tag
    * number, so 2 is left unprocessed. */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvExtraTag), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_UNPROCESSED_TAG_NUMBER) {
      return MakeTestResultCode(1, 11, uErr);
   }

   /* ...but works once the caller consumes it */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvExtraTag), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || uTagNumber != 55 || nValue != 258) {
      return MakeTestResultCode(1, 12, uErr);
   }

   /* The same in v1 tag mode without the decoders installed */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvPosBig), QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != 258) {
      return MakeTestResultCode(1, 17, uErr);
   }
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvExtraTag), QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || uTagNumber != 55 || nValue != 258) {
      return MakeTestResultCode(1, 18, uErr);
   }

   /* The caller consuming a tag number before a big number in a map */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvMapExtraTag), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_EnterMap(&DCtx, NULL);
   uErr = QCBORDecode_GetNextTagNumberInMapN(&DCtx, 1, &uTagNumber);
   QCBORDecode_GetInt64ConvertAllInMapN(&DCtx, 1, uAll, &nValue);
   QCBORDecode_ExitMap(&DCtx);
   uErr2 = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || uErr2 != QCBOR_SUCCESS || uTagNumber != 55 || nValue != 258) {
      return MakeTestResultCode(1, 19, uErr2);
   }

#ifndef QCBOR_DISABLE_DECODE_CONFORMANCE
   /* 258 fits in major type 0, so it isn't preferred-plus as a big number */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvPosBig), QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_NOT_PREFERRED_BIGNUM) {
      return MakeTestResultCode(1, 13, uErr);
   }
#endif /* ! QCBOR_DISABLE_DECODE_CONFORMANCE */

#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvDecFrac), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != 250) {
      return MakeTestResultCode(1, 14, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvBigFloat), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != 12) {
      return MakeTestResultCode(1, 15, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spConvDecFracBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetInt64ConvertAll(&DCtx, uAll, &nValue);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || nValue != 258) {
      return MakeTestResultCode(1, 16, uErr);
   }
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */

   return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS */


#if !defined(QCBOR_DISABLE_TAGS) && !defined(QCBOR_DISABLE_EXP_AND_MANTISSA)

/* 4([-2, 2(h'010203040506070809')]) */
static const uint8_t spDecFracPosBigMant[] = {
   0xc4, 0x82, 0x21, 0xc2, 0x49, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};

/* 4([-2, 3(h'010203040506070809')]) */
static const uint8_t spDecFracNegBigMant[] = {
   0xc4, 0x82, 0x21, 0xc3, 0x49, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};

/* 5([-2, 2(h'010203040506070809')]) */
static const uint8_t spBigFloatPosBigMant[] = {
   0xc5, 0x82, 0x21, 0xc2, 0x49, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};

/* 4([-2, 2(h'05')]), a mantissa that isn't preferred-plus */
static const uint8_t spDecFracSmallBigMant[] = {
   0xc4, 0x82, 0x21, 0xc2, 0x41, 0x05};

/* 4([-2, 55(2(h'010203040506070809'))]), a tag number on the mantissa
 * that isn't for a big number */
static const uint8_t spDecFracExtraTagMant[] = {
   0xc4, 0x82, 0x21, 0xd8, 0x37, 0xc2, 0x49, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};

/* 55(4([-2, 2(h'010203040506070809')])), a tag number before the decimal fraction */
static const uint8_t spOuterTagDecFracBigMant[] = {
   0xd8, 0x37, 0xc4, 0x82, 0x21, 0xc2, 0x49, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};

/* 55(4([-2, 25])) */
static const uint8_t spOuterTagDecFrac[] = {0xd8, 0x37, 0xc4, 0x82, 0x21, 0x18, 0x19};

static const uint8_t spBigMantMag[]      = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};
static const uint8_t spBigMantMagPlus1[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a};

/* Only the decimal fraction decoder, not QCBORDecode_BigNumTagCB() */
static const struct QCBORTagDecoderEntry spExpMantissaOnlyDecoders[] = {
   {CBOR_TAG_DECIMAL_FRACTION, QCBORDecode_ExpMantissaTagCB},
   {CBOR_TAG_INVALID64,        NULL}
};


/*
 * Big number mantissas decode without QCBORDecode_BigNumTagCB()
 * installed, which is the default in QCBOR v2.
 */
int32_t BigMantissaNoDecoderTest(void)
{
   QCBORDecodeContext DCtx;
   QCBORItem          Item;
   QCBORError         uErr;
   UsefulBufC         Mantissa;
   bool               bIsNegative;
   int64_t            nExponent;
   uint64_t           uTagNumber;
   UsefulBuf_MAKE_STACK_UB(MantissaBuf, 20);

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracPosBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || bIsNegative || nExponent != -2 ||
      UsefulBuf_Compare(Mantissa, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMag))) {
      return MakeTestResultCode(1, 1, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracNegBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || !bIsNegative || nExponent != -2 ||
      UsefulBuf_Compare(Mantissa, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMagPlus1))) {
      return MakeTestResultCode(1, 2, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracNegBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetTDecimalFractionBigMantissaRaw(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || !bIsNegative || nExponent != -2 ||
      UsefulBuf_Compare(Mantissa, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMag))) {
      return MakeTestResultCode(1, 3, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigFloatPosBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetTBigFloatBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || bIsNegative || nExponent != -2 ||
      UsefulBuf_Compare(Mantissa, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMag))) {
      return MakeTestResultCode(1, 4, uErr);
   }

   /* A small big number mantissa is accepted without conformance checking */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracSmallBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || bIsNegative ||
      UsefulBuf_Compare(Mantissa, UsefulBuf_FROM_SZ_LITERAL("\x05"))) {
      return MakeTestResultCode(1, 5, uErr);
   }

#ifndef QCBOR_DISABLE_DECODE_CONFORMANCE
   /* ...and rejected with it */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracSmallBigMant), QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS);
   QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_NOT_PREFERRED_BIGNUM) {
      return MakeTestResultCode(1, 6, uErr);
   }
#endif /* ! QCBOR_DISABLE_DECODE_CONFORMANCE */

   /* Only a big number can be a tagged mantissa */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracExtraTagMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_GetError(&DCtx);
   if(uErr != QCBOR_ERR_BAD_EXP_AND_MANTISSA) {
      return MakeTestResultCode(1, 7, uErr);
   }

   /* QCBORDecode_GetNext() with only the decimal fraction decoder installed */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spDecFracPosBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, spExpMantissaOnlyDecoders, NULL);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_SUCCESS ||
      Item.uDataType != QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM ||
      Item.val.expAndMantissa.nExponent != -2 ||
      UsefulBuf_Compare(Item.val.expAndMantissa.Mantissa.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMag))) {
      return MakeTestResultCode(1, 8, uErr);
   }
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS) {
      return MakeTestResultCode(1, 9, uErr);
   }

   /* The caller consumes a tag number before the decimal fraction */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spOuterTagDecFracBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   QCBORDecode_GetTDecimalFractionBigMantissa(&DCtx, QCBOR_TAG_REQUIREMENT_TAG, MantissaBuf, &Mantissa, &bIsNegative, &nExponent);
   uErr = QCBORDecode_Finish(&DCtx);
   if(uErr != QCBOR_SUCCESS || uTagNumber != 55 || bIsNegative ||
      UsefulBuf_Compare(Mantissa, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMag))) {
      return MakeTestResultCode(1, 10, uErr);
   }

   /* Getting the mantissa's tag number in the decimal fraction decoder
    * must not disturb the check that the caller consumed the tag
    * numbers before the decimal fraction. */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spOuterTagDecFrac), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, spExpMantissaOnlyDecoders, NULL);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_SUCCESS || uTagNumber != 55 ||
      Item.uDataType != QCBOR_TYPE_DECIMAL_FRACTION ||
      Item.val.expAndMantissa.Mantissa.nInt != 25) {
      return MakeTestResultCode(1, 11, uErr);
   }

   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spOuterTagDecFracBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, spExpMantissaOnlyDecoders, NULL);
   QCBORDecode_VGetNextTagNumber(&DCtx, &uTagNumber);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_SUCCESS || uTagNumber != 55 ||
      Item.uDataType != QCBOR_TYPE_DECIMAL_FRACTION_POS_BIGNUM ||
      UsefulBuf_Compare(Item.val.expAndMantissa.Mantissa.bigNum, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spBigMantMag))) {
      return MakeTestResultCode(1, 12, uErr);
   }

   /* The outer tag number is still an error if not consumed */
   QCBORDecode_Init(&DCtx, UsefulBuf_FROM_BYTE_ARRAY_LITERAL(spOuterTagDecFracBigMant), QCBOR_DECODE_MODE_NORMAL);
   QCBORDecode_InstallTagDecoders(&DCtx, spExpMantissaOnlyDecoders, NULL);
   uErr = QCBORDecode_GetNext(&DCtx, &Item);
   if(uErr != QCBOR_ERR_UNPROCESSED_TAG_NUMBER) {
      return MakeTestResultCode(1, 13, uErr);
   }

   return 0;
}

#endif /* ! QCBOR_DISABLE_TAGS && ! QCBOR_DISABLE_EXP_AND_MANTISSA */
