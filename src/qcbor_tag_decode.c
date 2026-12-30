/* ==========================================================================
 * qcbor_tag_decode.c -- Tag content decoders
 *
 * Copyright (c) 2025-2026, Laurence Lundblade. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in README.md
 *
 * Forked from qcbode_decode.c on 9/5/24
 * ========================================================================== */

#include "qcbor/qcbor_tag_decode.h"
#include "qcbor/qcbor_spiffy_decode.h" /* For MapSearch & GetItemInMapNoCheck */
#include "decode_nesting.h"

#ifndef QCBOR_DISABLE_TAGS

/* ========================================================================= *
 *    Core/base Tag Number Decoding                                          *
 * ========================================================================= */

/**
 * @brief Get the next tag number per the tag number cursor.
 *
 * @param[in] pMe      The decode context
 * @param[in] pItem    The data item.
 * @param[in] uOffset  Offset in the input stream.
 * @param[out] puTagNumber  The returned tag number.
 *
 * A data item may have many tag numbers associated. This tracks
 * which one is next and returns it.
 */
static void
QCBORDecode_Private_TagNumberCursor(QCBORDecodeContext *pMe,
                                    const QCBORItem    *pItem,
                                    const size_t        uOffset,
                                    uint64_t           *puTagNumber)
{
   if(uOffset == pMe->uTagNumberCheckOffset) {
      if(pMe->uTagNumberIndex != QCBOR_ALL_TAGS_PROCESSED) {
         pMe->uTagNumberIndex++;
      }
   } else {
      pMe->uTagNumberIndex = 0;
   }

   /* QCBORDecode_GetNthTagNumber() on QCBOR_ALL_TAGS_PROCESSED
    * returns CBOR_TAG_INVALID64 */
   *puTagNumber = QCBORDecode_NthTagNumber(pMe,  pItem, pMe->uTagNumberIndex);
   if(*puTagNumber == CBOR_TAG_INVALID64 ||
      QCBORDecode_NthTagNumber(pMe, pItem, pMe->uTagNumberIndex + 1) == CBOR_TAG_INVALID64) {
      pMe->uTagNumberIndex = QCBOR_ALL_TAGS_PROCESSED;
   }
   pMe->uTagNumberCheckOffset = uOffset;
}



/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_GetNextTagNumber(QCBORDecodeContext *pMe, uint64_t *puTagNumber)
{
   QCBORItem   Item;
   size_t      uOffset;
   QCBORError  uErr;

   const QCBORDecodeNesting SaveNesting = pMe->nesting;
   const UsefulInputBuf     Save        = pMe->InBuf;

   uOffset = UsefulInputBuf_Tell(&(pMe->InBuf));
   uErr = QCBORDecode_Private_GetNextTagContent(pMe, &Item);
   if(uErr != QCBOR_SUCCESS) {
      return uErr;
   }
   QCBORDecode_Private_TagNumberCursor(pMe, &Item, uOffset, puTagNumber);

   pMe->nesting = SaveNesting;
   pMe->InBuf   = Save;

   return QCBOR_SUCCESS;
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_VGetNextTagNumber(QCBORDecodeContext *pMe, uint64_t *puTagNumber)
{
   pMe->uLastError = (uint8_t)QCBORDecode_GetNextTagNumber(pMe, puTagNumber);
}


/* Public function, see qcbor_tag_decode.h */
QCBORError
QCBORDecode_GetNextTagNumberInMapN(QCBORDecodeContext *pMe,
                                   const int64_t       nLabel,
                                   uint64_t           *puTagNumber)
{
   MapSearchInfo  Info;
   QCBORItem      OneItemSearch[2];
   QCBORError     uReturn;

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return pMe->uLastError;
   }

   OneItemSearch[0].uLabelType  = QCBOR_TYPE_INT64;
   OneItemSearch[0].label.int64 = nLabel;
   OneItemSearch[0].uDataType   = QCBOR_TYPE_ANY;
   OneItemSearch[1].uLabelType  = QCBOR_TYPE_NONE; // Indicates end of array

   uReturn = QCBORDecode_Private_MapSearch(pMe, OneItemSearch, &Info, NULL);
   QCBORDecode_Private_TagNumberCursor(pMe, &OneItemSearch[0],  Info.uStartOffset, puTagNumber);

   return uReturn;
}


/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_GetNextTagNumberInMapSZ(QCBORDecodeContext *pMe,
                                    const char         *szLabel,
                                    uint64_t           *puTagNumber)
{
#ifndef QCBOR_DISABLE_NON_INTEGER_LABELS
   MapSearchInfo  Info;
   QCBORItem      OneItemSearch[2];
   QCBORError     uReturn;

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return pMe->uLastError;
   }

   OneItemSearch[0].uLabelType   = QCBOR_TYPE_TEXT_STRING;
   OneItemSearch[0].label.string = UsefulBuf_FromSZ(szLabel);
   OneItemSearch[0].uDataType    = QCBOR_TYPE_ANY;
   OneItemSearch[1].uLabelType   = QCBOR_TYPE_NONE; // Indicates end of array

   uReturn = QCBORDecode_Private_MapSearch(pMe, OneItemSearch, &Info, NULL);
   QCBORDecode_Private_TagNumberCursor(pMe, &OneItemSearch[0], Info.uStartOffset, puTagNumber);

   return uReturn;
#else /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
   (void)pMe;
   (void)szLabel;
   (void)puTagNumber;
   return QCBOR_ERR_LABEL_NOT_FOUND;
#endif /* ! QCBOR_DISABLE_NON_INTEGER_LABELS */
}


/* Public function; see qcbor_tag_decode.h */
uint64_t
QCBORDecode_NthTagNumber(const QCBORDecodeContext *pMe,
                         const QCBORItem          *pItem,
                         const size_t              uIndex)
{
   if(pItem->uDataType == QCBOR_TYPE_NONE) {
      return CBOR_TAG_INVALID64;
   }
   if(uIndex >= QCBOR_MAX_TAGS_PER_ITEM) {
      return CBOR_TAG_INVALID64;
   }

   return QCBORDecode_Private_UnMapTagNumber(pMe, pItem->auTagNumbers[uIndex]);
}


/* Public function; see qcbor_tag_decode.h */
uint64_t
QCBORDecode_NthTagNumberOfLast(QCBORDecodeContext *pMe, const size_t uIndex)
{
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return CBOR_TAG_INVALID64;
   }
   if(uIndex >= QCBOR_MAX_TAGS_PER_ITEM) {
      return CBOR_TAG_INVALID64;
   }

   return QCBORDecode_Private_UnMapTagNumber(pMe, pMe->auLastTagNumbers[uIndex]);
}


static uint64_t
QCBORDecode_Private_GetNthTagNumberReverse(const QCBORDecodeContext *pMe,
                                           const uint16_t            puTagNumbers[],
                                           const size_t              uIndex)
{
   size_t uArrayIndex;

   /* Find number of tag numbers */
   for(uArrayIndex = QCBOR_MAX_TAGS_PER_ITEM-1; uArrayIndex > 0; uArrayIndex--) {
      if(puTagNumbers[uArrayIndex] != CBOR_TAG_INVALID16) {
         break;
      }
   }
   if(uIndex > uArrayIndex) {
      return CBOR_TAG_INVALID64;
   }

   return QCBORDecode_Private_UnMapTagNumber(pMe, puTagNumbers[uArrayIndex - uIndex]);
}


/* Public function; see qcbor_tag_decode.h */
uint64_t
QCBORDecode_GetNthTag(QCBORDecodeContext *pMe,
                      const QCBORItem    *pItem,
                      const uint32_t      uIndex)
{
   if(pItem->uDataType == QCBOR_TYPE_NONE) {
      return CBOR_TAG_INVALID64;
   }

   return QCBORDecode_Private_GetNthTagNumberReverse(pMe,
                                                     pItem->auTagNumbers,
                                                     uIndex);
}


/* Public function; see qcbor_tag_decode.h */
uint64_t
QCBORDecode_GetNthTagOfLast(const QCBORDecodeContext *pMe, uint32_t uIndex)
{
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return CBOR_TAG_INVALID64;
   }
   if(uIndex >= QCBOR_MAX_TAGS_PER_ITEM) {
      return CBOR_TAG_INVALID64;
   }

   return QCBORDecode_Private_GetNthTagNumberReverse(pMe,
                                                     pMe->auLastTagNumbers,
                                                     uIndex);
}

#endif /* ! QCBOR_DISABLE_TAGS */



/* ========================================================================= *
 *    Support for Spiffy Decode of standard tags                             *
 * ========================================================================= */


#ifndef QCBOR_DISABLE_TAGS

/* Return 1 if type is in uQCBORTypes, 0 if not */
static int
QCBORDecode_Private_CheckItemType(const QCBORItem  *pItem,
                                  const uint8_t    *uQCBORTypes)
{
   const uint8_t  *pTypeNum;

   for(pTypeNum = uQCBORTypes; *pTypeNum != QCBOR_TYPE_NONE; pTypeNum++) {
      if(pItem->uDataType == *pTypeNum) {
         return 1;
      }
   }

   return 0;
}


/* Return 1 if inner tag number is in uTagNumbers */
static int
QCBORDecode_Private_CheckItemTagNumbers(uint64_t        uInnerTag,
                                        const uint64_t *uTagNumbers)
{
   const uint64_t *pTN;

   for(pTN = uTagNumbers; *pTN != CBOR_TAG_INVALID64; pTN++) {
      if(uInnerTag == *pTN) {
         return 1;
         break;
      }
   }

   return 0;
}


/* When extra tag numbers are not allowed, this checks that there are
 * not any. Only used in QCBOR v1 mode. */
static QCBORError
QCBORDecode_Private_CheckForExtraTagNumbers(QCBORDecodeContext *pMe,
                                            const QCBORItem    *pItem,
                                            const uint64_t     *uTagNumbers)
{
   const uint64_t  *pTNum;
   uint64_t         uTagNum;
   uint8_t          n;

   /* Look for one tag number that is not of interest. If present,
    * error out.
    */
   for(n = 0; ; n++) {
      uTagNum = QCBORDecode_NthTagNumber(pMe, pItem, n);
      if(uTagNum == CBOR_TAG_INVALID64) {
         break;
      }
      for(pTNum = uTagNumbers; *pTNum != CBOR_TAG_INVALID64; pTNum++) {
         if(uTagNum == *pTNum) {
            break;
         }
      }
      if(*pTNum == CBOR_TAG_INVALID64) {
         return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
      }
   }

   return QCBOR_SUCCESS;
}


/* Check the tag numbers for tag content that an installed decoder has
 * already decoded. Its own tag number is gone from pItem, so this is
 * about the tag numbers that are left. */
static QCBORError
QCBORDecode_Private_CheckDecodedTag(QCBORDecodeContext          *pMe,
                                    const QCBORItem             *pItem,
                                    const size_t                 uOffset,
                                    const uint64_t              *uTagNumbers,
                                    const enum QCBORDecodeTagReq uTagReqArg)
{
   const enum QCBORDecodeTagReq uTagReq =
      (enum QCBORDecodeTagReq)((int)uTagReqArg & ~QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS);

   if(uTagReq == QCBOR_TAG_REQUIREMENT_NOT_A_TAG) {
      /* If the requirement is to be not a tag (borrowed), then it
       * couldn't have been decoded by an installed decoder */
      return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
   }

   if(pMe->uDecodeMode & QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS) {
      /* QCBOR v1 mode */
      if(!(uTagReqArg & QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS)) {
         return QCBORDecode_Private_CheckForExtraTagNumbers(pMe, pItem, uTagNumbers);
      }
   } else {
      /* In v2 all tag numbers must be processed. */
      if(pItem->auTagNumbers[0] != CBOR_TAG_INVALID16 &&
         (uOffset != pMe->uTagNumberCheckOffset ||
          pMe->uTagNumberIndex != QCBOR_ALL_TAGS_PROCESSED)) {
         return QCBOR_ERR_UNPROCESSED_TAG_NUMBER;
      }
   }

   return QCBOR_SUCCESS;
}


/* QCBOR v2 version of QCBORDecode_Private_CheckUndecodedTag().
 *
 * Every tag number must be processed, so there must be no more than one
 * that the caller hasn't consumed, and it must be of interest. */
static QCBORError
QCBORDecode_Private_CheckUndecodedTagV2(QCBORDecodeContext          *pMe,
                                        const QCBORItem             *pItem,
                                        const size_t                 uOffset,
                                        const uint64_t              *uTagNumbers,
                                        const enum QCBORDecodeTagReq uTagReq,
                                        uint64_t                    *puTagNumber)
{
   uint64_t uTagNumber;

   /* Get the next tag number that the caller hasn't consumed */
   QCBORDecode_Private_TagNumberCursor(pMe, pItem, uOffset, &uTagNumber);

   if(uTagNumber == CBOR_TAG_INVALID64) {
      if(uTagReq == QCBOR_TAG_REQUIREMENT_TAG) {
         return QCBOR_ERR_MISSING_TAG_NUMBER;
      }
      /* Not explicitly tagged, but it could be borrowed tag content so
       * return the first in the list of tags of interest as that is
       * the what the tag number is for borrowed content. Usually there
       * is only one tag number in the list.*/
      *puTagNumber = uTagNumbers[0];
      return QCBOR_SUCCESS;
   }

   if(!QCBORDecode_Private_CheckItemTagNumbers(uTagNumber, uTagNumbers)) {
      /* A tag number that is not of interest is always an error */
      return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
   }

   if(uTagReq == QCBOR_TAG_REQUIREMENT_NOT_A_TAG) {
      /* There was a tag number of interest, so this is an error */
      return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
   }

   /* Now it is know that this is THE tag number. */
   *puTagNumber = uTagNumber;

   if(pMe->uTagNumberIndex != QCBOR_ALL_TAGS_PROCESSED) {
      /* Right tag number, but there are more tag numbers between this one
       * and the content and that's not OK */
      return QCBOR_ERR_UNPROCESSED_TAG_NUMBER;
   }

   return QCBOR_SUCCESS;
}


/* QCBOR v1 version of QCBORDecode_Private_CheckUndecodedTag().
 *
 * The caller doesn't consume tag numbers in v1. Only the inner tag
 * number, the one next to the content, can be the one to decode as. Any
 * others are an error unless additional tags are allowed. */
static QCBORError
QCBORDecode_Private_CheckUndecodedTagV1(QCBORDecodeContext          *pMe,
                                        const QCBORItem             *pItem,
                                        const uint64_t              *uTagNumbers,
                                        const enum QCBORDecodeTagReq uTagReqArg,
                                        uint64_t                    *puTagNumber)
{
   uint64_t uTagNumber;

   const bool bAllowAdditional = uTagReqArg & QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS;
   const enum QCBORDecodeTagReq uTagReq =
      (enum QCBORDecodeTagReq)((int)uTagReqArg & ~QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS);

   /* Get the inner tag number. (QCBORDecode_NthTagNumber() counts from
    * the outer tag number, so it can't be used). */
   uTagNumber = QCBORDecode_GetNthTag(pMe, pItem, 0);

   if(uTagNumber == CBOR_TAG_INVALID64) {
      /* No tag number, but it could still be "borrowed" tag content. */
      if(uTagReq == QCBOR_TAG_REQUIREMENT_TAG) {
         return QCBOR_ERR_MISSING_TAG_NUMBER;
      }
      *puTagNumber = uTagNumbers[0];

   } else if(QCBORDecode_Private_CheckItemTagNumbers(uTagNumber, uTagNumbers)) {
      /* The tag number is of interest */
      if(uTagReq == QCBOR_TAG_REQUIREMENT_NOT_A_TAG) {
         return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
      }
      *puTagNumber = uTagNumber;

   } else {
      /* The tag number is not of interest. If additional tags are
       * allowed, ignore it and treat this as "borrowed" tag content. */
      if(uTagReq == QCBOR_TAG_REQUIREMENT_TAG || !bAllowAdditional) {
         return QCBOR_ERR_UNEXPECTED_TAG_NUMBER;
      }
      *puTagNumber = uTagNumbers[0];
   }

   if(!bAllowAdditional) {
      return QCBORDecode_Private_CheckForExtraTagNumbers(pMe, pItem, uTagNumbers);
   }

   return QCBOR_SUCCESS;
}


/* Check the tag numbers for tag content that has not been decoded. On
 * success, *puTagNumber is the tag number to decode it as. For
 * "borrowed" content that is the first one in uTagNumbers, so
 * uTagNumbers must have at least one entry. */
static QCBORError
QCBORDecode_Private_CheckUndecodedTag(QCBORDecodeContext          *pMe,
                                      const QCBORItem             *pItem,
                                      const size_t                 uOffset,
                                      const uint64_t              *uTagNumbers,
                                      const enum QCBORDecodeTagReq uTagReq,
                                      uint64_t                    *puTagNumber)
{
   if(pMe->uDecodeMode & QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS) {
      return QCBORDecode_Private_CheckUndecodedTagV1(pMe,
                                                     pItem,
                                                     uTagNumbers,
                                                     uTagReq,
                                                     puTagNumber);
   } else {
      return QCBORDecode_Private_CheckUndecodedTagV2(pMe,
                                                     pItem,
                                                     uOffset,
                                                     uTagNumbers,
                                                     uTagReq,
                                                     puTagNumber);
   }
}

#endif /* ! QCBOR_DISABLE_TAGS */


/**
 * @brief Check an item's type and tag numbers, then decode it if needed.
 *
 * @param[in,out] pMe      The decode context. The result is put in
 *                         @c uLastError.
 * @param[in] uTagReq      Whether a tag number is required, forbidden or
 *                         optional. See @ref QCBORDecodeTagReq.
 * @param[in] uQCBORTypes  The QCBOR types that tag content decoders produce
 *                         for this tag, not the types of the encoded content.
 *                         Must not include basic types like integers and
 *                         strings. Ends with @ref QCBOR_TYPE_NONE.
 * @param[in] uTagNumbers  The tag numbers of interest. Must have at least
 *                         one. The first is what borrowed content is decoded
 *                         as. Ends with @ref CBOR_TAG_INVALID64.
 * @param[in] pfCB         Decodes the content. Only called if the content is
 *                         not already decoded. May be @c NULL to only check
 *                         the tag numbers.
 * @param[in] pCBCtx       Passed to @c pfCB. This is not the context given to
 *                         QCBORDecode_InstallTagDecoders().
 * @param[in] uOffset      Offset of the start of the item, including its tag
 *                         numbers. Used to tell whether the caller consumed
 *                         any of this item's tag numbers.
 * @param[in,out] pItem    On input, the fetched item. On output, the decoded
 *                         item.
 *
 * This is the core of the spiffy decode functions for tags, such as
 * QCBORDecode_GetTEpochDate(). It implements @ref QCBORDecodeTagReq.
 *
 * It uses the item's type to tell whether an installed decoder already
 * decoded the content:
 *
 *  - If so, QCBORDecode_Private_CheckDecodedTag() checks the tag numbers that
 *    are left and nothing more is done.
 *  - If not, QCBORDecode_Private_CheckUndecodedTag() checks the tag numbers
 *    and picks the one to decode the content as. There are separate versions
 *    of it for v1 and v2. Then @c pfCB is called to decode the content.
 *
 * If an error is already set, this does nothing.
 *
 * ## Terms
 *
 * The examples are for QCBORDecode_GetTEpochDate(), for which the tag number
 * of interest is 1. 255 stands for any other tag number.
 *
 *  - 1(3) is tag number 1 with the integer 3 as its content. In 255(1(3)),
 *    1 is the inner tag number and 255 is the outer.
 *  - Borrowed content is tag content without its tag number. For example, a
 *    protocol may say that a plain 3 is an epoch date.
 *  - An installed decoder is one in the table given to
 *    QCBORDecode_InstallTagDecoders(). It is separate from @c pfCB, though
 *    often they are the same function.
 *
 * ## The item on input
 *
 * Fetching the item ran the installed decoders. They run from the inner tag
 * number outward and stop at the first tag number that has no decoder. Each
 * one changes the item's type, and its tag number is removed from the item.
 * The tag numbers still in @c pItem are the ones that no installed decoder
 * processed.
 *
 * The item was fetched without the check that QCBORDecode_GetNext() makes for
 * unprocessed tag numbers, so that check has to be made here.
 *
 * ## Is the content already decoded?
 *
 * This is decided by type alone. If the item's type is in @c uQCBORTypes, an
 * installed decoder must have decoded the content. For example, 1(3) arrives
 * as @ref QCBOR_TYPE_DATE_EPOCH if a decoder for tag 1 is installed and as
 * @ref QCBOR_TYPE_INT64 if not.
 *
 * Already decoded:
 *
 *  - @c pfCB is not called, so it must only decode @c pItem. Any other work
 *    must be done by the caller after this returns. See
 *    QCBORDecode_Private_EnterBstrWrapped().
 *  - The tag number is gone from the item, but there must have been one, so
 *    @ref QCBOR_TAG_REQUIREMENT_TAG is satisfied and
 *    @ref QCBOR_TAG_REQUIREMENT_NOT_A_TAG is an error.
 *  - Any tag numbers still in the item are checked as described below for v2
 *    and v1.
 *
 * Not decoded:
 *
 *  - One tag number is examined. Which one differs between v2 and v1.
 *  - If it is of interest, @ref QCBOR_TAG_REQUIREMENT_NOT_A_TAG is an error.
 *    Otherwise @c pfCB is called with that tag number.
 *  - If there is no tag number, the content is borrowed.
 *    @ref QCBOR_TAG_REQUIREMENT_TAG is an error. Otherwise @c pfCB is called
 *    with the first entry in @c uTagNumbers, because the encoded CBOR doesn't
 *    say which tag it is.
 *  - If it is not of interest, it is an error, except in one v1 case.
 *  - The type of the content is not checked here. @c pfCB does that. For
 *    example, 1("a") fails with @ref QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT.
 *  - If @c pfCB is @c NULL, @c pItem is not changed and the caller must check
 *    its type.
 *
 * An installed decoder may give the item a type that is not in
 * @c uQCBORTypes, for example a user-defined type. The item is then handled as
 * not decoded. Its tag number is gone, so it looks like borrowed content of
 * the wrong type.
 *
 * ## Tag numbers in v2
 *
 * Every tag number must be processed by an installed decoder, by the caller
 * or by this function. None are ignored.
 *
 * The caller processes them with QCBORDecode_GetNextTagNumber(), outermost
 * first. How far it got is recorded in @c pMe->uTagNumberCheckOffset and
 * @c pMe->uTagNumberIndex. The record applies to this item only if
 * @c uTagNumberCheckOffset equals @c uOffset.
 *
 * If the content is already decoded, the caller must have consumed all the
 * tag numbers still in the item. If it is not decoded, the tag number
 * examined is the outermost one not yet consumed. It must be of interest and
 * it must be the last one.
 *
 * Results when the caller has consumed none. OK means success. The others are
 * short for @c QCBOR_ERR_xxx_TAG_NUMBER.
 *
 *     Input       TAG           NOT_A_TAG    OPTIONAL_TAG
 *     3           MISSING       OK           OK
 *     1(3)        OK            UNEXPECTED   OK
 *     255(3)      UNEXPECTED    UNEXPECTED   UNEXPECTED
 *     255(1(3))   UNEXPECTED*   UNEXPECTED   UNEXPECTED*
 *     1(255(3))   UNPROCESSED   UNEXPECTED   UNPROCESSED
 *
 *     * UNPROCESSED if a decoder for tag 1 is installed.
 *
 * Consumed tag numbers no longer count. After the caller consumes 255, 255(3)
 * gives the same results as 3, and 255(1(3)) the same as 1(3). If the caller
 * consumes the 1 in 1(3) and no decoder for it is installed, what is left is
 * borrowed content, so @ref QCBOR_TAG_REQUIREMENT_TAG fails.
 *
 * @ref QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS is not supported in v2. It
 * always gives @ref QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED.
 *
 * ## Tag numbers in v1
 *
 * This applies when @ref QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS is
 * set. QCBORDecode_CompatibilityV1() sets it and also installs the v1
 * decoders. The two are independent, so all combinations of mode and
 * installed decoders have to work here.
 *
 * In v1 the caller doesn't consume tag numbers. If the content is not
 * decoded, the tag number examined is the innermost, the one next to the
 * content.
 *
 * Without @ref QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS, any tag number
 * that is not of interest is an error, wherever it is. A repeated tag number
 * of interest, such as 1(1(3)), is accepted if no decoder for it is
 * installed.
 *
 * With it, tag numbers not of interest are ignored. If the innermost is not
 * of interest, the content is handled as borrowed, even if there is a tag
 * number of interest further out. So 1(255(3)) fails for
 * @ref QCBOR_TAG_REQUIREMENT_TAG and succeeds for
 * @ref QCBOR_TAG_REQUIREMENT_NOT_A_TAG.
 *
 * Results, whether or not a decoder for tag 1 is installed:
 *
 *     Without ALLOW_ADDITIONAL_TAGS
 *     Input       TAG           NOT_A_TAG    OPTIONAL_TAG
 *     3           MISSING       OK           OK
 *     1(3)        OK            UNEXPECTED   OK
 *     255(3)      UNEXPECTED    UNEXPECTED   UNEXPECTED
 *     255(1(3))   UNEXPECTED    UNEXPECTED   UNEXPECTED
 *     1(255(3))   UNEXPECTED    UNEXPECTED   UNEXPECTED
 *
 *     With ALLOW_ADDITIONAL_TAGS
 *     Input       TAG           NOT_A_TAG    OPTIONAL_TAG
 *     3           MISSING       OK           OK
 *     1(3)        OK            UNEXPECTED   OK
 *     255(3)      UNEXPECTED    OK           OK
 *     255(1(3))   OK            UNEXPECTED   OK
 *     1(255(3))   UNEXPECTED    OK           OK
 *
 * ## Big numbers
 *
 * An integer is the preferred serialization of a small big number. It is an
 * alternative to tags 2 and 3, not the content of one, so it is not handled
 * here. See QCBORDecode_Private_BigNumberMain().
 *
 * ## Tags disabled
 *
 * With @c QCBOR_DISABLE_TAGS there are no installed decoders, and input with
 * tag numbers fails before it gets here. All content is borrowed, so
 * @ref QCBOR_TAG_REQUIREMENT_TAG gives @ref QCBOR_ERR_TAGS_DISABLED.
 * Otherwise @c pfCB is called with the first entry in @c uTagNumbers.
 *
 * @ref QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS is ignored, even in v2,
 * because there can't be any additional tags. This reduces code size.
 */
void
QCBORDecode_Private_ProcessTagItem(QCBORDecodeContext      *pMe,
                                   enum QCBORDecodeTagReq   uTagReq,
                                   const uint8_t            uQCBORTypes[],
                                   const uint64_t           uTagNumbers[],
                                   QCBORTagContentCallBack *pfCB,
                                   void                    *pCBCtx,
                                   size_t                   uOffset,
                                   QCBORItem               *pItem)
{
   QCBORError uErr;

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

#ifndef QCBOR_DISABLE_TAGS
   if((uTagReq & QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS) &&
      !(pMe->uDecodeMode & QCBOR_DECODE_MODE_ALLOW_UNPROCESSED_TAG_NUMBERS)) {
      /* Additional tags are only for v1 mode */
      uErr = QCBOR_ERR_ADDITIONAL_TAGS_NOT_ALLOWED;

   } else if(QCBORDecode_Private_CheckItemType(pItem, uQCBORTypes)) {
      /* An installed decoder already decoded the tag content */
      uErr = QCBORDecode_Private_CheckDecodedTag(pMe,
                                                 pItem,
                                                 uOffset,
                                                 uTagNumbers,
                                                 uTagReq);
   } else {
      /* The tag content is not decoded yet */
      uint64_t uTagNumber;

      uErr = QCBORDecode_Private_CheckUndecodedTag(pMe,
                                                   pItem,
                                                   uOffset,
                                                   uTagNumbers,
                                                   uTagReq,
                                                  &uTagNumber);
      if(uErr == QCBOR_SUCCESS && pfCB != NULL) {
         uErr = (*pfCB)(pMe, pCBCtx, uTagNumber, pItem);
      }
   }

#else /* ! QCBOR_DISABLE_TAGS */
   (void)uQCBORTypes;
   (void)uOffset;

   if(((int)uTagReq & ~QCBOR_TAG_REQUIREMENT_ALLOW_ADDITIONAL_TAGS) == QCBOR_TAG_REQUIREMENT_TAG) {
      /* Tags are disabled and caller wants the tag checked */
      uErr = QCBOR_ERR_TAGS_DISABLED;
   } else {
      /* With tags disabled, all content is "borrowed" */
      uErr = QCBOR_SUCCESS;
      if(pfCB != NULL) {
         uErr = (*pfCB)(pMe, pCBCtx, uTagNumbers[0], pItem);
      }
   }
#endif /* ! QCBOR_DISABLE_TAGS */

   pMe->uLastError = (uint8_t)uErr;
}


/*
 * The same as QCBORDecode_Private_ProcessTagItem(), but only for one
 * tag number and one QCBOR data type.
 */
static void
QCBORDecode_Private_ProcessTagOne(QCBORDecodeContext      *pMe,
                                  enum QCBORDecodeTagReq   uTagReq,
                                  const uint8_t            uQCBORType,
                                  const uint64_t           uTagNumber,
                                  QCBORTagContentCallBack *pfCB,
                                  const size_t             uOffset,
                                  QCBORItem               *pItem)
{
   uint8_t   auQCBORType[2];
   uint64_t  auTagNumbers[2];

   auQCBORType[0] = uQCBORType;
   auQCBORType[1] = QCBOR_TYPE_NONE;

   auTagNumbers[0] = uTagNumber;
   auTagNumbers[1] = CBOR_TAG_INVALID64;

   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagReq,
                                      auQCBORType,
                                      auTagNumbers,
                                      pfCB,
                                      NULL,
                                      uOffset,
                                      pItem);
}


/* The same as QCBORDecode_Private_ProcessTagItem(), but only runs
 * QCBORDecode_StringsTagCB for the IETF-standard string format tags
 * supported internally by QCBOR.
 */
void
QCBORDecode_Private_GetTaggedString(QCBORDecodeContext    *pMe,
                                    enum QCBORDecodeTagReq uTagReq,
                                    const uint8_t          uQCBORType,
                                    const uint64_t         uTagNumber,
                                    UsefulBufC            *pStr)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagReq,
                                     uQCBORType,
                                     uTagNumber,
                                     QCBORDecode_StringsTagCB,
                                     uOffset,
                                     &Item);

   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pStr = Item.val.string;
   } else {
      *pStr = NULLUsefulBufC;
   }
}


/**
 * @brief Semi-private to get an string by label to match a tag specification.
 *
 * @param[in] pMe              The decode context.
 * @param[in] nLabel           Label to search map for.
 * @param[in] uTagRequirement  See @ref QCBORDecodeTagReq.
 * @param[in] uQCBOR_Type      QCBOR type to search for.
 * @param[in] uTagNumber       Tag number to match.
 * @param[out] pString         The string found.
 *
 * This finds the string with the given label in currently open
 * map. Then checks that its tag number and types matches the tag
 * specification. If not, an error is set in the decode context.
 */
void
QCBORDecode_Private_GetTaggedStringInMapN(QCBORDecodeContext          *pMe,
                                          const int64_t                nLabel,
                                          const enum QCBORDecodeTagReq uTagReq,
                                          const uint8_t                uQCBOR_Type,
                                          const uint64_t               uTagNumber,
                                          UsefulBufC                  *pString)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe,
                                            nLabel,
                                            QCBOR_TYPE_ANY,
                                            &Item,
                                            &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagReq,
                                     uQCBOR_Type,
                                     uTagNumber,
                                     QCBORDecode_StringsTagCB,
                                     uOffset,
                                     &Item);

   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pString = Item.val.string;
   }
}


/**
 * @brief Semi-private to get an string by label to match a tag specification.
 *
 * @param[in] pMe              The decode context.
 * @param[in] szLabel           Label to search map for.
 * @param[in] uTagRequirement  See @ref QCBORDecodeTagReq.
 * @param[in] uQCBOR_Type      QCBOR type to search for.
 * @param[in] uTagNumber       Tag number to match.
 * @param[out] pString         The string found.
 *
 * This finds the string with the given label in currently open
 * map. Then checks that its tag number and types matches the tag
 * specification. If not, an error is set in the decode context.
  */
void
QCBORDecode_Private_GetTaggedStringInMapSZ(QCBORDecodeContext          *pMe,
                                           const char                  *szLabel,
                                           const enum QCBORDecodeTagReq uTagReq,
                                           uint8_t                      uQCBOR_Type,
                                           uint64_t                     uTagNumber,
                                           UsefulBufC                  *pString)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe,
                                             szLabel,
                                             QCBOR_TYPE_ANY,
                                             &Item,
                                             &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                    uTagReq,
                                    uQCBOR_Type,
                                    uTagNumber,
                                    QCBORDecode_StringsTagCB,
                                    uOffset,
                                     &Item);

   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pString = Item.val.string;
   }
}




/* ========================================================================= *
 *    Byte String wrapped (which is a tag)                                   *
 * ========================================================================= */

/**
 * @brief The main work of entering some byte-string wrapped CBOR.
 *
 * @param[in] pMe             The decode context.
 * @param[in] pItem           The byte string item.
 * @param[in] uTagRequirement See @ref QCBORDecodeTagReq.
 * @param[out] pBstr          Pointer and length of byte string entered.
 *
 * This is called once the byte string item has been decoded to do all
 * the book keeping work for descending a nesting level into the
 * nested CBOR.
 *
 * See QCBORDecode_EnterBstrWrapped() for details on uTagReq.
 */
static void
QCBORDecode_Private_EnterBstrWrapped(QCBORDecodeContext          *pMe,
                                     QCBORItem                   *pItem,
                                     const enum QCBORDecodeTagReq uTagReq,
                                     const size_t                 uOffset,
                                     UsefulBufC                  *pBstr)
{
   const uint8_t uTypes[] = {QBCOR_TYPE_WRAPPED_CBOR,
                             QBCOR_TYPE_WRAPPED_CBOR_SEQUENCE,
                             QCBOR_TYPE_NONE};
   const uint64_t uTagNumbers[] = {CBOR_TAG_CBOR,
                                   CBOR_TAG_CBOR_SEQUENCE,
                                   CBOR_TAG_INVALID64};
   size_t uStartOfBstr;
   size_t uEndOfBstr;
   size_t uPreviousLength;

   if(pBstr != NULL) {
      *pBstr = NULLUsefulBufC;
   }

   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   if(pItem->uDataAlloc) {
      pMe->uLastError = QCBOR_ERR_CANNOT_ENTER_ALLOCATED_STRING;
      return;
   }

   /* This only checks the tag numbers. There's no callback because there
    * is no tag content to decode. */
   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagReq,
                                      uTypes,
                                      uTagNumbers,
                                      NULL,
                                      NULL,
                                      uOffset,
                                      pItem);
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   /* The type is one of the wrapped CBOR types if an installed tag
    * decoder processed the tag number. If not, it is a byte string. */
   if(pItem->uDataType != QCBOR_TYPE_BYTE_STRING &&
      pItem->uDataType != QBCOR_TYPE_WRAPPED_CBOR &&
      pItem->uDataType != QBCOR_TYPE_WRAPPED_CBOR_SEQUENCE) {
      pMe->uLastError = QCBOR_ERR_UNEXPECTED_TYPE;
      return;
   }

   /* All the checks on the item passed. The rest is entering it. */

   if(DecodeNesting_IsCurrentDefiniteLength(&(pMe->nesting))) {
      /* Reverse the decrement done by GetNext() for the bstr so the
       * increment in QCBORDecode_NestLevelAscender() called by
       * ExitBoundedLevel() will work right.
       */
      DecodeNesting_ReverseDecrement(&(pMe->nesting));
   }

   if(pBstr != NULL) {
      *pBstr = pItem->val.string;
   }

   /* This saves the current length of the UsefulInputBuf and then
    * narrows the UsefulInputBuf to start and length of the wrapped
    * CBOR that is being entered.
    *
    * Most of these calls are simple inline accessors so this doesn't
    * amount to much code.
    */

   uPreviousLength = UsefulInputBuf_GetBufferLength(&(pMe->InBuf));
   /* This check makes the cast of uPreviousLength to uint32_t below safe. */
   if(uPreviousLength >= QCBOR_MAX_SIZE) {
      pMe->uLastError = QCBOR_ERR_INPUT_TOO_LARGE;
      return;
   }

   uStartOfBstr = UsefulInputBuf_PointerToOffset(&(pMe->InBuf), pItem->val.string.ptr);
   /* This check makes the cast of uStartOfBstr to uint32_t below safe. */
   if(uStartOfBstr == SIZE_MAX && pItem->val.string.len == 0) {
      /* When the bstr is zero-length, uStartOfBstr is the start
       * of the next item. It is never used because the bstr
       * is zero-length. When the zero-length bstr is
       * at the end of the input uStartOfBstr, there is no next item
       * so UsefulInputBuf_PointerToOffset() returns SIZE_MAX.
       * It is still a legitimate input that must be handled,
       * so this points uStartOfBstr to the current position.
       */
      uStartOfBstr = UsefulInputBuf_Tell(&(pMe->InBuf));
   } else {
      /* SIZE_MAX > QCBOR_MAX_DECODE_INPUT_SIZE so this catch
       * case where pItem->val.string.len != 0 */
      if(uStartOfBstr > QCBOR_MAX_DECODE_INPUT_SIZE) {
         pMe->uLastError = QCBOR_ERR_INPUT_TOO_LARGE;
         return;
      }
   }

   uEndOfBstr = uStartOfBstr + pItem->val.string.len;

   UsefulInputBuf_Seek(&(pMe->InBuf), uStartOfBstr);
   UsefulInputBuf_SetBufferLength(&(pMe->InBuf), uEndOfBstr);

   pMe->uLastError = (uint8_t)DecodeNesting_DescendIntoBstrWrapped(&(pMe->nesting),
                                                                  (uint32_t)uPreviousLength,
                                                                   (uint32_t)uStartOfBstr);
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_EnterBstrWrapped(QCBORDecodeContext          *pMe,
                             const enum QCBORDecodeTagReq uTagReq,
                             UsefulBufC                  *pBstr)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_EnterBstrWrapped(pMe, &Item, uTagReq, uOffset, pBstr);
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_EnterBstrWrappedFromMapN(QCBORDecodeContext          *pMe,
                                     const int64_t                nLabel,
                                     const enum QCBORDecodeTagReq uTagReq,
                                     UsefulBufC                  *pBstr)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe,
                                            nLabel,
                                            QCBOR_TYPE_ANY,
                                           &Item,
                                            &uOffset);
   QCBORDecode_Private_EnterBstrWrapped(pMe, &Item, uTagReq, uOffset, pBstr);
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_EnterBstrWrappedFromMapSZ(QCBORDecodeContext          *pMe,
                                      const char                  *szLabel,
                                      const enum QCBORDecodeTagReq uTagReq,
                                      UsefulBufC                  *pBstr)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe,
                                             szLabel,
                                             QCBOR_TYPE_ANY,
                                             &Item,
                                             &uOffset);
   QCBORDecode_Private_EnterBstrWrapped(pMe, &Item, uTagReq, uOffset, pBstr);
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_ExitBstrWrapped(QCBORDecodeContext *pMe)
{
   if(pMe->uLastError != QCBOR_SUCCESS) {
      return;
   }

   if(!DecodeNesting_IsBoundedType(&(pMe->nesting), QCBOR_TYPE_BYTE_STRING)) {
      pMe->uLastError = QCBOR_ERR_EXIT_MISMATCH;
      return;
   }

   const uint32_t uEndOfBstr = (uint32_t)UsefulInputBuf_GetBufferLength(&(pMe->InBuf));

   /*
    Reset the length of the UsefulInputBuf to what it was before
    the bstr wrapped CBOR was entered.
    */
   UsefulInputBuf_SetBufferLength(&(pMe->InBuf),
                        DecodeNesting_GetPreviousBoundedEnd(&(pMe->nesting)));


   QCBORError uErr = QCBORDecode_Private_ExitBoundedLevel(pMe, uEndOfBstr);
   pMe->uLastError = (uint8_t)uErr;
}




/* ========================================================================= *
 *    Spiffy decode of standard tags and tag content callbacks               *
 * ========================================================================= */
/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTEpochDate(QCBORDecodeContext          *pMe,
                          const enum QCBORDecodeTagReq uTagRequirement,
                          int64_t                     *pnTime)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagRequirement,
                                     QCBOR_TYPE_DATE_EPOCH,
                                     CBOR_TAG_DATE_EPOCH,
                                     QCBORDecode_DateEpochTagCB,
                                     uOffset,
                                     &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pnTime = Item.val.epochDate.nSeconds;
   }
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTEpochDateInMapN(QCBORDecodeContext          *pMe,
                                int64_t                      nLabel,
                                const enum QCBORDecodeTagReq uTagRequirement,
                                int64_t                     *pnTime)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe,
                                            nLabel,
                                            QCBOR_TYPE_ANY,
                                            &Item,
                                            &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagRequirement,
                                     QCBOR_TYPE_DATE_EPOCH,
                                     CBOR_TAG_DATE_EPOCH,
                                     QCBORDecode_DateEpochTagCB,
                                     uOffset,
                                     &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pnTime = Item.val.epochDate.nSeconds;
   }
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTEpochDateInMapSZ(QCBORDecodeContext          *pMe,
                                 const char                  *szLabel,
                                 const enum QCBORDecodeTagReq uTagRequirement,
                                 int64_t                     *pnTime)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe,
                                             szLabel,
                                             QCBOR_TYPE_ANY,
                                             &Item,
                                             &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagRequirement,
                                     QCBOR_TYPE_DATE_EPOCH,
                                     CBOR_TAG_DATE_EPOCH,
                                     QCBORDecode_DateEpochTagCB,
                                     uOffset,
                                     &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pnTime = Item.val.epochDate.nSeconds;
   }
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTEpochDays(QCBORDecodeContext          *pMe,
                          const enum QCBORDecodeTagReq uTagRequirement,
                          int64_t                     *pnDays)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagRequirement,
                                     QCBOR_TYPE_DAYS_EPOCH,
                                     CBOR_TAG_DAYS_EPOCH,
                                     QCBORDecode_DaysEpochTagCB,
                                     uOffset,
                                     &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pnDays = Item.val.epochDays;
   }
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTEpochDaysInMapN(QCBORDecodeContext          *pMe,
                                int64_t                      nLabel,
                                const enum QCBORDecodeTagReq uTagRequirement,
                                int64_t                     *pnDays)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe,
                                            nLabel,
                                            QCBOR_TYPE_ANY,
                                            &Item,
                                            &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagRequirement,
                                     QCBOR_TYPE_DAYS_EPOCH,
                                     CBOR_TAG_DAYS_EPOCH,
                                     QCBORDecode_DaysEpochTagCB,
                                     uOffset,
                                     &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pnDays = Item.val.epochDays;
   }
}


/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTEpochDaysInMapSZ(QCBORDecodeContext          *pMe,
                                 const char                  *szLabel,
                                 const enum QCBORDecodeTagReq uTagRequirement,
                                 int64_t                     *pnDays)
{
   QCBORItem Item;
   size_t    uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe,
                                             szLabel,
                                             QCBOR_TYPE_ANY,
                                             &Item,
                                             &uOffset);
   QCBORDecode_Private_ProcessTagOne(pMe,
                                     uTagRequirement,
                                     QCBOR_TYPE_DAYS_EPOCH,
                                     CBOR_TAG_DAYS_EPOCH,
                                     QCBORDecode_DaysEpochTagCB,
                                     uOffset,
                                     &Item);
   if(pMe->uLastError == QCBOR_SUCCESS) {
      *pnDays = Item.val.epochDays;
   }
}




static void
QCBORDecode_Private_GetMIME(QCBORDecodeContext          *pMe,
                            const enum QCBORDecodeTagReq uTagRequirement,
                            QCBORItem                   *pItem,
                            UsefulBufC                  *pValue,
                            bool                        *pbIsTag257,
                            size_t                       uOffset)
{
   QCBORError uErr;

   const uint8_t puTypes[] = {QCBOR_TYPE_MIME, QCBOR_TYPE_BINARY_MIME, QCBOR_TYPE_NONE};
   const uint64_t puTNs[] =  {CBOR_TAG_MIME, CBOR_TAG_BINARY_MIME, CBOR_TAG_INVALID64};

   QCBORDecode_Private_ProcessTagItem(pMe,
                                      uTagRequirement,
                                      puTypes,
                                      puTNs,
                                      QCBORDecode_MIMETagCB,
                                      NULL,
                                      uOffset,
                                      pItem);
   if(pMe->uLastError) {
      return;
   }

   if(pItem->uDataType == QCBOR_TYPE_MIME) {
      *pbIsTag257 = false;
   } else if(pItem->uDataType == QCBOR_TYPE_BINARY_MIME) {
      *pbIsTag257 = true;
   }
   *pValue = pItem->val.string;


   uErr = QCBOR_SUCCESS;

   pMe->uLastError = (uint8_t)uErr;
}

/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTMIMEMessage(QCBORDecodeContext          *pMe,
                            const enum QCBORDecodeTagReq uTagRequirement,
                            UsefulBufC                  *pMessage,
                            bool                        *pbIsTag257)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetAndTell(pMe, &Item, &uOffset);
   QCBORDecode_Private_GetMIME(pMe,
                               uTagRequirement,
                              &Item,
                               pMessage,
                               pbIsTag257,
                               uOffset);
}

/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTMIMEMessageInMapN(QCBORDecodeContext          *pMe,
                                  const int64_t                nLabel,
                                  const enum QCBORDecodeTagReq uTagRequirement,
                                  UsefulBufC                  *pMessage,
                                  bool                        *pbIsTag257)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckN(pMe,
                                            nLabel,
                                            QCBOR_TYPE_ANY,
                                            &Item,
                                            &uOffset);
   QCBORDecode_Private_GetMIME(pMe,
                               uTagRequirement,
                              &Item,
                               pMessage,
                               pbIsTag257,
                               uOffset);
}

/* Public function; see qcbor_tag_decode.h */
void
QCBORDecode_GetTMIMEMessageInMapSZ(QCBORDecodeContext          *pMe,
                                   const char                  *szLabel,
                                   const enum QCBORDecodeTagReq uTagRequirement,
                                   UsefulBufC                  *pMessage,
                                   bool                        *pbIsTag257)
{
   QCBORItem  Item;
   size_t     uOffset;

   QCBORDecode_Private_GetItemInMapNoCheckSZ(pMe,
                                             szLabel,
                                             QCBOR_TYPE_ANY,
                                             &Item,
                                             &uOffset);
   QCBORDecode_Private_GetMIME(pMe,
                               uTagRequirement,
                              &Item,
                               pMessage,
                               pbIsTag257,
                               uOffset);
}




/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_DateEpochTagCB(QCBORDecodeContext *pDecodeCtx,
                           void               *pTagDecodersContext,
                           uint64_t            uTagNumber,
                           QCBORItem          *pDecodedItem)
{
   (void)pDecodeCtx;
   (void)pTagDecodersContext;
   (void)uTagNumber;

   QCBORError uReturn = QCBOR_SUCCESS;

#ifndef USEFULBUF_DISABLE_ALL_FLOAT
   pDecodedItem->val.epochDate.fSecondsFraction = 0;
#endif /* USEFULBUF_DISABLE_ALL_FLOAT */

   switch (pDecodedItem->uDataType) {

      case QCBOR_TYPE_INT64:
         pDecodedItem->val.epochDate.nSeconds = pDecodedItem->val.int64;
         break;

      case QCBOR_TYPE_UINT64:
         /* This only happens for CBOR type 0 greater than INT64_MAX so it is
          * always an overflow.
          */
         uReturn = QCBOR_ERR_DATE_OVERFLOW;
         goto Done;
         break;

      case QCBOR_TYPE_DOUBLE:
      case QCBOR_TYPE_FLOAT:
#ifndef QCBOR_DISABLE_FLOAT_HW_USE
      {
         /* Convert working value to double if input was a float */
         const double d = pDecodedItem->uDataType == QCBOR_TYPE_DOUBLE ?
                   pDecodedItem->val.dfnum :
                   (double)pDecodedItem->val.fnum;

         /* The conversion from float to integer requires overflow
          * detection since floats can be much larger than integers.
          * This implementation errors out on these large float values
          * since they are beyond the age of the earth.
          *
          * This one test does all the checking. Every comparison with
          * NaN is false, so NaN fails it, and both infinities are out
          * of range. -2^63 and 2^63 are exact in double, and every
          * double in [-2^63, 2^63) converts to int64_t. */
         if(!(d >= -0x1p63 && d < 0x1p63)) {
            uReturn = QCBOR_ERR_DATE_OVERFLOW;
            goto Done;
         }

         /* The actual conversion */
         pDecodedItem->val.epochDate.nSeconds = (int64_t)d;
         pDecodedItem->val.epochDate.fSecondsFraction =
                           d - (double)pDecodedItem->val.epochDate.nSeconds;
      }
#else /* ! QCBOR_DISABLE_FLOAT_HW_USE */

         uReturn = FLOAT_ERR_CODE_NO_FLOAT_HW(QCBOR_SUCCESS);
         goto Done;

#endif /* ! QCBOR_DISABLE_FLOAT_HW_USE */
         break;

      default:
         /* It's the arrays and maps that are unrecoverable because
          * they are not consumed here. Since this is just an error
          * condition, no extra code is added here to make the error
          * recoverable for non-arrays and maps like strings. */
         uReturn = QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT;
         goto Done;
   }

   pDecodedItem->uDataType = QCBOR_TYPE_DATE_EPOCH;

Done:
   return uReturn;
}


/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_DaysEpochTagCB(QCBORDecodeContext *pDecodeCtx,
                           void               *pTagDecodersContext,
                           uint64_t            uTagNumber,
                           QCBORItem          *pDecodedItem)
{
   (void)pDecodeCtx;
   (void)pTagDecodersContext;
   (void)uTagNumber;

   QCBORError uReturn;

   switch (pDecodedItem->uDataType) {

      case QCBOR_TYPE_INT64:
         pDecodedItem->val.epochDays = pDecodedItem->val.int64;
         pDecodedItem->uDataType     = QCBOR_TYPE_DAYS_EPOCH;
         uReturn                     = QCBOR_SUCCESS;
         break;

      case QCBOR_TYPE_UINT64:
         /* This only happens for CBOR type 0 > INT64_MAX so it is
          * always an overflow. */
         pDecodedItem->uDataType = QCBOR_TYPE_NONE;
         uReturn                 = QCBOR_ERR_DATE_OVERFLOW;
         break;

      default:
         /* It's the arrays and maps that are unrecoverable because
          * they are not consumed here. Since this is just an error
          * condition, no extra code is added here to make the error
          * recoverable for non-arrays and maps like strings. */
         pDecodedItem->uDataType = QCBOR_TYPE_NONE;
         uReturn                 = QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT;
         break;
   }

   return uReturn;
}


#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA

/**
 * @brief Figures out QCBOR data type for exponent and mantissa tags.
 *
 * @param[in] uTagToProcess  Either @ref CBOR_TAG_DECIMAL_FRACTION or
 *                           @ref CBOR_TAG_BIG_FLOAT.
 * @param[in] pDecodedItem   Item being decoded.
 *
 * @returns One of the ten values related to @ref QCBOR_TYPE_DECIMAL_FRACTION
 *          and @ref QCBOR_TYPE_BIGFLOAT
 *
 * Does mapping between a CBOR tag number and a QCBOR type with a
 * little logic and arithmetic.
 */
static uint8_t
QCBOR_Private_ExpMantissaDataType(const uint64_t   uTagToProcess,
                                  const QCBORItem *pDecodedItem)
{
   uint8_t uBase = uTagToProcess == CBOR_TAG_DECIMAL_FRACTION ?
                                       QCBOR_TYPE_DECIMAL_FRACTION :
                                       QCBOR_TYPE_BIGFLOAT;

   switch(pDecodedItem->uDataType) {
      case QCBOR_TYPE_INT64:
         return uBase;

      case QCBOR_TYPE_UINT64:
         return uBase + (QCBOR_TYPE_DECIMAL_FRACTION_POS_U64 - QCBOR_TYPE_DECIMAL_FRACTION);

      case QCBOR_TYPE_65BIT_NEG_INT:
         return uBase + (QCBOR_TYPE_DECIMAL_FRACTION_NEG_U64 - QCBOR_TYPE_DECIMAL_FRACTION);

      default:
         return (uint8_t)(uBase + pDecodedItem->uDataType - QCBOR_TYPE_POSBIGNUM + 1);
   }
}


/* Public function; see qcbor_tag_decode.h */
/* Someday there could be a different version of this that fully
 * processes the bignum into an adjusted mantissa. It would need
 * a memory allocator. It could still output to a QCBORItem. */
QCBORError
QCBORDecode_ExpMantissaTagCB(QCBORDecodeContext *pDecodeCtx,
                             void               *pTagDecodersContext,
                             uint64_t            uTagNumber,
                             QCBORItem          *pDecodedItem)
{
   (void)pTagDecodersContext;

   QCBORError uReturn;
   QCBORItem  ExponentItem;
   QCBORItem  MantissaItem;

   /* --- Make sure it is an array; track nesting level of members --- */
   if(pDecodedItem->uDataType != QCBOR_TYPE_ARRAY) {
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }

   /* A check for pDecodedItem->val.uCount == 2 would work for
    * definite-length arrays, but not for indefinite. Instead remember
    * the nesting level the two integers must be at, which is one
    * deeper than that of the array. */
   const uint8_t uNestLevel = pDecodedItem->uNestingLevel + 1;

   /* --- Get the exponent --- */
   uReturn = QCBORDecode_GetNext(pDecodeCtx, &ExponentItem);
   if(uReturn != QCBOR_SUCCESS) {
      goto Done;
   }
   if(ExponentItem.uNestingLevel != uNestLevel) {
      /* Array is empty or a map/array encountered when expecting an int */
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }
   if(ExponentItem.uDataType == QCBOR_TYPE_INT64) {
     /* Data arriving as an unsigned int < INT64_MAX has been
      * converted to QCBOR_TYPE_INT64 and thus handled here. This is
      * also means that the only data arriving here of type
      * QCBOR_TYPE_UINT64 data will be too large for this to handle
      * and thus an error that will get handled in the next else.*/
     pDecodedItem->val.expAndMantissa.nExponent = ExponentItem.val.int64;
   } else {
      /* Wrong type of exponent or a QCBOR_TYPE_UINT64 > INT64_MAX */
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }

   /* --- Get the mantissa --- */
#ifndef QCBOR_DISABLE_TAGS
   /* A big number mantissa has tag number 2 or 3. Get it first so the
    * mantissa decodes whether or not QCBORDecode_BigNumTagCB() is
    * installed. If it is installed, the mantissa is already decoded
    * and there is no tag number. */
   uint64_t uMantissaTagNumber;
   uReturn = QCBORDecode_GetNextTagNumber(pDecodeCtx, &uMantissaTagNumber);
   if(uReturn != QCBOR_SUCCESS) {
      goto Done;
   }
   if(uMantissaTagNumber != CBOR_TAG_INVALID64 &&
      uMantissaTagNumber != CBOR_TAG_POS_BIGNUM &&
      uMantissaTagNumber != CBOR_TAG_NEG_BIGNUM) {
      /* Only a big number can be a tagged mantissa */
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }
#endif /* ! QCBOR_DISABLE_TAGS */
   uReturn = QCBORDecode_GetNext(pDecodeCtx, &MantissaItem);
   if(uReturn != QCBOR_SUCCESS) {
      goto Done;
   }
   if(MantissaItem.uNestingLevel != uNestLevel) {
      /* Mantissa missing or map/array encountered when expecting number */
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }
#ifndef QCBOR_DISABLE_TAGS
   if(uMantissaTagNumber != CBOR_TAG_INVALID64) {
      /* A big number mantissa not decoded by an installed decoder */
      uReturn = QCBORDecode_BigNumTagCB(pDecodeCtx, NULL, uMantissaTagNumber, &MantissaItem);
      if(uReturn != QCBOR_SUCCESS) {
         goto Done;
      }
   }
#endif /* ! QCBOR_DISABLE_TAGS */
   /* Stuff the mantissa data type into the item to send it up to the
    * the next level. */
   if(MantissaItem.uDataType == QCBOR_TYPE_INT64) {
      /* Data arriving as an unsigned int < INT64_MAX has been
       * converted to QCBOR_TYPE_INT64 and thus handled here. This is
       * also means that the only data arriving here of type
       * QCBOR_TYPE_UINT64 data will be too large for this to handle
       * and thus an error that will get handled in an else below. */
      pDecodedItem->val.expAndMantissa.Mantissa.nInt = MantissaItem.val.int64;
#ifndef QCBOR_DISABLE_TAGS
      /* With tags fully disabled a big number mantissa will error out
       * in the call to QCBORDecode_GetNextWithTags() because it has
       * a tag number. */
   }  else if(MantissaItem.uDataType == QCBOR_TYPE_POSBIGNUM ||
              MantissaItem.uDataType == QCBOR_TYPE_NEGBIGNUM) {
      /* Got a good big num mantissa */
      pDecodedItem->val.expAndMantissa.Mantissa.bigNum = MantissaItem.val.bigNum;
#endif /* ! QCBOR_DISABLE_TAGS */
   } else if(MantissaItem.uDataType == QCBOR_TYPE_UINT64) {
      pDecodedItem->val.expAndMantissa.Mantissa.uInt = MantissaItem.val.uint64;
   } else if(MantissaItem.uDataType == QCBOR_TYPE_65BIT_NEG_INT) {
      pDecodedItem->val.expAndMantissa.Mantissa.uInt = MantissaItem.val.uint64;
   } else {
      /* Wrong type of mantissa */
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }

   /* --- Check that array only has the two numbers --- */
   if(MantissaItem.uNextNestLevel == uNestLevel) {
      /* Extra items in the decimal fraction / big float */
      /* Improvement: this should probably be an unrecoverable error. */
      uReturn = QCBOR_ERR_BAD_EXP_AND_MANTISSA;
      goto Done;
   }

   pDecodedItem->uNextNestLevel = MantissaItem.uNextNestLevel;
   pDecodedItem->uDataType      = QCBOR_Private_ExpMantissaDataType(uTagNumber, &MantissaItem);

Done:
  return uReturn;
}
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */


/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_MIMETagCB(QCBORDecodeContext *pDecodeCtx,
                      void               *pTagDecodersContext,
                      uint64_t            uTagNumber,
                      QCBORItem          *pDecodedItem)
{
   (void)pDecodeCtx;
   (void)pTagDecodersContext;
   (void)uTagNumber;

   if(pDecodedItem->uDataType == QCBOR_TYPE_TEXT_STRING) {
      pDecodedItem->uDataType = QCBOR_TYPE_MIME;
   } else if(pDecodedItem->uDataType == QCBOR_TYPE_BYTE_STRING) {
      pDecodedItem->uDataType = QCBOR_TYPE_BINARY_MIME;
   } else {
      /* It's the arrays and maps that are unrecoverable because
       * they are not consumed here. Since this is just an error
       * condition, no extra code is added here to make the error
       * recoverable for non-arrays and maps like strings. */
      return QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT;
   }

   return QCBOR_SUCCESS;
}




/**
 * @brief Check big num preferred serialization conformance
 *
 * @param[in] BigNumber    The big number to check.
 *
 * @returns  @ref QCBOR_SUCCESS or error.
 *
 * An empty string, leading zeros and less than 8
 * bytes are not OK.
 */
#ifndef QCBOR_DISABLE_DECODE_CONFORMANCE
QCBORError
QCBOR_Private_BigNumConformance(UsefulBufC BigNum)
{
   if(BigNum.len == 0) {
      /* Empty string */
      return QCBOR_ERR_NOT_PREFERRED_BIGNUM;
   }
   if(UsefulBufC_NTH_BYTE(BigNum, 0) == 0x00) {
      /* Leading zeros */
      return QCBOR_ERR_NOT_PREFERRED_BIGNUM;
   }

   if(BigNum.len <= 8) {
      /* Could have been encoded as type 0 or 1 */
      return QCBOR_ERR_NOT_PREFERRED_BIGNUM;
   }

   return QCBOR_SUCCESS;
}
#else
    /* Defined as degenerate inline function */
#endif /* ! QCBOR_DISABLE_DECODE_CONFORMANCE */


/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_BigNumTagCB(QCBORDecodeContext *pDecodeCtx,
                        void               *pTagDecodersContext,
                        uint64_t            uTagNumber,
                        QCBORItem          *pDecodedItem)
{
   (void)pTagDecodersContext;

   if(pDecodedItem->uDataType != QCBOR_TYPE_BYTE_STRING) {
      return QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT;
   }

   if(uTagNumber == CBOR_TAG_POS_BIGNUM) {
      pDecodedItem->uDataType = QCBOR_TYPE_POSBIGNUM;
   } else {
      pDecodedItem->uDataType = QCBOR_TYPE_NEGBIGNUM;
   }

   if(pDecodeCtx->uDecodeMode & QCBOR_DECODE_MODE_ONLY_PREFERRED_PLUS_BIG_NUMBERS) {
      QCBORError uErr = QCBOR_Private_BigNumConformance(pDecodedItem->val.bigNum);
      if(uErr) {
         return uErr;
      }
   }

   return QCBOR_SUCCESS;
}


/* Table of CBOR tags whose content is either a text string or a byte
 * string. The table maps the CBOR tag to the QCBOR type. The high-bit
 * of uQCBORtype indicates the content should be a byte string rather
 * than a text string. */
struct StringTagMapEntry {
   uint16_t uTagNumber;
   uint8_t  uQCBORtype;
};

#define IS_BYTE_STRING_BIT 0x80
#define QCBOR_TYPE_MASK   ~IS_BYTE_STRING_BIT

static const struct StringTagMapEntry QCBOR_Private_StringTagMap[] = {
   {CBOR_TAG_DATE_STRING,   QCBOR_TYPE_DATE_STRING},
   {CBOR_TAG_DAYS_STRING,   QCBOR_TYPE_DAYS_STRING},
   {CBOR_TAG_CBOR,          QBCOR_TYPE_WRAPPED_CBOR | IS_BYTE_STRING_BIT},
   {CBOR_TAG_URI,           QCBOR_TYPE_URI},
   {CBOR_TAG_B64URL,        QCBOR_TYPE_BASE64URL},
   {CBOR_TAG_B64,           QCBOR_TYPE_BASE64},
   {CBOR_TAG_REGEX,         QCBOR_TYPE_REGEX},
   {CBOR_TAG_BIN_UUID,      QCBOR_TYPE_UUID                  | IS_BYTE_STRING_BIT},
   {CBOR_TAG_CBOR_SEQUENCE, QBCOR_TYPE_WRAPPED_CBOR_SEQUENCE | IS_BYTE_STRING_BIT},
   {CBOR_TAG_INVALID16,     QCBOR_TYPE_NONE}
};

/* Public function; see qcbor_tag_decode.h */
QCBORError
QCBORDecode_StringsTagCB(QCBORDecodeContext *pDecodeCtx,
                         void               *pTagDecodersContext,
                         uint64_t            uTagNumber,
                         QCBORItem          *pDecodedItem)
{
   (void)pDecodeCtx;
   (void)pTagDecodersContext;

   int uIndex;
   for(uIndex = 0; QCBOR_Private_StringTagMap[uIndex].uTagNumber != CBOR_TAG_INVALID16; uIndex++) {
      if(QCBOR_Private_StringTagMap[uIndex].uTagNumber == uTagNumber) {
         break;
      }
   }

   const uint8_t uQCBORType = QCBOR_Private_StringTagMap[uIndex].uQCBORtype;
   if(uQCBORType == QCBOR_TYPE_NONE) {
      /* repurpose this error to mean not handled here */
      return QCBOR_ERR_UNSUPPORTED;
   }

   uint8_t uExpectedType = QCBOR_TYPE_TEXT_STRING;
   if(uQCBORType & IS_BYTE_STRING_BIT) {
      uExpectedType = QCBOR_TYPE_BYTE_STRING;
   }

   if(pDecodedItem->uDataType != uExpectedType) {
      /* It's the arrays and maps that are unrecoverable because
       * they are not consumed here. Since this is just an error
       * condition, no extra code is added here to make the error
       * recoverable for non-arrays and maps like strings. */
      return QCBOR_ERR_UNRECOVERABLE_TAG_CONTENT;
   }

   pDecodedItem->uDataType = (uint8_t)(uQCBORType & QCBOR_TYPE_MASK);
   return QCBOR_SUCCESS;
}




#ifndef QCBOR_DISABLE_TAGS

/* Public data structure; see qcbor_tag_decode.h */
const struct QCBORTagDecoderEntry QCBORDecode_TagDecoderTablev1[] = {
   {CBOR_TAG_DATE_STRING,      QCBORDecode_StringsTagCB},
   {CBOR_TAG_DATE_EPOCH,       QCBORDecode_DateEpochTagCB},
   {CBOR_TAG_DAYS_STRING,      QCBORDecode_StringsTagCB},
   {CBOR_TAG_POS_BIGNUM,       QCBORDecode_BigNumTagCB},
   {CBOR_TAG_NEG_BIGNUM,       QCBORDecode_BigNumTagCB},
   {CBOR_TAG_CBOR,             QCBORDecode_StringsTagCB},
   {CBOR_TAG_URI,              QCBORDecode_StringsTagCB},
   {CBOR_TAG_B64URL,           QCBORDecode_StringsTagCB},
   {CBOR_TAG_B64,              QCBORDecode_StringsTagCB},
   {CBOR_TAG_REGEX,            QCBORDecode_StringsTagCB},
   {CBOR_TAG_BIN_UUID,         QCBORDecode_StringsTagCB},
   {CBOR_TAG_CBOR_SEQUENCE,    QCBORDecode_StringsTagCB},
   {CBOR_TAG_MIME,             QCBORDecode_MIMETagCB},
   {CBOR_TAG_BINARY_MIME,      QCBORDecode_MIMETagCB},
#ifndef QCBOR_DISABLE_EXP_AND_MANTISSA
   {CBOR_TAG_BIGFLOAT,         QCBORDecode_ExpMantissaTagCB},
   {CBOR_TAG_DECIMAL_FRACTION, QCBORDecode_ExpMantissaTagCB},
#endif /* ! QCBOR_DISABLE_EXP_AND_MANTISSA */
   {CBOR_TAG_DAYS_EPOCH,       QCBORDecode_DaysEpochTagCB},
   {CBOR_TAG_INVALID64,        NULL},
};

#endif /* ! QCBOR_DISABLE_TAGS */
