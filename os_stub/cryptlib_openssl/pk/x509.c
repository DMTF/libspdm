/**
 *  Copyright Notice:
 *  Copyright 2021-2027 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/** @file
 * X.509 Certificate Handler Wrapper Implementation.
 **/

#include <stdarg.h>
#include "internal_crypt_lib.h"
#include "key_context.h"
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/asn1.h>
#include <openssl/rsa.h>

#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/bio.h>

/*see link:"https://man.openbsd.org/ASN1_get_object.3" */
#define OPENSSL_ASN1_ERROR_MASK 0x80

/**
 * Retrieve the tag and length of the tag.
 *
 * @param ptr      The position in the ASN.1 data
 * @param end      end of data
 * @param length   The variable that will receive the length
 * @param tag      The expected tag
 *
 * @retval      true   Get tag successful
 * @retval      FALSe  Failed to get tag or tag not match
 **/
bool libspdm_asn1_get_tag(uint8_t **ptr, const uint8_t *end, size_t *length,
                          uint32_t tag)
{
    const uint8_t *ptr_old;
    int32_t obj_tag;
    int32_t obj_class;
    long obj_length;
    int32_t ret;

    /* Save ptr position*/

    ptr_old = *ptr;

    /*when there is no object, return false*/
    if ((*ptr) == end) {
        return false;
    }

    ret = ASN1_get_object((const uint8_t **)(size_t)ptr, &obj_length, &obj_tag, &obj_class,
                          (int32_t)(end - (*ptr)));
    /* Either a primitive encoding with a valid tag and definite length, but the content octets won't fit into omax, or parsing failed. */
    if (ret & OPENSSL_ASN1_ERROR_MASK) {
        return false;
    }

    if (obj_tag == (int32_t)(tag & LIBSPDM_CRYPTO_ASN1_TAG_VALUE_MASK) &&
        obj_class == (int32_t)(tag & LIBSPDM_CRYPTO_ASN1_TAG_CLASS_MASK)) {
        *length = (size_t)obj_length;
        return true;
    } else {

        /* if doesn't match tag, restore ptr to origin ptr*/

        *ptr = (uint8_t *)(size_t)ptr_old;
        return false;
    }
}

#if LIBSPDM_CERT_PARSE_SUPPORT

/*buffer size to store subject object*/
#define MAX_SBUJECT_NAME_LEN 0x100

/* OID*/
#define OID_EXT_KEY_USAGE     { 0x55, 0x1D, 0x25 }
#define OID_BASIC_CONSTRAINTS { 0x55, 0x1D, 0x13 }

static const uint8_t m_libspdm_oid_ext_key_usage[] = OID_EXT_KEY_USAGE;
static const uint8_t m_libspdm_oid_basic_constraints[] = OID_BASIC_CONSTRAINTS;

/**
 * Construct a X509 object from DER-encoded certificate data.
 *
 * If cert is NULL, then return false.
 * If single_x509_cert is NULL, then return false.
 *
 * @param[in]  cert            Pointer to the DER-encoded certificate data.
 * @param[in]  cert_size        The size of certificate data in bytes.
 * @param[out] single_x509_cert  The generated X509 object.
 *
 * @retval     true            The X509 object generation succeeded.
 * @retval     false           The operation failed.
 *
 **/
bool libspdm_x509_construct_certificate(const uint8_t *cert, size_t cert_size,
                                        uint8_t **single_x509_cert)
{
    X509 *x509_cert;
    const uint8_t *temp;


    /* Check input parameters.*/

    if (cert == NULL || single_x509_cert == NULL || cert_size > INT_MAX) {
        return false;
    }


    /* Read DER-encoded X509 Certificate and Construct X509 object.*/

    temp = cert;
    x509_cert = d2i_X509(NULL, &temp, (long)cert_size);
    if (x509_cert == NULL) {
        return false;
    }

    *single_x509_cert = (uint8_t *)x509_cert;

    return true;
}

/**
 * Construct a X509 stack object from a list of DER-encoded certificate data.
 *
 * If x509_stack is NULL, then return false.
 * If this interface is not supported, then return false.
 *
 * @param[in, out]  x509_stack  On input, pointer to an existing or NULL X509 stack object.
 *                            On output, pointer to the X509 stack object with new
 *                            inserted X509 certificate.
 * @param[in]       args       va_list marker for the variable argument list.
 *                            A list of DER-encoded single certificate data followed
 *                            by certificate size. A NULL terminates the list. The
 *                            pairs are the arguments to libspdm_x509_construct_certificate().
 *
 * @retval     true            The X509 stack construction succeeded.
 * @retval     false           The construction operation failed.
 * @retval     false           This interface is not supported.
 *
 **/
bool libspdm_x509_construct_certificate_stack_v(uint8_t **x509_stack,
                                                va_list args)
{
    uint8_t *cert;
    size_t cert_size;
    X509 *x509_cert;
    STACK_OF(X509) * cert_stack;
    bool res;

    /* Check input parameters.*/

    if (x509_stack == NULL) {
        return false;
    }

    /* An empty list is not an error.*/

    res = true;


    /* Initialize X509 stack object.*/

    cert_stack = (STACK_OF(X509) *)(*x509_stack);
    if (cert_stack == NULL) {
        cert_stack = sk_X509_new_null();
        if (cert_stack == NULL) {
            return false;
        }
    }

    for (;;) {

        /* If cert is NULL, then it is the end of the list.*/

        cert = va_arg(args, uint8_t *);
        if (cert == NULL) {
            break;
        }

        cert_size = va_arg(args, size_t);
        if (cert_size == 0) {
            break;
        }


        /* Construct X509 Object from the given DER-encoded certificate data.*/

        x509_cert = NULL;
        res = libspdm_x509_construct_certificate((const uint8_t *)cert, cert_size,
                                                 (uint8_t **)&x509_cert);
        if (!res) {
            if (x509_cert != NULL) {
                X509_free(x509_cert);
            }
            break;
        }


        /* Insert the new X509 object into X509 stack object.*/

        res = sk_X509_push(cert_stack, x509_cert);
        if (!res) {
            X509_free(x509_cert);
            break;
        }
    }

    if (res) {
        *x509_stack = (uint8_t *)cert_stack;
    } else if (*x509_stack == NULL) {

        /* Free only a stack created here, as the caller owns any stack that it passed in.*/

        sk_X509_pop_free(cert_stack, X509_free);
    }

    return res;
}

/**
 * Construct a X509 stack object from a list of DER-encoded certificate data.
 *
 * If x509_stack is NULL, then return false.
 *
 * @param[in, out]  x509_stack  On input, pointer to an existing or NULL X509 stack object.
 *                            On output, pointer to the X509 stack object with new
 *                            inserted X509 certificate.
 * @param           ...        A list of DER-encoded single certificate data followed
 *                            by certificate size. A NULL terminates the list. The
 *                            pairs are the arguments to libspdm_x509_construct_certificate().
 *
 * @retval     true            The X509 stack construction succeeded.
 * @retval     false           The construction operation failed.
 *
 **/
bool libspdm_x509_construct_certificate_stack(uint8_t **x509_stack, ...)
{
    va_list args;
    bool result;

    va_start(args, x509_stack);
    result = libspdm_x509_construct_certificate_stack_v(x509_stack, args);
    va_end(args);
    return result;
}

/**
 * Release the specified X509 object.
 *
 * If x509_cert is NULL, then return false.
 *
 * @param[in]  x509_cert  Pointer to the X509 object to be released.
 *
 **/
void libspdm_x509_free(void *x509_cert)
{

    /* Check input parameters.*/

    if (x509_cert == NULL) {
        return;
    }


    /* Free OpenSSL X509 object.*/

    X509_free((X509 *)x509_cert);
}

/**
 * Release the specified X509 stack object.
 *
 * If x509_stack is NULL, then return false.
 *
 * @param[in]  x509_stack  Pointer to the X509 stack object to be released.
 *
 **/
void libspdm_x509_stack_free(void *x509_stack)
{

    /* Check input parameters.*/

    if (x509_stack == NULL) {
        return;
    }


    /* Free OpenSSL X509 stack object.*/

    sk_X509_pop_free((STACK_OF(X509) *) x509_stack, X509_free);
}

/**
 * Retrieve the subject bytes from one X.509 certificate.
 *
 * @param[in]      cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[out]     cert_subject  Pointer to the retrieved certificate subject bytes.
 * @param[in, out] subject_size  The size in bytes of the cert_subject buffer on input,
 *                             and the size of buffer returned cert_subject on output.
 *
 * If cert is NULL, then return false.
 * If subject_size is NULL, then return false.
 *
 * @retval  true   If the subject_size is not equal 0. The certificate subject retrieved successfully.
 * @retval  true   If the subject_size is equal 0. The certificate parse successful. But the cert doesn't have subject.
 * @retval  false  If the subject_size is not equal 0. The certificate subject retrieved successfully.But the subject_size is too small for the result.
 * @retval  false  If the subject_size is equal 0. Invalid certificate.
 **/
bool libspdm_x509_get_subject_name(const uint8_t *cert, size_t cert_size,
                                   uint8_t *cert_subject,
                                   size_t *subject_size)
{
    bool res;
    X509 *x509_cert;
    const X509_NAME *x509_name;
    int32_t ret;
    size_t x509_name_size;

    /* Check input parameters.*/
    if (cert == NULL || cert == 0 || subject_size == NULL) {
        if (subject_size != NULL) {
            *subject_size = 0;
        }
        return false;
    }

    x509_cert = NULL;

    /* Read DER-encoded X509 Certificate and Construct X509 object.*/
    res = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!res)) {
        *subject_size = 0;
        res = false;
        goto done;
    }

    res = false;

    /* Retrieve subject name from certificate object.*/
    x509_name = X509_get_subject_name(x509_cert);
    if (x509_name == NULL) {
        *subject_size = 0;
        res = true;
        goto done;
    }

    ret = i2d_X509_NAME(x509_name, NULL);
    if (ret <= 0) {
        *subject_size = 0;
        goto done;
    }
    x509_name_size = (size_t)ret;
    if (*subject_size < x509_name_size) {
        *subject_size = x509_name_size;
        goto done;
    }
    *subject_size = x509_name_size;
    if (cert_subject != NULL) {
        i2d_X509_NAME(x509_name, &cert_subject);
        res = true;
    }

done:

    /* Release Resources.*/
    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return res;
}

/**
 * Retrieve a string from one X.509 certificate base on the request_nid.
 *
 * @param[in]      x509_name         X509 name
 * @param[in]      request_nid      NID of string to obtain
 * @param[out]     common_name       buffer to contain the retrieved certificate common
 *                                 name string (UTF8). At most common_name_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  common_name_size   The size in bytes of the common_name buffer on input,
 *                                 and the size of buffer returned common_name on output.
 *                                 If common_name is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate common_name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If common_name_size is NULL.
 *                                 If common_name is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no NID name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the common_name is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool
libspdm_internal_x509_get_nid_name(const X509_NAME *x509_name, const int32_t request_nid,
                                   char *common_name,
                                   size_t *common_name_size)
{
    bool status;
    int32_t index;
    int length;
    const X509_NAME_ENTRY *entry;
    const ASN1_STRING *entry_data;
    uint8_t *utf8_name;
    size_t common_name_capacity;

    status = false;
    utf8_name = NULL;


    /* Check input parameters.*/

    if (x509_name == NULL || (common_name_size == NULL)) {
        return false;
    }
    if ((common_name != NULL) && (*common_name_size == 0)) {
        return false;
    }


    /* Retrieve the string from X.509 Subject base on the request_nid*/

    index = X509_NAME_get_index_by_NID(x509_name, request_nid, -1);
    if (index < 0) {

        /* No request_nid name entry exists in X509_NAME object*/

        *common_name_size = 0;
        status = false;
        goto done;
    }

    entry = X509_NAME_get_entry(x509_name, index);
    if (entry == NULL) {

        /* Fail to retrieve name entry data*/

        *common_name_size = 0;
        status = false;
        goto done;
    }

    entry_data = X509_NAME_ENTRY_get_data(entry);

    length = ASN1_STRING_to_UTF8(&utf8_name, entry_data);
    if (length < 0) {

        /* Fail to convert the name string*/

        *common_name_size = 0;
        status = false;
        goto done;
    }

    if (common_name == NULL) {
        *common_name_size = length + 1;
        status = false;
    } else {
        common_name_capacity = *common_name_size;
        *common_name_size =
            LIBSPDM_MIN((size_t)length, *common_name_size - 1) + 1;
        libspdm_copy_mem(common_name, common_name_capacity,
                         utf8_name, *common_name_size - 1);
        common_name[*common_name_size - 1] = '\0';
        status = true;
    }

done:

    /* Release Resources.*/

    if (utf8_name != NULL) {
        OPENSSL_free(utf8_name);
    }

    return status;
}

/**
 * Retrieve a string from one X.509 certificate base on the request_nid.
 *
 * @param[in]      x509_name         x509_name Struct
 * @param[in]      request_nid      NID of string to obtain
 * @param[out]     common_name       buffer to contain the retrieved certificate common
 *                                 name string (UTF8). At most common_name_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  common_name_size   The size in bytes of the common_name buffer on input,
 *                                 and the size of buffer returned common_name on output.
 *                                 If common_name is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate common_name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If common_name_size is NULL.
 *                                 If common_name is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no NID name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the common_name is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool
libspdm_internal_x509_get_subject_nid_name(const uint8_t *cert, size_t cert_size,
                                           const int32_t request_nid, char *common_name,
                                           size_t *common_name_size)
{
    bool status;
    X509 *x509_cert;
    const X509_NAME *x509_name;

    status = false;
    x509_cert = NULL;

    if (cert == NULL || cert_size == 0) {
        goto done;
    }


    /* Read DER-encoded X509 Certificate and Construct X509 object.*/

    status = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!status)) {

        /* Invalid X.509 Certificate*/

        status = false;
        goto done;
    }

    status = false;


    /* Retrieve subject name from certificate object.*/

    x509_name = X509_get_subject_name(x509_cert);
    if (x509_name == NULL) {

        /* Fail to retrieve subject name content*/

        goto done;
    }

    status = libspdm_internal_x509_get_nid_name(x509_name, request_nid, common_name,
                                                common_name_size);

done:

    /* Release Resources.*/

    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }
    return status;
}

/**
 * Retrieve a string from one X.509 certificate base on the request_nid.
 *
 * @param[in]      x509_name         X509 Struct
 * @param[in]      request_nid      NID of string to obtain
 * @param[out]     common_name       buffer to contain the retrieved certificate common
 *                                 name string (UTF8). At most common_name_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  common_name_size   The size in bytes of the common_name buffer on input,
 *                                 and the size of buffer returned common_name on output.
 *                                 If common_name is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate common_name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If common_name_size is NULL.
 *                                 If common_name is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no NID name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the common_name is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool
libspdm_internal_x509_get_issuer_nid_name(const uint8_t *cert, size_t cert_size,
                                          const int32_t request_nid, char *common_name,
                                          size_t *common_name_size)
{
    bool status;
    X509 *x509_cert;
    const X509_NAME *x509_name;

    status = false;
    x509_cert = NULL;

    if (cert == NULL || cert_size == 0) {
        goto done;
    }


    /* Read DER-encoded X509 Certificate and Construct X509 object.*/

    status = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!status)) {

        /* Invalid X.509 Certificate*/

        status = false;
        goto done;
    }

    status = false;


    /* Retrieve subject name from certificate object.*/

    x509_name = X509_get_issuer_name(x509_cert);
    if (x509_name == NULL) {

        /* Fail to retrieve subject name content*/

        goto done;
    }

    status = libspdm_internal_x509_get_nid_name(x509_name, request_nid, common_name,
                                                common_name_size);

done:

    /* Release Resources.*/

    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }
    return status;
}

/**
 * Retrieve the common name (CN) string from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     common_name       buffer to contain the retrieved certificate common
 *                                 name string. At most common_name_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  common_name_size   The size in bytes of the common_name buffer on input,
 *                                 and the size of buffer returned common_name on output.
 *                                 If common_name is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate common_name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If common_name_size is NULL.
 *                                 If common_name is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no common_name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the common_name is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool libspdm_x509_get_common_name(const uint8_t *cert, size_t cert_size,
                                  char *common_name,
                                  size_t *common_name_size)
{
    return libspdm_internal_x509_get_subject_nid_name(
        cert, cert_size, NID_commonName, common_name, common_name_size);
}

/**
 * Retrieve the organization name (O) string from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     name_buffer       buffer to contain the retrieved certificate organization
 *                                 name string. At most name_buffer_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  name_buffer_size   The size in bytes of the name buffer on input,
 *                                 and the size of buffer returned name on output.
 *                                 If name_buffer is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate Organization name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If name_buffer_size is NULL.
 *                                 If name_buffer is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no Organization name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the name_buffer is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool
libspdm_x509_get_organization_name(const uint8_t *cert, size_t cert_size,
                                   char *name_buffer,
                                   size_t *name_buffer_size)
{
    return libspdm_internal_x509_get_subject_nid_name(cert, cert_size,
                                                      NID_organizationName,
                                                      name_buffer,
                                                      name_buffer_size);
}

/**
 * Retrieve the version from one X.509 certificate.
 *
 * If cert is NULL, then return false.
 * If cert_size is 0, then return false.
 * If this interface is not supported, then return false.
 *
 * @param[in]      cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[out]     version      Pointer to the retrieved version integer.
 *
 * @retval RETURN_SUCCESS           The certificate version retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If  cert is NULL or cert_size is Zero.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool libspdm_x509_get_version(const uint8_t *cert, size_t cert_size,
                              size_t *version)
{
    bool status;
    X509 *x509_cert;

    x509_cert = NULL;
    status = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!status)) {

        /* Invalid X.509 Certificate*/

        status = false;
    }

    if (status) {
        *version = X509_get_version(x509_cert);
    }

    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }
    return status;
}

/**
 * Retrieve the serialNumber from one X.509 certificate.
 *
 * If cert is NULL, then return false.
 * If cert_size is 0, then return false.
 * If this interface is not supported, then return false.
 *
 * @param[in]      cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[out]     serial_number  Pointer to the retrieved certificate serial_number bytes.
 * @param[in, out] serial_number_size  The size in bytes of the serial_number buffer on input,
 *                             and the size of buffer returned serial_number on output.
 *
 * @retval RETURN_SUCCESS           The certificate serialNumber retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL or cert_size is Zero.
 *                                 If serial_number_size is NULL.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no serial_number exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the serial_number is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 serial_number_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 **/
bool libspdm_x509_get_serial_number(const uint8_t *cert, size_t cert_size,
                                    uint8_t *serial_number,
                                    size_t *serial_number_size)
{
    X509 *x509_cert;
    ASN1_INTEGER *asn1_integer;
    bool status;

    status = false;


    /* Check input parameters.*/

    if (cert == NULL || serial_number_size == NULL) {
        return status;
    }

    x509_cert = NULL;


    /* Read DER-encoded X509 Certificate and Construct X509 object.*/

    status = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!status)) {
        *serial_number_size = 0;
        status = false;
        goto done;
    }


    /* Retrieve subject name from certificate object.*/

    asn1_integer = X509_get_serialNumber(x509_cert);
    if (asn1_integer == NULL) {
        *serial_number_size = 0;
        status = false;
        goto done;
    }

    if (*serial_number_size < ASN1_STRING_get_length(asn1_integer)) {
        *serial_number_size = ASN1_STRING_get_length(asn1_integer);
        status = false;
        goto done;
    }

    if (serial_number != NULL) {
        libspdm_copy_mem(serial_number, *serial_number_size,
                         ASN1_STRING_get0_data(asn1_integer),
                         ASN1_STRING_get_length(asn1_integer));
        status = true;
    }
    *serial_number_size = ASN1_STRING_get_length(asn1_integer);

done:

    /* Release Resources.*/

    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return status;
}

/**
 * Retrieve the issuer bytes from one X.509 certificate.
 *
 * If cert is NULL, then return false.
 * If issuer_size is NULL, then return false.
 * If this interface is not supported, then return false.
 *
 * @param[in]      cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[out]     cert_issuer  Pointer to the retrieved certificate subject bytes.
 * @param[in, out] issuer_size  The size in bytes of the cert_issuer buffer on input,
 *                             and the size of buffer returned cert_issuer on output.
 *
 * @retval  true   If the issuer_size is not equal 0. The certificate issuer retrieved successfully.
 * @retval  true   If the issuer_size is equal 0. The certificate parse successful. But the cert doesn't have issuer.
 * @retval  false  If the issuer_size is not equal 0. The certificate issuer retrieved successfully. But the issuer_size is too small for the result.
 * @retval  false  If the issuer_size is equal 0. Invalid certificate.
 *
 **/
bool libspdm_x509_get_issuer_name(const uint8_t *cert, size_t cert_size,
                                  uint8_t *cert_issuer,
                                  size_t *issuer_size)
{
    bool res;
    X509 *x509_cert;
    const X509_NAME *x509_name;
    int32_t ret;
    size_t x509_name_size;

    /* Check input parameters.*/
    if (cert == NULL || cert_size == 0 || issuer_size == NULL) {
        if (issuer_size != NULL) {
            *issuer_size = 0;
        }
        return false;
    }

    x509_cert = NULL;

    /* Read DER-encoded X509 Certificate and Construct X509 object.*/
    res = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!res)) {
        res = false;
        *issuer_size = 0;
        goto done;
    }

    res = false;

    /* Retrieve issuer name from certificate object.*/
    x509_name = X509_get_issuer_name(x509_cert);
    if (x509_name == NULL) {
        *issuer_size = 0;
        res = true;
        goto done;
    }

    ret = i2d_X509_NAME(x509_name, NULL);
    if (ret <= 0) {
        *issuer_size = 0;
        goto done;
    }
    x509_name_size = (size_t)ret;
    if (*issuer_size < x509_name_size) {
        *issuer_size = x509_name_size;
        goto done;
    }
    *issuer_size = x509_name_size;
    if (cert_issuer != NULL) {
        i2d_X509_NAME(x509_name, &cert_issuer);
        res = true;
    }

done:

    /* Release Resources.*/
    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return res;
}

/**
 * Retrieve the issuer common name (CN) string from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     common_name       buffer to contain the retrieved certificate issuer common
 *                                 name string. At most common_name_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  common_name_size   The size in bytes of the common_name buffer on input,
 *                                 and the size of buffer returned common_name on output.
 *                                 If common_name is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate Issuer common_name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If common_name_size is NULL.
 *                                 If common_name is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no common_name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the common_name is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool
libspdm_x509_get_issuer_common_name(const uint8_t *cert, size_t cert_size,
                                    char *common_name,
                                    size_t *common_name_size)
{
    return libspdm_internal_x509_get_issuer_nid_name(
        cert, cert_size, NID_commonName, common_name, common_name_size);
}

/**
 * Retrieve the issuer organization name (O) string from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     name_buffer       buffer to contain the retrieved certificate issuer organization
 *                                 name string. At most name_buffer_size bytes will be
 *                                 written and the string will be null terminated. May be
 *                                 NULL in order to determine the size buffer needed.
 * @param[in,out]  name_buffer_size   The size in bytes of the name buffer on input,
 *                                 and the size of buffer returned name on output.
 *                                 If name_buffer is NULL then the amount of space needed
 *                                 in buffer (including the final null) is returned.
 *
 * @retval RETURN_SUCCESS           The certificate issuer Organization name retrieved successfully.
 * @retval RETURN_INVALID_PARAMETER If cert is NULL.
 *                                 If name_buffer_size is NULL.
 *                                 If name_buffer is not NULL and *common_name_size is 0.
 *                                 If Certificate is invalid.
 * @retval RETURN_NOT_FOUND         If no Organization name entry exists.
 * @retval RETURN_BUFFER_TOO_SMALL  If the name_buffer is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 common_name_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 *
 **/
bool
libspdm_x509_get_issuer_orgnization_name(const uint8_t *cert, size_t cert_size,
                                         char *name_buffer,
                                         size_t *name_buffer_size)
{
    return libspdm_internal_x509_get_issuer_nid_name(cert, cert_size,
                                                     NID_organizationName,
                                                     name_buffer, name_buffer_size);
}

/**
 * Retrieve the signature algorithm from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     oid              signature algorithm Object identifier buffer.
 * @param[in,out]  oid_size          signature algorithm Object identifier buffer size
 *
 * @retval  true    if the oid_size is equal 0, the cert parse successfully, but cert doesn't have signature algo.
 * @retval  true    if the oid_size is not equal 0, the cert parse and get signature algo successfully.
 * @retval  false   if the oid_size is equal 0, the cert parse failed.
 * @retval  false   if the oid_size is not equal 0, the cert parse and get signature algo successfully, but the input buffer size is small.
 **/
bool libspdm_x509_get_signature_algorithm(const uint8_t *cert,
                                          size_t cert_size, uint8_t *oid,
                                          size_t *oid_size)
{
    bool status;
    X509 *x509_cert;
    int nid;
    ASN1_OBJECT *asn1_obj;
    size_t obj_length;

    /* Check input parameters.*/
    if (cert == NULL || cert_size == 0 || oid_size == NULL) {
        if (oid_size != NULL) {
            *oid_size = 0;
        }
        return false;
    }

    x509_cert = NULL;
    status = false;

    /* Read DER-encoded X509 Certificate and Construct X509 object.*/
    status = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!status)) {
        status = false;
        *oid_size = 0;
        goto done;
    }

    /* Retrieve subject name from certificate object.*/
    nid = X509_get_signature_nid(x509_cert);
    if (nid == NID_undef) {
        *oid_size = 0;
        status = true;
        goto done;
    }
    asn1_obj = OBJ_nid2obj(nid);
    if (asn1_obj == NULL) {
        *oid_size = 0;
        status = false;
        goto done;
    }

    obj_length = OBJ_length(asn1_obj);
    if (*oid_size < obj_length) {
        *oid_size = obj_length;
        status = false;
        goto done;
    }
    if (oid != NULL) {
        libspdm_copy_mem(oid, *oid_size, OBJ_get0_data(asn1_obj), obj_length);
    }
    *oid_size = obj_length;
    status = true;

done:

    /* Release Resources.*/
    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return status;
}

/* A date_time object is the DER encoding of an ASN1_TIME. Its size is not given to
 * libspdm_x509_compare_date_time, so recover it from the TLV header, whose length is always in the
 * short form for a time value. */
static bool libspdm_asn1_time_der_size(const uint8_t *der, size_t *der_size)
{
    if ((der[0] != V_ASN1_UTCTIME) && (der[0] != V_ASN1_GENERALIZEDTIME)) {
        return false;
    }
    if ((der[1] & 0x80) != 0) {
        return false;
    }
    *der_size = 2 + (size_t)der[1];
    return true;
}

/**
 * Retrieve the Validity from one X.509 certificate
 *
 * If cert is NULL, then return false.
 * If CertIssuerSize is NULL, then return false.
 * If this interface is not supported, then return false.
 *
 * @param[in]      cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[out]     from         notBefore Pointer to date_time object.
 * @param[in,out]  from_size     notBefore date_time object size.
 * @param[out]     to           notAfter Pointer to date_time object.
 * @param[in,out]  to_size       notAfter date_time object size.
 *
 * Note: libspdm_x509_compare_date_time to compare date_time object
 *      x509SetDateTime to get a date_time object from a date_time_str
 *
 * @retval  true   The certificate Validity retrieved successfully.
 * @retval  false  Invalid certificate, or Validity retrieve failed.
 * @retval  false  This interface is not supported.
 **/
bool libspdm_x509_get_validity(const uint8_t *cert, size_t cert_size,
                               uint8_t *from, size_t *from_size, uint8_t *to,
                               size_t *to_size)
{
    bool res;
    X509 *x509_cert;
    const ASN1_TIME *f_time;
    const ASN1_TIME *t_time;
    size_t t_size;
    size_t f_size;
    uint8_t *ptr;
    int ret;

    /* Check input parameters.*/
    if (cert == NULL || from_size == NULL || to_size == NULL ||
        cert_size == 0) {
        if (from_size != NULL) {
            *from_size = 0;
        }
        if (to_size != NULL) {
            *to_size = 0;
        }
        return false;
    }

    x509_cert = NULL;
    res = false;

    /* Read DER-encoded X509 Certificate and Construct X509 object.*/
    res = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!res)) {
        *from_size = 0;
        *to_size = 0;
        res = false;
        goto done;
    }

    /* Retrieve Validity from/to from certificate object.*/
    f_time = X509_get0_notBefore(x509_cert);
    t_time = X509_get0_notAfter(x509_cert);

    if (f_time == NULL || t_time == NULL) {
        *from_size = 0;
        *to_size = 0;
        res = true;
        goto done;
    }

    ret = i2d_ASN1_TIME(f_time, NULL);
    if (ret <= 0) {
        *from_size = 0;
        *to_size = 0;
        res = false;
        goto done;
    }
    f_size = (size_t)ret;
    if (*from_size < f_size) {
        *from_size = f_size;
        res = false;
        goto done;
    }
    if (from != NULL) {
        ptr = from;
        if (i2d_ASN1_TIME(f_time, &ptr) <= 0) {
            res = false;
            goto done;
        }
    }
    *from_size = f_size;

    ret = i2d_ASN1_TIME(t_time, NULL);
    if (ret <= 0) {
        *to_size = 0;
        res = false;
        goto done;
    }
    t_size = (size_t)ret;
    if (*to_size < t_size) {
        *to_size = t_size;
        res = false;
        goto done;
    }
    if (to != NULL) {
        ptr = to;
        if (i2d_ASN1_TIME(t_time, &ptr) <= 0) {
            res = false;
            goto done;
        }
    }
    *to_size = t_size;

    res = true;

done:

    /* Release Resources.*/
    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return res;
}

/**
 * format a date_time object into DataTime buffer
 *
 * If date_time_str is NULL, then return false.
 * If date_time_size is NULL, then return false.
 * If this interface is not supported, then return false.
 *
 * @param[in]      date_time_str      date_time string like YYYYMMDDhhmmssZ
 *                                 Ref: https://www.w3.org/TR/NOTE-datetime
 *                                 Z stand for UTC time
 * @param[in,out]  date_time         Pointer to a date_time object.
 * @param[in,out]  date_time_size     date_time object buffer size.
 *
 * @retval RETURN_SUCCESS           The date_time object create successfully.
 * @retval RETURN_INVALID_PARAMETER If date_time_str is NULL.
 *                                 If date_time_size is NULL.
 *                                 If date_time is not NULL and *date_time_size is 0.
 *                                 If year month day hour minute second combination is invalid datetime.
 * @retval RETURN_BUFFER_TOO_SMALL  If the date_time is NULL. The required buffer size
 *                                 (including the final null) is returned in the
 *                                 date_time_size parameter.
 * @retval RETURN_UNSUPPORTED       The operation is not supported.
 **/
bool libspdm_x509_set_date_time(const char *date_time_str, void *date_time, size_t *date_time_size)
{
    bool status;
    int32_t ret;
    ASN1_TIME *dt;
    size_t d_size;
    uint8_t *ptr;

    dt = NULL;
    status = false;

    dt = ASN1_TIME_new();
    if (dt == NULL) {
        status = false;
        goto cleanup;
    }

    ret = ASN1_TIME_set_string_X509(dt, date_time_str);
    if (ret != 1) {
        status = false;
        goto cleanup;
    }

    ret = i2d_ASN1_TIME(dt, NULL);
    if (ret <= 0) {
        status = false;
        goto cleanup;
    }
    d_size = (size_t)ret;
    if (*date_time_size < d_size) {
        *date_time_size = d_size;
        status = false;
        goto cleanup;
    }
    if (date_time != NULL) {
        ptr = date_time;
        if (i2d_ASN1_TIME(dt, &ptr) <= 0) {
            status = false;
            goto cleanup;
        }
    }
    *date_time_size = d_size;
    status = true;

cleanup:
    if (dt != NULL) {
        ASN1_TIME_free(dt);
    }
    return status;
}

/**
 * Compare date_time1 object and date_time2 object.
 *
 * If date_time1 is NULL, then return -2.
 * If date_time2 is NULL, then return -2.
 * If date_time1 == date_time2, then return 0
 * If date_time1 > date_time2, then return 1
 * If date_time1 < date_time2, then return -1
 *
 * @param[in]      date_time1         Pointer to a date_time Object
 * @param[in]      date_time2         Pointer to a date_time Object
 *
 * @retval  0      If date_time1 == date_time2
 * @retval  1      If date_time1 > date_time2
 * @retval  -1     If date_time1 < date_time2
 **/
int32_t libspdm_x509_compare_date_time(const void *date_time1, const void *date_time2)
{
    ASN1_TIME *t1;
    ASN1_TIME *t2;
    const uint8_t *ptr;
    size_t size;
    int32_t ret;

    if ((date_time1 == NULL) || (date_time2 == NULL)) {
        return -2;
    }

    t1 = NULL;
    t2 = NULL;
    ret = -2;

    ptr = date_time1;
    if (!libspdm_asn1_time_der_size(ptr, &size)) {
        goto done;
    }
    t1 = d2i_ASN1_TIME(NULL, &ptr, (long)size);
    if (t1 == NULL) {
        goto done;
    }

    ptr = date_time2;
    if (!libspdm_asn1_time_der_size(ptr, &size)) {
        goto done;
    }
    t2 = d2i_ASN1_TIME(NULL, &ptr, (long)size);
    if (t2 == NULL) {
        goto done;
    }

    ret = (int32_t)ASN1_TIME_compare(t1, t2);

done:
    ASN1_TIME_free(t1);
    ASN1_TIME_free(t2);

    return ret;
}

/**
 * Retrieve the key usage from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     usage            key usage (LIBSPDM_CRYPTO_X509_KU_*)
 *
 * @retval  true   if the usage is no equal 0. The certificate key usage retrieved successfully.
 * @retval  true   if the usage is equal 0. The certificate parse successfully, but the cert doesn't have key usage.
 * @retval  false  Invalid certificate, or usage is NULL.
 **/
bool libspdm_x509_get_key_usage(const uint8_t *cert, size_t cert_size,
                                size_t *usage)
{
    bool res;
    X509 *x509_cert;

    /* Check input parameters.*/
    if (cert == NULL || cert_size == 0 || usage == NULL) {
        if (usage != NULL) {
            *usage = 0;
        }
        return false;
    }

    x509_cert = NULL;
    res = false;

    /* Read DER-encoded X509 Certificate and Construct X509 object.*/
    res = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!res)) {
        res = false;
        *usage = 0;
        goto done;
    }

    /* Retrieve key usage from certificate object.*/
    *usage = X509_get_key_usage(x509_cert);
    res = true;

done:

    /* Release Resources.*/
    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return res;
}

/**
 * Retrieve Extension data from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[in]      oid              Object identifier buffer
 * @param[in]      oid_size          Object identifier buffer size
 * @param[out]     extension_data    Extension bytes.
 * @param[in, out] extension_data_size Extension bytes size.
 *
 * @retval true   If the returned extension_data_size == 0, it means that cert and oid are valid, but the oid extension is not found;
 *                If the returned extension_data_size != 0, it means that cert and oid are valid, and the oid extension is found;
 * @retval false  If the returned extension_data_size == 0, it means that cert or oid are invalid;
 *                If the returned extension_data_size != 0, it means that cert and oid are valid, and the oid extension is found,
 *                                                          but the store buffer is too small.
 **/
bool libspdm_x509_get_extension_data(const uint8_t *cert, size_t cert_size,
                                     const uint8_t *oid, size_t oid_size,
                                     uint8_t *extension_data,
                                     size_t *extension_data_size)
{
    bool status;
    int i;
    X509 *x509_cert;
    const STACK_OF(X509_EXTENSION) * extensions;
    const ASN1_OBJECT *asn1_obj;
    const ASN1_OCTET_STRING *asn1_oct;
    X509_EXTENSION *ext;
    size_t obj_length;
    size_t oct_length;

    /* Check input parameters.*/

    if (cert == NULL || cert_size == 0 || oid == NULL || oid_size == 0 ||
        extension_data_size == NULL) {
        if (extension_data_size != NULL) {
            *extension_data_size = 0;
        }
        return false;
    }

    x509_cert = NULL;
    status = false;

    /* Read DER-encoded X509 Certificate and Construct X509 object.*/

    status = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if (!status) {
        *extension_data_size = 0;
        goto cleanup;
    }

    /* Retrieve extensions from certificate object.*/

    extensions = X509_get0_extensions(x509_cert);
    if (sk_X509_EXTENSION_num(extensions) <= 0) {
        *extension_data_size = 0;
        goto cleanup;
    }

    /* Traverse extensions*/

    status = false;
    asn1_oct = NULL;
    oct_length = 0;
    for (i = 0; i < sk_X509_EXTENSION_num(extensions); i++) {
        ext = sk_X509_EXTENSION_value(extensions, (int)i);
        if (ext == NULL) {
            continue;
        }
        asn1_obj = X509_EXTENSION_get_object(ext);
        if (asn1_obj == NULL) {
            continue;
        }
        asn1_oct = X509_EXTENSION_get_data(ext);
        if (asn1_oct == NULL) {
            continue;
        }

        obj_length = OBJ_length(asn1_obj);
        oct_length = ASN1_STRING_get_length(asn1_oct);

        if ((oid_size == obj_length) &&
            libspdm_consttime_is_mem_equal(OBJ_get0_data(asn1_obj), oid, oid_size)) {

            /* Extension Found*/

            status = true;
            break;
        }

        /* reset to 0 if not found */
        oct_length = 0;
    }

    if (status) {
        if (*extension_data_size < oct_length) {
            *extension_data_size = oct_length;
            status = false;
            goto cleanup;
        }
        if (extension_data != NULL) {
            libspdm_copy_mem(extension_data, *extension_data_size,
                             ASN1_STRING_get0_data(asn1_oct), oct_length);
        }
        *extension_data_size = oct_length;
    } else {
        /* the cert extension is found, but the oid extension is not found; */
        status = true;
        *extension_data_size = 0;
    }

cleanup:

    /* Release Resources.*/

    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    return status;
}

/**
 * Retrieve the Extended key usage from one X.509 certificate.
 *
 * @param[in]      cert             Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size         size of the X509 certificate in bytes.
 * @param[out]     usage            key usage bytes.
 * @param[in, out] usage_size        key usage buffer sizs in bytes.
 *
 * @retval true   If the returned usage_size == 0, it means that cert and oid are valid, but the Extended key usage is not found;
 *                If the returned usage_size != 0, it means that cert and oid are valid, and the Extended key usage is found;
 * @retval false  If the returned usage_size == 0, it means that cert or oid are invalid;
 *                If the returned usage_size != 0, it means that cert and oid are valid, and the Extended key usage is found,
 *                                                 but the store buffer is too small.
 **/
bool libspdm_x509_get_extended_key_usage(const uint8_t *cert,
                                         size_t cert_size, uint8_t *usage,
                                         size_t *usage_size)
{
    bool status;
    status = libspdm_x509_get_extension_data(cert, cert_size,
                                             m_libspdm_oid_ext_key_usage,
                                             sizeof(m_libspdm_oid_ext_key_usage), usage,
                                             usage_size);
    return status;
}

/**
 * Retrieve the basic constraints from one X.509 certificate.
 *
 * @param[in]      cert                     Pointer to the DER-encoded X509 certificate.
 * @param[in]      cert_size                size of the X509 certificate in bytes.
 * @param[out]     basic_constraints        basic constraints bytes.
 * @param[in, out] basic_constraints_size   basic constraints buffer sizs in bytes.
 *
 * @retval true   If the returned basic_constraints_size == 0, it means that cert and oid are valid, but the basic_constraints is not found;
 *                If the returned basic_constraints_size != 0, it means that cert and oid are valid, and the basic_constraints is found;
 * @retval false  If the returned basic_constraints_size == 0, it means that cert or oid are invalid;
 *                If the returned basic_constraints_size != 0, it means that cert and oid are valid, and the basic_constraints is found,
 *                                                             but the store buffer is too small.
 **/
bool libspdm_x509_get_extended_basic_constraints(const uint8_t *cert,
                                                 size_t cert_size,
                                                 uint8_t *basic_constraints,
                                                 size_t *basic_constraints_size)
{
    bool status;

    if (cert == NULL || cert_size == 0 || basic_constraints_size == NULL) {
        return false;
    }
    status = libspdm_x509_get_extension_data(cert, cert_size,
                                             m_libspdm_oid_basic_constraints,
                                             sizeof(m_libspdm_oid_basic_constraints),
                                             basic_constraints,
                                             basic_constraints_size);
    return status;
}

/**
 * Helper function to retrieve public key from X509 certificate.
 *
 * @param[in]  cert           Pointer to the DER-encoded X509 certificate.
 * @param[in]  cert_size      Size of the X509 certificate in bytes.
 * @param[out] pkey           Pointer to receive the EVP_PKEY.
 *
 * @retval  true   Public key was retrieved successfully.
 * @retval  false  Failed to retrieve public key.
 **/
static bool get_public_key_from_x509(const uint8_t *cert, size_t cert_size, EVP_PKEY **pkey)
{
    X509 *x509_cert = NULL;
    bool result = false;

    /* Construct X509 certificate from DER data */
    if (!libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert)) {
        return false;
    }

    if (x509_cert == NULL) {
        return false;
    }

    /* Extract public key from X509 certificate */
    *pkey = X509_get_pubkey(x509_cert);
    if (*pkey != NULL) {
        result = true;
    }

    X509_free(x509_cert);
    return result;
}

/**
 * Helper function to allocate and initialize a key context wrapper with duplicated EVP_PKEY.
 *
 * @param[in]  pkey           EVP_PKEY to wrap (will be duplicated).
 * @param[out] context        Pointer to receive the allocated context.
 *
 * @retval  true   Context was allocated successfully.
 * @retval  false  Failed to allocate context.
 **/
static bool allocate_key_context_with_dup(EVP_PKEY *pkey, void **context)
{
    libspdm_key_context *ctx;
    EVP_PKEY *pkey_dup;

    /* Duplicate the key (X509_get_pubkey returns a reference that shouldn't outlive X509) */
    pkey_dup = EVP_PKEY_dup(pkey);
    if (pkey_dup == NULL) {
        return false;
    }

    ctx = (libspdm_key_context *)malloc(sizeof(libspdm_key_context));
    if (ctx == NULL) {
        EVP_PKEY_free(pkey_dup);
        return false;
    }
    ctx->evp_pkey = pkey_dup;
    *context = ctx;
    return true;
}

#if (LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT)
/**
 * Retrieve the RSA public key from one DER-encoded X509 certificate.
 *
 * @param[in]  cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]  cert_size     size of the X509 certificate in bytes.
 * @param[out] rsa_context   Pointer to newly generated RSA context which contain the retrieved
 *                         RSA public key component. Use libspdm_rsa_free() function to free the
 *                         resource.
 *
 * If cert is NULL, then return false.
 * If rsa_context is NULL, then return false.
 *
 * @retval  true   RSA public key was retrieved successfully.
 * @retval  false  Fail to retrieve RSA public key from X509 certificate.
 *
 **/
bool libspdm_rsa_get_public_key_from_x509(const uint8_t *cert, size_t cert_size,
                                          void **rsa_context)
{
    EVP_PKEY *pkey = NULL;

    /* Check input parameters */
    if (cert == NULL || rsa_context == NULL) {
        return false;
    }

    /* Retrieve public key from X509 using helper */
    if (!get_public_key_from_x509(cert, cert_size, &pkey)) {
        return false;
    }

    /* Verify key type */
    if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(pkey);
        return false;
    }

    /* Allocate wrapper structure with key duplication */
    if (!allocate_key_context_with_dup(pkey, rsa_context)) {
        EVP_PKEY_free(pkey);
        return false;
    }

    EVP_PKEY_free(pkey);
    return true;
}
#endif /* (LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT) */

/**
 * Retrieve the EC public key from one DER-encoded X509 certificate.
 *
 * @param[in]  cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]  cert_size     size of the X509 certificate in bytes.
 * @param[out] ec_context    Pointer to newly generated EC DSA context which contain the retrieved
 *                         EC public key component. Use libspdm_ec_free() function to free the
 *                         resource.
 *
 * If cert is NULL, then return false.
 * If ec_context is NULL, then return false.
 *
 * @retval  true   EC public key was retrieved successfully.
 * @retval  false  Fail to retrieve EC public key from X509 certificate.
 *
 **/
bool libspdm_ec_get_public_key_from_x509(const uint8_t *cert, size_t cert_size,
                                         void **ec_context)
{
    EVP_PKEY *pkey = NULL;

    /* Check input parameters */
    if (cert == NULL || ec_context == NULL) {
        return false;
    }

    /* Retrieve public key from X509 using helper */
    if (!get_public_key_from_x509(cert, cert_size, &pkey)) {
        return false;
    }

    /* Verify key type */
    if (EVP_PKEY_id(pkey) != EVP_PKEY_EC) {
        EVP_PKEY_free(pkey);
        return false;
    }

    /* Allocate wrapper structure with key duplication */
    if (!allocate_key_context_with_dup(pkey, ec_context)) {
        EVP_PKEY_free(pkey);
        return false;
    }

    EVP_PKEY_free(pkey);
    return true;
}

/**
 * Retrieve the Ed public key from one DER-encoded X509 certificate.
 *
 * @param[in]  cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]  cert_size     size of the X509 certificate in bytes.
 * @param[out] ecd_context    Pointer to newly generated Ed DSA context which contain the retrieved
 *                         Ed public key component. Use libspdm_ecd_free() function to free the
 *                         resource.
 *
 * If cert is NULL, then return false.
 * If ecd_context is NULL, then return false.
 *
 * @retval  true   Ed public key was retrieved successfully.
 * @retval  false  Fail to retrieve Ed public key from X509 certificate.
 *
 **/
bool libspdm_ecd_get_public_key_from_x509(const uint8_t *cert, size_t cert_size,
                                          void **ecd_context)
{
    EVP_PKEY *pkey = NULL;
    int32_t type;

    /* Check input parameters */
    if (cert == NULL || ecd_context == NULL) {
        return false;
    }

    /* Retrieve public key from X509 using helper */
    if (!get_public_key_from_x509(cert, cert_size, &pkey)) {
        return false;
    }

    /* Verify key type */
    type = EVP_PKEY_id(pkey);
    if ((type != EVP_PKEY_ED25519) && (type != EVP_PKEY_ED448)) {
        EVP_PKEY_free(pkey);
        return false;
    }

    /* Allocate wrapper structure with key duplication (now consistent with other key types) */
    if (!allocate_key_context_with_dup(pkey, ecd_context)) {
        EVP_PKEY_free(pkey);
        return false;
    }

    EVP_PKEY_free(pkey);
    return true;
}

/**
 * Retrieve the sm2 public key from one DER-encoded X509 certificate.
 *
 * @param[in]  cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]  cert_size     size of the X509 certificate in bytes.
 * @param[out] sm2_context   Pointer to newly generated sm2 context which contain the retrieved
 *                         sm2 public key component. Use sm2_free() function to free the
 *                         resource.
 *
 * If cert is NULL, then return false.
 * If ecd_context is NULL, then return false.
 *
 * @retval  true   sm2 public key was retrieved successfully.
 * @retval  false  Fail to retrieve sm2 public key from X509 certificate.
 *
 **/
bool libspdm_sm2_get_public_key_from_x509(const uint8_t *cert, size_t cert_size,
                                          void **sm2_context)
{
    EVP_PKEY *pkey = NULL;
    int result;

    /* Check input parameters */
    if (cert == NULL || sm2_context == NULL) {
        return false;
    }

    /* Retrieve public key from X509 using helper */
    if (!get_public_key_from_x509(cert, cert_size, &pkey)) {
        return false;
    }

    /* Verify key type */
    result = EVP_PKEY_is_a(pkey, "SM2");
    if (result == 0) {
        EVP_PKEY_free(pkey);
        return false;
    }

    /* Allocate wrapper structure with key duplication */
    if (!allocate_key_context_with_dup(pkey, sm2_context)) {
        EVP_PKEY_free(pkey);
        return false;
    }

    EVP_PKEY_free(pkey);
    return true;
}

/* An SM2 certificate signature is verified with the identifier that RFC 8998 requires, rather than
 * OpenSSL's default, which differs between OpenSSL 3 and 4. */
static bool libspdm_x509_set_sm2_id(X509 *cert)
{
    static const uint8_t sm2_id[] = "1234567812345678";
    ASN1_OCTET_STRING *id;

    if (X509_get_signature_nid(cert) != NID_SM2_with_SM3) {
        return true;
    }
    id = ASN1_OCTET_STRING_new();
    if (id == NULL) {
        return false;
    }
    if (ASN1_OCTET_STRING_set(id, sm2_id, (int)(sizeof(sm2_id) - 1)) != 1) {
        ASN1_OCTET_STRING_free(id);
        return false;
    }
    X509_set0_distinguishing_id(cert, id);
    return true;
}

/**
 * Verify one X509 certificate was issued by the trusted CA.
 *
 * @param[in]      cert         Pointer to the DER-encoded X509 certificate to be verified.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[in]      ca_cert       Pointer to the DER-encoded trusted CA certificate.
 * @param[in]      ca_cert_size   size of the CA Certificate in bytes.
 *
 * If cert is NULL, then return false.
 * If ca_cert is NULL, then return false.
 *
 * @retval  true   The certificate was issued by the trusted CA.
 * @retval  false  Invalid certificate or the certificate was not issued by the given
 *                trusted CA.
 *
 **/
bool libspdm_x509_verify_cert(const uint8_t *cert, size_t cert_size,
                              const uint8_t *ca_cert, size_t ca_cert_size)
{
    bool res;
    X509 *x509_cert;
    X509 *x509_ca_cert;
    X509_STORE *cert_store;
    X509_STORE_CTX *cert_ctx;


    /* Check input parameters.*/

    if (cert == NULL || ca_cert == NULL) {
        return false;
    }

    res = false;
    x509_cert = NULL;
    x509_ca_cert = NULL;
    cert_store = NULL;
    cert_ctx = NULL;

    /* Read DER-encoded certificate to be verified and Construct X509 object.*/

    res = libspdm_x509_construct_certificate(cert, cert_size, (uint8_t **)&x509_cert);
    if ((x509_cert == NULL) || (!res) || !libspdm_x509_set_sm2_id(x509_cert)) {
        res = false;
        goto done;
    }


    /* Read DER-encoded root certificate and Construct X509 object.*/

    res = libspdm_x509_construct_certificate(ca_cert, ca_cert_size,
                                             (uint8_t **)&x509_ca_cert);
    if ((x509_ca_cert == NULL) || (!res) || !libspdm_x509_set_sm2_id(x509_ca_cert)) {
        res = false;
        goto done;
    }

    res = false;


    /* Set up X509 Store for trusted certificate.*/

    cert_store = X509_STORE_new();
    if (cert_store == NULL) {
        goto done;
    }
    if (!(X509_STORE_add_cert(cert_store, x509_ca_cert))) {
        goto done;
    }

    /* Allow partial certificate chains, terminated by a non-self-signed but
     * still trusted intermediate certificate.
     */

    X509_STORE_set_flags(cert_store, X509_V_FLAG_PARTIAL_CHAIN);

#if OPENSSL_IGNORE_CRITICAL
    X509_STORE_set_flags(cert_store, X509_V_FLAG_IGNORE_CRITICAL);
#endif

#if OPENSSL_IGNORE_TIME
    X509_STORE_set_flags(cert_store, X509_V_FLAG_NO_CHECK_TIME);
#endif

    /* Set up X509_STORE_CTX for the subsequent verification operation.*/

    cert_ctx = X509_STORE_CTX_new();
    if (cert_ctx == NULL) {
        goto done;
    }
    if (!X509_STORE_CTX_init(cert_ctx, cert_store, x509_cert, NULL)) {
        goto done;
    }


    /* X509 Certificate Verification.*/
    res = (X509_verify_cert(cert_ctx) <= 0) ? false : true;
    X509_STORE_CTX_cleanup(cert_ctx);

done:

    /* Release Resources.*/

    if (x509_cert != NULL) {
        X509_free(x509_cert);
    }

    if (x509_ca_cert != NULL) {
        X509_free(x509_ca_cert);
    }

    if (cert_store != NULL) {
        X509_STORE_free(cert_store);
    }

    X509_STORE_CTX_free(cert_ctx);

    return res;
}

/**
 * Retrieve the TBSCertificate from one given X.509 certificate.
 *
 * @param[in]      cert         Pointer to the given DER-encoded X509 certificate.
 * @param[in]      cert_size     size of the X509 certificate in bytes.
 * @param[out]     tbs_cert      DER-Encoded to-Be-Signed certificate.
 * @param[out]     tbs_cert_size  size of the TBS certificate in bytes.
 *
 * If cert is NULL, then return false.
 * If tbs_cert is NULL, then return false.
 * If tbs_cert_size is NULL, then return false.
 *
 * @retval  true   The TBSCertificate was retrieved successfully.
 * @retval  false  Invalid X.509 certificate.
 *
 **/
bool libspdm_x509_get_tbs_cert(const uint8_t *cert, size_t cert_size,
                               uint8_t **tbs_cert, size_t *tbs_cert_size)
{
    const uint8_t *temp;
    uint32_t asn1_tag;
    uint32_t obj_class;
    size_t length;


    /* Check input parameters.*/

    if ((cert == NULL) || (tbs_cert == NULL) || (tbs_cert_size == NULL) ||
        (cert_size > INT_MAX)) {
        return false;
    }


    /* An X.509 Certificate is: (defined in RFC3280)
     *   Certificate  ::=  SEQUENCE  {
     *     tbsCertificate       TBSCertificate,
     *     signatureAlgorithm   AlgorithmIdentifier,
     *     signature            BIT STRING }*/

    /* and*/

    /*  TBSCertificate  ::=  SEQUENCE  {
     *    version         [0]  version DEFAULT v1,
     *    ...
     *    }*/

    /* So the code can just ASN1-parse the x.509 DER-encoded data. After stripping
     * the first SEQUENCE, the second SEQUENCE is the TBSCertificate.*/

    temp = cert;
    length = 0;
    ASN1_get_object(&temp, (long *)&length, (int *)&asn1_tag,
                    (int *)&obj_class, (long)cert_size);

    if (asn1_tag != V_ASN1_SEQUENCE) {
        return false;
    }

    *tbs_cert = (uint8_t *)(size_t)temp;

    ASN1_get_object(&temp, (long *)&length, (int *)&asn1_tag,
                    (int *)&obj_class, (long)length);

    /* Verify the parsed TBSCertificate is one correct SEQUENCE data.*/

    if (asn1_tag != V_ASN1_SEQUENCE) {
        return false;
    }

    *tbs_cert_size = length + (temp - *tbs_cert);

    return true;
}

/**
 * Verify one X509 certificate was issued by the trusted CA.
 *
 * @param[in]      cert_chain         One or more ASN.1 DER-encoded X.509 certificates
 *                                  where the first certificate is signed by the Root
 *                                  Certificate or is the Root Certificate itself. and
 *                                  subsequent certificate is signed by the preceding
 *                                  certificate.
 * @param[in]      cert_chain_length   Total length of the certificate chain, in bytes.
 *
 * @param[in]      root_cert          Trusted Root Certificate buffer
 *
 * @param[in]      root_cert_length    Trusted Root Certificate buffer length
 *
 * @retval  true   All certificates was issued by the first certificate in X509Certchain.
 * @retval  false  Invalid certificate or the certificate was not issued by the given
 *                trusted CA.
 **/
bool libspdm_x509_verify_cert_chain(const uint8_t *root_cert, size_t root_cert_length,
                                    const uint8_t *cert_chain, size_t cert_chain_length)
{
    bool result;
    X509 *root_x509;
    X509 *leaf_x509;
    STACK_OF(X509) *untrusted;
    X509_STORE *store;
    X509_STORE_CTX *ctx;
    const unsigned char *p;
    const uint8_t *cur;
    const uint8_t *chain_end;
    const uint8_t *first_cert;
    size_t first_cert_len;

    result = false;
    root_x509 = NULL;
    leaf_x509 = NULL;
    untrusted = NULL;
    store = NULL;
    ctx = NULL;
    cur = cert_chain;
    chain_end = cert_chain + cert_chain_length;

    p = root_cert;
    root_x509 = d2i_X509(NULL, &p, (long)root_cert_length);
    if ((root_x509 == NULL) || !libspdm_x509_set_sm2_id(root_x509)) {
        goto done;
    }

    /* If the chain's first certificate duplicates root_cert, root_cert must
     * itself be a valid self-signed CA; otherwise a non-CA cert could be
     * smuggled in as an implicit trust anchor. */
    if (!libspdm_x509_get_cert_from_cert_chain(cert_chain, cert_chain_length, 0,
                                               &first_cert, &first_cert_len)) {
        goto done;
    }
    if ((first_cert_len == root_cert_length) &&
        libspdm_consttime_is_mem_equal(first_cert, root_cert, root_cert_length) &&
        !libspdm_is_root_certificate(root_cert, root_cert_length)) {
        goto done;
    }

    /* cert_chain is DER certs in root->...->leaf order: every cert but the last
     * is an untrusted intermediate for a single full-path verification. */
    untrusted = sk_X509_new_null();
    if (untrusted == NULL) {
        goto done;
    }
    while (cur < chain_end) {
        const unsigned char *q = cur;
        X509 *c = d2i_X509(NULL, &q, (long)(chain_end - cur));
        if (c == NULL) {
            goto done;
        }
        if (!libspdm_x509_set_sm2_id(c)) {
            X509_free(c);
            goto done;
        }
        if (leaf_x509 != NULL) {
            if (!sk_X509_push(untrusted, leaf_x509)) {
                X509_free(leaf_x509);
                leaf_x509 = NULL; /* avoid double free at done */
                X509_free(c);
                goto done;
            }
        }
        leaf_x509 = c;
        cur = q;
    }
    if (leaf_x509 == NULL) {
        goto done;
    }

    store = X509_STORE_new();
    if ((store == NULL) || !X509_STORE_add_cert(store, root_x509)) {
        goto done;
    }

    /* SPDM defines a root certificate as "typically" self-signed, not
     * mandatorily so, and a complete chain's first cert may either be a Root
     * Certificate itself or be signed by one acting as the trust anchor.
     * Allow partial chains so a non-self-signed but trusted root_cert (e.g. from
     * peer_root_cert_provision) still verifies; pathLenConstraint / nameConstraints
     * are still enforced over the full untrusted+leaf path below it. */
    X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);
#if OPENSSL_IGNORE_CRITICAL
    X509_STORE_set_flags(store, X509_V_FLAG_IGNORE_CRITICAL);
#endif
#if OPENSSL_IGNORE_TIME
    X509_STORE_set_flags(store, X509_V_FLAG_NO_CHECK_TIME);
#endif

    ctx = X509_STORE_CTX_new();
    if ((ctx == NULL) || !X509_STORE_CTX_init(ctx, store, leaf_x509, untrusted)) {
        goto done;
    }
    result = (X509_verify_cert(ctx) == 1);

done:
    if (ctx != NULL) {
        X509_STORE_CTX_free(ctx);
    }
    if (store != NULL) {
        X509_STORE_free(store);
    }
    if (untrusted != NULL) {
        sk_X509_pop_free(untrusted, X509_free);
    }
    if (leaf_x509 != NULL) {
        X509_free(leaf_x509);
    }
    if (root_x509 != NULL) {
        X509_free(root_x509);
    }
    return result;
}

/**
 * Get one X509 certificate from cert_chain.
 *
 * @param[in]      cert_chain         One or more ASN.1 DER-encoded X.509 certificates
 *                                  where the first certificate is signed by the Root
 *                                  Certificate or is the Root Certificate itself. and
 *                                  subsequent certificate is signed by the preceding
 *                                  certificate.
 * @param[in]      cert_chain_length   Total length of the certificate chain, in bytes.
 *
 * @param[in]      cert_index         index of certificate.
 *
 * @param[out]     cert              The certificate at the index of cert_chain.
 * @param[out]     cert_length        The length certificate at the index of cert_chain.
 *
 * @retval  true   Success.
 * @retval  false  Failed to get certificate from certificate chain.
 **/
bool libspdm_x509_get_cert_from_cert_chain(const uint8_t *cert_chain,
                                           size_t cert_chain_length,
                                           const int32_t cert_index, const uint8_t **cert,
                                           size_t *cert_length)
{
    long asn1_len;
    int32_t current_index;
    size_t current_cert_len;
    const uint8_t *current_cert;
    const uint8_t *tmp_ptr;
    int32_t ret;
    int32_t asn1_tag;
    int32_t obj_class;


    /* Check input parameters.*/

    if ((cert_chain == NULL) || (cert == NULL) || (cert_index < -1) ||
        (cert_length == NULL)) {
        return false;
    }

    asn1_len = 0;
    asn1_tag = 0;
    obj_class = 0;
    current_cert_len = 0;
    current_cert = cert_chain;
    current_index = -1;


    /* Traverse the certificate chain*/

    while (true) {
        tmp_ptr = current_cert;

        /* Get asn1 object and taglen*/
        ret = ASN1_get_object(&tmp_ptr, &asn1_len, &asn1_tag, &obj_class,
                              (long)(cert_chain_length + cert_chain - tmp_ptr));

        /* A certificate is a universal, constructed SEQUENCE of definite length, so
         * V_ASN1_CONSTRUCTED is the only bit in the return value. Check that first, as
         * ASN1_get_object() does not set the tag and the class when it cannot read the header. */
        if ((ret != V_ASN1_CONSTRUCTED) ||
            (obj_class != V_ASN1_UNIVERSAL) || (asn1_tag != V_ASN1_SEQUENCE)) {
            break;
        }

        /* Calculate current_cert length;*/

        current_cert_len = (size_t)(tmp_ptr - current_cert) + (size_t)asn1_len;
        current_index++;

        if (current_index == cert_index) {
            *cert = current_cert;
            *cert_length = current_cert_len;
            return true;
        }


        /* Move to next*/

        current_cert = current_cert + current_cert_len;
    }


    /* If cert_index is -1, Return the last certificate*/

    if (cert_index == -1 && current_index >= 0) {
        *cert = current_cert - current_cert_len;
        *cert_length = current_cert_len;
        return true;
    }

    return false;
}

size_t libspdm_get_str_len(char *dst)
{
    char *p = dst;

    if (dst == NULL) {
        return 0;
    }

    while (*p != '\0')
    {
        p++;
    }

    return p - dst;
}

char *libspdm_strstr(char *src, char *dst)
{
    size_t index;

    if ((src == NULL) || (dst == NULL)) {
        return NULL;
    }

    if (libspdm_get_str_len(src) < libspdm_get_str_len(dst)) {
        return NULL;
    }

    for (index = 0; index < libspdm_get_str_len(src) - libspdm_get_str_len(dst); index++) {
        if ((*(src + index) == *dst) &&
            libspdm_consttime_is_mem_equal(src + index, dst, libspdm_get_str_len(dst))) {
            return (src + index);
        }
    }

    return NULL;
}

bool libspdm_set_subject_name(X509_NAME *x509_name, char *subject_name)
{
    int ret;
    uint8_t index;
    char *char_start;
    char *char_end;
    char temp[MAX_SBUJECT_NAME_LEN];
    char *end_case = ",";

    ret = 0;
    char_start = NULL;
    char_end = NULL;

    /* X.509 DN attributes from RFC 5280, Appendix A.1. */
    char *subject_set[] = {
        "CN", "commonName", "C", "countryName", "O", "organizationName","L", "OU",
        "organizationalUnitName", "ST", "stateOrProvinceName", "emailAddress", "serialNumber",
        "postalAddress", "postalCode", "dnQualifier", "title", "SN","givenName","GN",
        "initials", "pseudonym", "generationQualifier", "domainComponent", "DC"
    };


    for (index = 0; index < sizeof(subject_set)/sizeof(subject_set[0]); index++)
    {

        char_start = libspdm_strstr(subject_name, subject_set[index]);

        /* find object in subject_set and the next is '=' */
        if ((char_start != NULL) &&
            (*(char_start + libspdm_get_str_len(subject_set[index])) == '=')) {

            char_start += (libspdm_get_str_len(subject_set[index]) + 1);
            /*end with ','*/
            char_end = libspdm_strstr(char_start, end_case);
            if (char_end != NULL) {
                libspdm_copy_mem(temp, MAX_SBUJECT_NAME_LEN, char_start, char_end - char_start);
                temp[char_end - char_start] = '\0';
            } else {
                /*end with '\0'*/
                char_end = subject_name + libspdm_get_str_len(subject_name);
                libspdm_copy_mem(temp, MAX_SBUJECT_NAME_LEN, char_start, char_end - char_start);
                temp[char_end - char_start] = '\0';
            }

            ret = X509_NAME_add_entry_by_txt(x509_name, subject_set[index], MBSTRING_ASC,
                                             (const unsigned char*)temp, -1, -1, 0);
            if (ret != 1) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"set subject error\n"));
                return false;
            }
        }
        char_start = NULL;
    }

    return true;
}

/**
 * Set all attributes object form req_info to CSR
 *
 * @param[in]      req                   CSR to set attributes
 * @param[in]      req_info              requester info to gen CSR
 * @param[in]      req_info_len          The len of requester info
 *
 * @retval  true   Success Set.
 * @retval  false  Set failed.
 **/
bool libspdm_set_attribute_for_req(X509_REQ *req, uint8_t *req_info, size_t req_info_len,
                                   EVP_PKEY *public_key)
{
    uint8_t *ptr;
    int32_t length;
    size_t obj_len;
    bool ret;
    uint8_t *end;
    uint8_t *ptr_old;

    uint8_t *oid;
    size_t oid_len;
    uint8_t *val;
    size_t val_len;
    int nid;
    ASN1_OBJECT *oid_asn1_obj;
    const unsigned char *oid_for_d2i;

    uint8_t *pubkey_info;
    size_t pubkey_info_len;
    uint8_t *der_data;
    int32_t der_len;
    X509_REQ_INFO *x509_req_info;
    const unsigned char *req_info_for_d2i;

    x509_req_info = NULL;
    der_data = NULL;
    der_len = 0;
    length = (int32_t)req_info_len;
    ptr = req_info;
    obj_len = 0;
    end = ptr + length;
    ret = false;

    if (req_info == NULL) {
        return false;
    }

    /*get subject name from req_info and set it to CSR*/
    req_info_for_d2i = req_info;
    x509_req_info = d2i_X509_REQ_INFO(NULL, &req_info_for_d2i, (long)req_info_len);
    if (x509_req_info) {
        X509_REQ_set_subject_name(req, X509_REQ_get_subject_name((X509_REQ *)x509_req_info));
        X509_REQ_INFO_free(x509_req_info);
    } else {
        return false;
    }

    /*req_info sequence, all req_info format is ok because the req_info has been verified before*/
    ret = libspdm_asn1_get_tag(&ptr, end, &obj_len,
                               LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED);

    /*integer:version*/
    ret = libspdm_asn1_get_tag(&ptr, end, &obj_len, LIBSPDM_CRYPTO_ASN1_INTEGER);
    /*check req_info version. spec PKCS#10: It shall be 0 for this version of the standard.*/
    if ((obj_len != 1) || (*ptr != 0)) {
        return false;
    }
    ptr += obj_len;

    /*sequence:subject name*/
    ret = libspdm_asn1_get_tag(&ptr, end, &obj_len,
                               LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED);
    ptr += obj_len;

    /*sequence:subject pkinfo*/
    pubkey_info = ptr;
    ret = libspdm_asn1_get_tag(&ptr, end, &obj_len,
                               LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED);

    pubkey_info_len = obj_len + (ptr - pubkey_info);
    der_len = i2d_PUBKEY(public_key, &der_data);
    /*check the public key info*/
    if (!((der_len > 0) && ((size_t)der_len == pubkey_info_len) &&
          (libspdm_consttime_is_mem_equal(pubkey_info, der_data, der_len)))) {
        if (der_data != NULL) {
            OPENSSL_free(der_data);
        }
        return false;
    }
    OPENSSL_free(der_data);
    ptr += obj_len;

    /*get attributes from req_info and set them to CSR*/

    /*[0]: attributes*/
    ret = libspdm_asn1_get_tag(&ptr, end, &obj_len,
                               LIBSPDM_CRYPTO_ASN1_CONTEXT_SPECIFIC |
                               LIBSPDM_CRYPTO_ASN1_CONSTRUCTED);
    /*there is no attributes*/
    if (ptr == end) {
        return true;
    }

    /*there is some attributes object: 1,2 ...*/
    while (ret)
    {
        ret = libspdm_asn1_get_tag(&ptr, end, &obj_len,
                                   LIBSPDM_CRYPTO_ASN1_SEQUENCE |
                                   LIBSPDM_CRYPTO_ASN1_CONSTRUCTED);
        if (ret) {
            /*save old position*/
            ptr_old = ptr;

            /*move to the next sequence*/
            ptr += obj_len;

            /*get attributes oid*/
            ret = libspdm_asn1_get_tag(&ptr_old, end, &obj_len, LIBSPDM_CRYPTO_ASN1_OID);
            if (!ret) {
                return false;
            }

            /*the whole oid include: LIBSPDM_CRYPTO_ASN1_OID and obj_len*/
            oid = ptr_old - 2;
            oid_len = obj_len + 2;

            ptr_old += obj_len;
            /*get attributes val*/
            ret = libspdm_asn1_get_tag(&ptr_old, end, &obj_len,
                                       LIBSPDM_CRYPTO_ASN1_SET |
                                       LIBSPDM_CRYPTO_ASN1_CONSTRUCTED);
            if (!ret) {
                return false;
            }
            ret = libspdm_asn1_get_tag(&ptr_old, end, &obj_len, LIBSPDM_CRYPTO_ASN1_UTF8_STRING);
            if (!ret) {
                return false;
            }
            val = ptr_old;
            val_len = obj_len;

            /*transfer oid to nid*/
            oid_for_d2i = oid;
            oid_asn1_obj = d2i_ASN1_OBJECT(NULL, &oid_for_d2i, (long)oid_len);
            nid = OBJ_obj2nid(oid_asn1_obj);
            ASN1_OBJECT_free(oid_asn1_obj);

            /*set attributes*/
            ret = X509_REQ_add1_attr_by_NID(req, nid,
                                            V_ASN1_UTF8STRING,
                                            (const unsigned char *)val,
                                            (int)val_len);
            if (ret == 0) {
                return false;
            }

        } else {
            break;
        }
    }

    if (ptr == end) {
        return true;
    } else {
        return false;
    }
}

/**
 * Gen CSR
 *
 * @param[in]      hash_nid              hash algo for sign
 * @param[in]      asym_nid              asym algo for sign
 * @param[in]      pqc_asym_nid          pqc asym algo for sign
 *
 * @param[in]      requester_info        requester info to gen CSR
 * @param[in]      requester_info_length The len of requester info
 *
 * @param[in]       is_ca                if true, set basic_constraints: CA:true; Otherwise, set to false.
 *
 * @param[in]      context               Pointer to asymmetric context
 * @param[in]      subject_name          Subject name: should be break with ',' in the middle
 *                                       example: "C=AA,CN=BB"
 * Subject names should contain a comma-separated list of OID types and values:
 * The valid OID type name is in:
 * {"CN", "commonName", "C", "countryName", "O", "organizationName","L",
 * "OU", "organizationalUnitName", "ST", "stateOrProvinceName", "emailAddress",
 * "serialNumber", "postalAddress", "postalCode", "dnQualifier", "title",
 * "SN","givenName","GN", "initials", "pseudonym", "generationQualifier", "domainComponent", "DC"}.
 * Note: The object of C and countryName should be CSR Supported Country Codes
 *
 * @param[in, out]      csr_len               For input, csr_len is the size of store CSR buffer.
 *                                            For output, csr_len is CSR len for DER format
 * @param[in, out]      csr_pointer           For input, csr_pointer is buffer address to store CSR.
 *                                            For output, csr_pointer is address for stored CSR.
 *                                            The csr_pointer address will be changed.
 * @param[in]           base_cert             An optional leaf certificate whose
 *                                            extensions should be copied to the CSR
 *
 * @retval  true   Success.
 * @retval  false  Failed to gen CSR.
 **/
bool libspdm_gen_x509_csr(
    size_t hash_nid, size_t asym_nid, size_t pqc_asym_nid,
    uint8_t *requester_info, size_t requester_info_length,
    bool is_ca,
    void *context, char *subject_name,
    size_t *csr_len, uint8_t *csr_pointer,
    void *base_cert)
{
    int ret;
    int version;

    X509_REQ *x509_req;
    X509_NAME *x509_name;
    EVP_PKEY *private_key;
    EVP_PKEY *public_key;
    bool owned_keys = false;
    EVP_MD *md;
    uint8_t *csr_p;
    STACK_OF(X509_EXTENSION) *exts;
    X509_EXTENSION *basic_constraints_ext;
    int num_exts;

    exts = NULL;
    basic_constraints_ext = NULL;
    ret = 0;
    version = 0;

    x509_req = NULL;
    x509_name = NULL;
    private_key = NULL;
    public_key = NULL;
    md = NULL;
    csr_p = csr_pointer;
    num_exts = 0;

    x509_req = X509_REQ_new();
    if (x509_req == NULL) {
        return false;
    }

    private_key = EVP_PKEY_new();
    if (private_key == NULL) {
        X509_REQ_free(x509_req);
        return false;
    }

    public_key = EVP_PKEY_new();
    if (public_key == NULL) {
        X509_REQ_free(x509_req);
        EVP_PKEY_free(private_key);
        return false;
    }

    if (asym_nid != 0) {
        switch (asym_nid)
        {
        case LIBSPDM_CRYPTO_NID_RSASSA2048:
        case LIBSPDM_CRYPTO_NID_RSAPSS2048:
        case LIBSPDM_CRYPTO_NID_RSASSA3072:
        case LIBSPDM_CRYPTO_NID_RSAPSS3072:
        case LIBSPDM_CRYPTO_NID_RSASSA4096:
        case LIBSPDM_CRYPTO_NID_RSAPSS4096: {
            /* Context is the internal RSA ctx holding EVP_PKEY */
            libspdm_key_context *rsa_ctx = (libspdm_key_context *)context;
            if (rsa_ctx == NULL || rsa_ctx->evp_pkey == NULL) {
                goto free_all;
            }
            EVP_PKEY_free(private_key);
            EVP_PKEY_free(public_key);
            private_key = EVP_PKEY_dup(rsa_ctx->evp_pkey);
            public_key = EVP_PKEY_dup(rsa_ctx->evp_pkey);
            if (private_key == NULL || public_key == NULL) {
                goto free_all;
            }
            break;
        }
        case LIBSPDM_CRYPTO_NID_ECDSA_NIST_P256:
        case LIBSPDM_CRYPTO_NID_ECDSA_NIST_P384:
        case LIBSPDM_CRYPTO_NID_ECDSA_NIST_P521: {
            /* EC context is libspdm_key_context wrapper */
            libspdm_key_context *ec_ctx = (libspdm_key_context *)context;
            EVP_PKEY *ec_pkey;

            if (ec_ctx == NULL) {
                goto free_all;
            }
            ec_pkey = ec_ctx->evp_pkey;
            if (ec_pkey == NULL) {
                goto free_all;
            }

            EVP_PKEY_free(private_key);
            EVP_PKEY_free(public_key);

            /* Can't DUP hardware backed keys */
            private_key = ec_pkey;
            public_key = ec_pkey;
            if (private_key == NULL || public_key == NULL) {
                goto free_all;
            }
            owned_keys = true;
            break;
        }
        case LIBSPDM_CRYPTO_NID_SM2_DSA_P256: {
            libspdm_key_context *sm2_ctx = (libspdm_key_context *)context;
            EVP_PKEY *sm2_pkey;

            if (sm2_ctx == NULL) {
                goto free_all;
            }
            sm2_pkey = sm2_ctx->evp_pkey;
            if (sm2_pkey == NULL) {
                goto free_all;
            }

            EVP_PKEY_free(private_key);
            EVP_PKEY_free(public_key);
            private_key = EVP_PKEY_dup(sm2_pkey);
            public_key = EVP_PKEY_dup(sm2_pkey);
            if (private_key == NULL || public_key == NULL) {
                goto free_all;
            }
            hash_nid = LIBSPDM_CRYPTO_NID_NULL;
            break;
        }
        case LIBSPDM_CRYPTO_NID_EDDSA_ED25519:
        case LIBSPDM_CRYPTO_NID_EDDSA_ED448:
            EVP_PKEY_free(private_key);
            EVP_PKEY_free(public_key);
            /* EdDSA context is EVP_PKEY ** (double pointer) */
            if (context == NULL || *(EVP_PKEY **)context == NULL) {
                goto free_all;
            }
            private_key = EVP_PKEY_dup(*(EVP_PKEY **)context);
            public_key = EVP_PKEY_dup(*(EVP_PKEY **)context);
            if (private_key == NULL || public_key == NULL) {
                goto free_all;
            }
            hash_nid = LIBSPDM_CRYPTO_NID_NULL;
            break;
        default:
            goto free_all;
        }
    }
    if (pqc_asym_nid != 0) {
        switch (pqc_asym_nid)
        {
        case LIBSPDM_CRYPTO_NID_ML_DSA_44:
        case LIBSPDM_CRYPTO_NID_ML_DSA_65:
        case LIBSPDM_CRYPTO_NID_ML_DSA_87:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_128S:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_128S:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_128F:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_128F:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_192S:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_192S:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_192F:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_192F:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_256S:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_256S:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_256F:
        case LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_256F: {
            /* Context is internal ctx holding EVP_PKEY (libspdm_key_context) */
            libspdm_key_context *pqc_ctx = (libspdm_key_context *)context;
            if (pqc_ctx == NULL || pqc_ctx->evp_pkey == NULL) {
                goto free_all;
            }
            EVP_PKEY_free(private_key);
            EVP_PKEY_free(public_key);
            private_key = EVP_PKEY_dup(pqc_ctx->evp_pkey);
            public_key = EVP_PKEY_dup(pqc_ctx->evp_pkey);
            if (private_key == NULL || public_key == NULL) {
                goto free_all;
            }
            break;
        }
        default:
            goto free_all;
        }
    }

    /*set version of x509 req*/
    ret = X509_REQ_set_version(x509_req, version);
    if (ret != 1) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"set version error\n"));
        goto free_all;
    }

    /*set subject of x509 req*/
    if (subject_name != NULL) {
        x509_name = X509_NAME_new();
        if (x509_name == NULL) {
            ret = 0;
            goto free_all;
        }
        ret = libspdm_set_subject_name(x509_name, subject_name);
        if (ret == 1) {
            ret = X509_REQ_set_subject_name(x509_req, x509_name);
        }
        X509_NAME_free(x509_name);
        if (ret != 1) {
            ret = 0;
            goto free_all;
        }
    }

    /* requester info parse
     * check the req_info version and subjectPKInfo;
     * get attribute and subject from req_info and set them to CSR;
     **/
    if (requester_info_length != 0) {
        ret = libspdm_set_attribute_for_req(x509_req, requester_info, requester_info_length,
                                            public_key);
        if (ret == 0) {
            goto free_all;
        }
    }

    /*set public key for x509 req: the public key is from private key*/
    ret = X509_REQ_set_pubkey(x509_req, private_key);
    if (ret != 1) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"set public key error\n"));
        goto free_all;
    }

    /*get hash algo*/
    switch (hash_nid) {
    case LIBSPDM_CRYPTO_NID_NULL:
        md = NULL;
        break;
    case LIBSPDM_CRYPTO_NID_SHA256:
        md = EVP_MD_fetch(NULL, "SHA256", NULL);
        break;
    case LIBSPDM_CRYPTO_NID_SHA384:
        md = EVP_MD_fetch(NULL, "SHA384", NULL);
        break;
    case LIBSPDM_CRYPTO_NID_SHA512:
        md = EVP_MD_fetch(NULL, "SHA512", NULL);
        break;
    case LIBSPDM_CRYPTO_NID_SHA3_256:
        md = EVP_MD_fetch(NULL, "SHA3-256", NULL);
        break;
    case LIBSPDM_CRYPTO_NID_SHA3_384:
        md = EVP_MD_fetch(NULL, "SHA3-384", NULL);
        break;
    case LIBSPDM_CRYPTO_NID_SHA3_512:
        md = EVP_MD_fetch(NULL, "SHA3-512", NULL);
        break;
    case LIBSPDM_CRYPTO_NID_SM3_256:
        md = EVP_MD_fetch(NULL, "SM3", NULL);
        break;
    default:
        ret = 0;
        goto free_all;
    }

    if (md == NULL && hash_nid != LIBSPDM_CRYPTO_NID_NULL) {
        ret = 0;
        goto free_all;
    }

    /*gen basicConstraints*/
    exts = sk_X509_EXTENSION_new_null();
    if (!exts) {
        ret = 0;
        goto free_all;
    }

    /*set basicConstraints*/
    basic_constraints_ext = X509V3_EXT_conf_nid(
        NULL, NULL, NID_basic_constraints,
        is_ca ? "CA:TRUE" : "CA:FALSE");
    if (!basic_constraints_ext) {
        sk_X509_EXTENSION_free(exts);
        ret = 0;
        goto free_all;
    }
    if (sk_X509_EXTENSION_push(exts, basic_constraints_ext) <= 0) {
        X509_EXTENSION_free(basic_constraints_ext);
        sk_X509_EXTENSION_free(exts);
        ret = 0;
        goto free_all;
    }

    if (base_cert != NULL) {
        const ASN1_OBJECT *basic_constraints_obj = OBJ_nid2obj(NID_basic_constraints);
        const ASN1_OBJECT *authority_key_identifier_obj = OBJ_nid2obj(NID_authority_key_identifier);

        num_exts = X509_get_ext_count(base_cert);

        for (int i = 0; i < num_exts; i++) {
            X509_EXTENSION *extension = X509_EXTENSION_dup(X509_get_ext(base_cert, i));
            const ASN1_OBJECT *obj;

            if (extension == NULL) {
                sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
                ret = 0;
                goto free_all;
            }

            obj = X509_EXTENSION_get_object(extension);

            if ((OBJ_cmp(basic_constraints_obj, obj) == 0) ||
                (OBJ_cmp(authority_key_identifier_obj, obj) == 0)) {
                X509_EXTENSION_free(extension);
                continue;
            }

            if (sk_X509_EXTENSION_push(exts, extension) <= 0) {
                X509_EXTENSION_free(extension);
                sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
                ret = 0;
                goto free_all;
            }
        }
    }

    ret = X509_REQ_add_extensions(x509_req, exts);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    if (ret != 1) {
        ret = 0;
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"add extensions error\n"));
        goto free_all;
    }

    /*sign for x509 req*/
    if (pqc_asym_nid != 0) {
        ret = X509_REQ_sign(x509_req, private_key, NULL);
    } else {
        ret = X509_REQ_sign(x509_req, private_key, (const EVP_MD *)md);
    }
    if (ret <= 0) {
        ret = 0;
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"sign csr error\n"));
        goto free_all;
    }

    ret = i2d_X509_REQ(x509_req, NULL);
    if (ret <= 0) {
        ret = 0;
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"i2d_X509_REQ error\n"));
        goto free_all;
    }
    if ((size_t)ret > *csr_len) {
        ret = 0;
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"csr buffer is too small\n"));
        goto free_all;
    }

    ret = i2d_X509_REQ(x509_req, &csr_p);
    if (ret <= 0) {
        ret = 0;
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,"i2d_X509_REQ error\n"));
        goto free_all;
    } else {
        *csr_len = ret;
    }

    /*free*/
free_all:
    if (md != NULL) {
        EVP_MD_free((EVP_MD *)md);
    }
    X509_REQ_free(x509_req);
    if (!owned_keys) {
        EVP_PKEY_free(private_key);
        EVP_PKEY_free(public_key);
    }

    return (ret != 0);
}

#endif
