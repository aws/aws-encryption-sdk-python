# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Unit test suite for aws_encryption_sdk.internal.formatting.encryption_context"""
import pytest

import aws_encryption_sdk.internal.defaults
import aws_encryption_sdk.internal.formatting.encryption_context
from aws_encryption_sdk.exceptions import SerializationError
from aws_encryption_sdk.identifiers import ContentAADString

from .test_values import VALUES

pytestmark = [pytest.mark.unit, pytest.mark.local]


class TestEncryptionContext(object):
    def test_assemble_content_aad(self):
        """Validate that the assemble_content_aad function
        behaves as expected.
        """
        test = aws_encryption_sdk.internal.formatting.encryption_context.assemble_content_aad(
            message_id=VALUES["message_id"],
            aad_content_string=ContentAADString.NON_FRAMED_STRING_ID,
            seq_num=1,
            length=VALUES["content_len"],
        )
        assert test == VALUES["non_framed_aac"]

    def test_assemble_content_aad_unknown_type(self):
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.assemble_content_aad(
                message_id=VALUES["message_id"], aad_content_string=None, seq_num=1, length=VALUES["content_len"]
            )
        excinfo.match("Unknown aad_content_string")

    def test_serialize_encryption_context_no_encryption_context(self):
        """Validate that the serialize_encryption_context
        function behaves as expected when presented
        with an empty encryption context.
        """
        test = aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context({})
        assert test == bytes()

    def test_serialize_encryption_context_too_many_elements(self):
        """Validate that the serialize_encryption_context
        function behaves as expected when presented
        with an encryption context with too many
        elements.
        """
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context(
                VALUES["encryption_context_too_many_elements"]
            )
        excinfo.match("The encryption context contains too many elements.")

    def test_serialize_encryption_context_too_large(self):
        """Validate that the serialize_encryption_context
        function behaves as expected when presented
        with an encryption context which is too large.
        """
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context(
                VALUES["encryption_context_too_large"]
            )
        excinfo.match("The serialized context is too large")

    def test_serialize_encryption_context_key_too_large(self):
        oversized_key = "a" * (aws_encryption_sdk.internal.defaults.MAX_BYTE_ARRAY_SIZE + 1)
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context(
                {oversized_key: "value"}
            )
        excinfo.match("The encryption context contains a key that is too large.")

    def test_serialize_encryption_context_value_too_large(self):
        oversized_value = "a" * (aws_encryption_sdk.internal.defaults.MAX_BYTE_ARRAY_SIZE + 1)
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context(
                {"key": oversized_value}
            )
        excinfo.match("The encryption context contains a value that is too large.")

    def test_serialize_encryption_context_unencodable(self):
        """Validate that the serialize_encryption_context
        function behaves as expected when presented
        with an encryption context which contains
        unencodable elements.
        """
        for encryption_context in [{"a": b"\xc4"}, {b"\xc4": "a"}, {b"\xc4": b"\xc4"}]:
            with pytest.raises(SerializationError) as excinfo:
                aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context(
                    encryption_context
                )
            excinfo.match("Cannot encode dictionary key or value using *")

    def test_serialize_encryption_context_valid(self):
        """Validate that the serialize_encryption_context
        function behaves as expected for a valid
        encryption context.
        """
        test = aws_encryption_sdk.internal.formatting.encryption_context.serialize_encryption_context(
            VALUES["updated_encryption_context"]
        )
        assert test == VALUES["serialized_encryption_context"]

    def test_read_short_too_short(self):
        """Validate that the read_short function behaves
        as expected when it encounters a struct error.
        """
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.read_short(b"d", 0)
        excinfo.match("Bad format of serialized context.")

    def test_read_short_valid(self):
        """Validate that the read_short function behaves
        as expected with a valid call.
        """
        test_value, test_offset = aws_encryption_sdk.internal.formatting.encryption_context.read_short(b"\x00\x05df", 0)
        assert test_value == 5
        assert test_offset == 2

    def test_read_string_encoding_error(self):
        """Validate that the read_string function behaves
        as expected when it encounters an encoding
        error.
        """
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.read_string(b"\xc4", 0, 1)
        excinfo.match("Bad format of serialized context.")

    def test_read_string_valid(self):
        """Validate that the read_string function behaves
        as expected with a valid call.
        """
        test_value, test_offset = aws_encryption_sdk.internal.formatting.encryption_context.read_string(b"asdf", 0, 2)
        assert test_value == "as"
        assert test_offset == 2

    def test_deserialize_encryption_context_too_large(self):
        """Validate that the deserialize_encryption_context
        function behaves as expected when it encounters
        a serialized encryption context which is too
        large.
        """
        data = ""
        for i in range(aws_encryption_sdk.internal.defaults.MAX_BYTE_ARRAY_SIZE + 1):
            data += str(i)
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.deserialize_encryption_context(
                serialized_encryption_context=data
            )
        excinfo.match("Serialized context is too long.")

    def test_deserialize_encryption_context_duplicate_key(self):
        """Validate that the deserialize_encryption_context
        function behaves as expected when it encounters
        a serialized encryption context which contains
        duplicate keys.
        """
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.deserialize_encryption_context(
                serialized_encryption_context=VALUES["serialized_encryption_context_duplicate_key"]
            )
        excinfo.match("Duplicate key in serialized context.")

    def test_deserialize_encryption_context_extra_data(self):
        """Validate that the deserialize_encryption_context
        function behaves as expected when it encounters
        a serialized encryption context which contains
        extra data after processing the encoded number
        of pairs (formatting error).
        """
        data = VALUES["serialized_encryption_context"] + b"jhofguijhsuskldfh"
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.deserialize_encryption_context(
                serialized_encryption_context=data
            )
        excinfo.match("Formatting error: Extra data in serialized context.")

    def test_deserialize_encryption_context_valid(self):
        """Validate that the deserialize_encryption_context
        function behaves as expected for a valid
        encryption context.
        """
        test = aws_encryption_sdk.internal.formatting.encryption_context.deserialize_encryption_context(
            serialized_encryption_context=VALUES["serialized_encryption_context"]
        )
        assert test == VALUES["updated_encryption_context"]

    def test_deserialize_encryption_context_empty(self):
        """Validate that the deserialize_encryption_context
        function behaves as expected for an empty
        encryption context.
        """
        test = aws_encryption_sdk.internal.formatting.encryption_context.deserialize_encryption_context(
            serialized_encryption_context=b""
        )
        assert not test

    def test_deserialize_encryption_context_zero_field_count(self):
        """Validate that deserialize_encryption_context rejects a malformed
        serialized context encoding zero fields (issue #57).

        An empty encryption context is canonically serialized as b"".
        A two-byte b"\\x00\\x00" (encryption-context length 2 followed by a
        field count of 0, as in the malformed ciphertext in issue #57)
        must raise rather than be interpreted as an empty context.
        """
        with pytest.raises(SerializationError) as excinfo:
            aws_encryption_sdk.internal.formatting.encryption_context.deserialize_encryption_context(
                serialized_encryption_context=b"\x00\x00"
            )
        excinfo.match("Bad format of serialized context.")
