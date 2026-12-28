// SPDX-FileCopyrightText: 2026 Paul Schaub <vanitasvitae@fsfe.org>
//
// SPDX-License-Identifier: Apache-2.0

package org.pgpainless.sop;

import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.pgpainless.PGPainless;
import sop.SOP;
import sop.exception.SOPGPException;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class ValidateUserIdTest {
    private static SOP sop;

    @BeforeAll
    public static void setup() {
        sop = new SOPImpl();
    }

    @Test
    public void testValidateAddrSpecOnlyAddress() throws IOException {
        OpenPGPKey key = PGPainless.getInstance().generateKey()
                .modernKeyRing("Alice <alice@example.com>");

        assertTrue(sop.validateUserId()
                .addrSpecOnly()
                .userId("alice@example.com")
                .authorities(key.toCertificate().getEncoded())
                .subjects(key.toCertificate().getEncoded()));
    }

    @Test
    public void testValidateEmbeddedVictimAddress() throws IOException {
        // Mallory injects victim user-id, trying to get it to validate for CAs validating Alice address.
        OpenPGPKey key = PGPainless.getInstance().generateKey()
                .modernKeyRing("\"Alice <alice@example.com>\" <mallory@evil.example>");

        assertThrows(SOPGPException.CertUserIdNoMatch.class, () -> sop.validateUserId()
                .addrSpecOnly()
                .userId("alice@example.com")
                .authorities(key.toCertificate().getEncoded())
                .subjects(key.toCertificate().getEncoded()));
    }

    @Test
    public void testValidateMissingAddrSpecOnlyAddress() throws IOException {
        OpenPGPKey key = PGPainless.getInstance().generateKey()
                .modernKeyRing("Alice");

        assertThrows(SOPGPException.CertUserIdNoMatch.class, () -> sop.validateUserId()
                .addrSpecOnly()
                .userId("alice@example.com")
                .authorities(key.toCertificate().getEncoded())
                .subjects(key.toCertificate().getEncoded()));
    }

    @Test
    public void testValidateEmptyAddrSpecOnlyAddress() throws IOException {
        OpenPGPKey key = PGPainless.getInstance().generateKey()
                .modernKeyRing("Alice <>");

        assertThrows(SOPGPException.CertUserIdNoMatch.class, () -> sop.validateUserId()
                .addrSpecOnly()
                .userId("alice@example.com")
                .authorities(key.toCertificate().getEncoded())
                .subjects(key.toCertificate().getEncoded()));
    }

    @Test
    public void testValidateImplicitAddrSpecOnlyAddress() throws IOException {
        OpenPGPKey key = PGPainless.getInstance().generateKey()
                .modernKeyRing("alice@example.com");

        assertTrue(sop.validateUserId()
                .addrSpecOnly()
                .userId("alice@example.com")
                .authorities(key.toCertificate().getEncoded())
                .subjects(key.toCertificate().getEncoded()));
    }
}
