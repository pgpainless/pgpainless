// SPDX-FileCopyrightText: 2026 Paul Schaub <vanitasvitae@fsfe.org>
//
// SPDX-License-Identifier: Apache-2.0

package org.pgpainless.decryption_verification;

import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.io.Streams;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.Test;
import org.pgpainless.PGPainless;
import org.pgpainless.algorithm.DocumentSignatureType;
import org.pgpainless.algorithm.KeyFlag;
import org.pgpainless.algorithm.OpenPGPKeyVersion;
import org.pgpainless.encryption_signing.EncryptionStream;
import org.pgpainless.encryption_signing.ProducerOptions;
import org.pgpainless.encryption_signing.SigningOptions;
import org.pgpainless.key.generation.KeySpec;
import org.pgpainless.key.generation.type.KeyType;
import org.pgpainless.key.generation.type.rsa.RsaLength;
import org.pgpainless.key.protection.SecretKeyRingProtector;
import org.pgpainless.key.util.RevocationAttributes;
import org.pgpainless.signature.subpackets.BaseSignatureSubpackets;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertFalse;

public class UnhashedIssuerBehaviourTest {

    @Test
    public void testUnhashedSignatureIssuerDecoyIsRejected() throws Exception {
        Date now = new Date();
        Date oneHourBefore = new Date(now.getTime() - 3600000);
        PGPainless api = PGPainless.getInstance();
        OpenPGPKey key = api.buildKey(OpenPGPKeyVersion.v4, oneHourBefore)
                // primary key is also signing-capable
                .setPrimaryKey(KeySpec.getBuilder(KeyType.RSA(RsaLength._3072), KeyFlag.CERTIFY_OTHER, KeyFlag.SIGN_DATA))
                .addSubkey(KeySpec.getBuilder(KeyType.RSA(RsaLength._3072), KeyFlag.SIGN_DATA))
                .build();

        OpenPGPCertificate.OpenPGPComponentKey signingKey = key.getSigningKeys().get(1); // subkey

        // revoke subkey
        OpenPGPKey revoked = api.modify(key, now)
                .revokeSubKey(signingKey.getKeyIdentifier(), SecretKeyRingProtector.unprotectedKeys(),
                        RevocationAttributes.createKeyRevocation().withReason(RevocationAttributes.Reason.NO_REASON).withoutDescription())
                .done();

        byte[] plaintext = "Hello, World!\n".getBytes(StandardCharsets.UTF_8);
        // OPS-sign message
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        EncryptionStream mOut = api.generateMessage()
                .onOutputStream(bOut)
                .withOptions(ProducerOptions.sign(
                        // sign with subkey
                        SigningOptions.get(api)
                                .addInlineSignature(SecretKeyRingProtector.unprotectedKeys(), key.getSecretKey(signingKey), null, DocumentSignatureType.BINARY_DOCUMENT, new BaseSignatureSubpackets.Callback() {
                                    // add unhashed primary-key issuer key-id decoy
                                    @Override
                                    public void modifyUnhashedSubpackets(@NotNull BaseSignatureSubpackets unhashedSubpackets) {
                                        unhashedSubpackets.setIssuerKeyId(key.getPrimaryKey().getPGPPublicKey().getKeyID());
                                    }
                                })
                ));
        mOut.write(plaintext);
        mOut.close();

        // verify message with cert with revoked subkey
        ByteArrayInputStream bIn = new ByteArrayInputStream(bOut.toByteArray());
        DecryptionStream dIn = api.processMessage()
                .onInputStream(bIn)
                .withOptions(ConsumerOptions.get(api)
                        .addVerificationCert(revoked.toCertificate()));
        Streams.drain(dIn);
        dIn.close();

        // expect verification failure
        MessageMetadata metadata = dIn.getMetadata();
        assertFalse(metadata.isVerifiedSignedBy(revoked)); // check that message is not considered signed
    }
}
