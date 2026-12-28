// SPDX-FileCopyrightText: 2026 Paul Schaub <vanitasvitae@fsfe.org>
//
// SPDX-License-Identifier: Apache-2.0

package org.pgpainless.decryption_verification;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.io.Streams;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.Test;
import org.pgpainless.PGPainless;
import org.pgpainless.key.TestKeys;

import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class ShortReadFailsArmorDetectionTest {

    @Test
    public void testShortFirstReadDoesNotPreventOpenPGPDetection() throws PGPException, IOException {
        PGPainless api = PGPainless.getInstance();
        OpenPGPKey key = TestKeys.getJulietKey();

        ByteArrayInputStream bIn = new ByteArrayInputStream(TestKeys.MSG_SIGN_CRYPT_JULIET_JULIET.getBytes(StandardCharsets.UTF_8));
        InputStream shortFirstReadStream = new FilterInputStream(bIn) {
            private boolean firstRead = true;

            @Override
            public int read(@NotNull byte[] b, int off, int len) throws IOException {
                if (!firstRead) {
                    return in.read(b, off, len);
                }

                int r = in.read();
                firstRead = false;
                if (r != -1) {
                    b[off] = (byte) r;
                    return 1;
                } else {
                    return -1;
                }
            }

            @Override
            public int available() throws IOException {
                return firstRead ? 1 : 0;
            }
        };
        DecryptionStream dIn = api.processMessage()
                .onInputStream(shortFirstReadStream)
                .withOptions(ConsumerOptions.get(api).addDecryptionKey(key));

        Streams.drain(dIn);
        dIn.close();
        MessageMetadata m = dIn.getMetadata();
        assertTrue(m.isEncryptedFor(key));
    }
}
