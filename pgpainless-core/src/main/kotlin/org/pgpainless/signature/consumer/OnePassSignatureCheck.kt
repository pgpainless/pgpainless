// SPDX-FileCopyrightText: 2023 Paul Schaub <vanitasvitae@fsfe.org>
//
// SPDX-License-Identifier: Apache-2.0

package org.pgpainless.signature.consumer

import org.bouncycastle.bcpg.KeyIdentifier
import org.bouncycastle.openpgp.PGPOnePassSignature
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.api.OpenPGPCertificate

/**
 * Tuple-class that bundles together a [PGPOnePassSignature] object, an [OpenPGPCertificate]
 * destined to verify the signature.
 *
 * @param onePassSignature the one-pass-signature packet
 * @param verificationCert certificate containing the signing subkey
 */
data class OnePassSignatureCheck(
    val onePassSignature: PGPOnePassSignature,
    val verificationKey: OpenPGPCertificate.OpenPGPComponentKey,
    val verificationCert: OpenPGPCertificate = verificationKey.certificate
) {
    val keyIdentifier: KeyIdentifier = verificationKey.keyIdentifier
    var signature: PGPSignature? = null
}
