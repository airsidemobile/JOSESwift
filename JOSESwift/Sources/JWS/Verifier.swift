//
//  Verifier.swift
//  JOSESwift
//
//  Created by Daniel Egger on 28/09/2017.
//  Modified by Jarrod Moldrich on 02.07.18.
//
//  ---------------------------------------------------------------------------
//  Copyright 2024 Airside Mobile Inc.
//
//  Licensed under the Apache License, Version 2.0 (the "License");
//  you may not use this file except in compliance with the License.
//  You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.
//  ---------------------------------------------------------------------------
//

import CryptoKit
import Foundation

public protocol VerifierProtocol {
    var algorithm: SignatureAlgorithm { get }

    /// Verifies a signature against a given signing input with a specific algorithm and the corresponding key.
    ///
    /// - Parameters:
    ///   - signingInput: The input to verify against.
    ///   - signature: The signature to verify.
    /// - Returns: True if the signature is verified, false if it is not verified.
    /// - Throws: `JWSError` if any error occurs during verifying.
    func verify(_ signingInput: Data, against signature: Data) throws -> Bool
}

public struct Verifier {
    let verifier: VerifierProtocol

    /// Constructs a verifier used to verify a JWS.
    ///
    /// - Parameters:
    ///   - signatureAlgorithm: The desired `SignatureAlgorithm`.
    ///   - key: The key used to verify the JWS's signature or message authentication code (MAC).
    ///     ML-DSA-87 accepts a CryptoKit public key. Other algorithms accept `SecKey` or `Data`.
    ///     - For _digital signature algorithms_ it is the sender's public key (`SecKey`)
    ///       with which the JWS signature should be verified.
    ///     - For _MAC algorithms_ it is the secret symmetric key (`Data`)
    ///       shared between the sender and the recipient.
    /// - Returns: A fully initialized `Verifier` or `nil` if provided key is of the wrong type.
    public init?<KeyType>(signatureAlgorithm: SignatureAlgorithm, key: KeyType) {
        switch signatureAlgorithm {
        case .HS256, .HS384, .HS512:
            guard type(of: key) is HMACVerifier.KeyType.Type else {
                return nil
            }
            // swiftlint:disable:next force_cast
            self.verifier = HMACVerifier(algorithm: signatureAlgorithm, key: key as! HMACVerifier.KeyType)
        case .RS256, .RS384, .RS512, .PS256, .PS384, .PS512:
            guard type(of: key) is RSAVerifier.KeyType.Type else {
                return nil
            }
            // swiftlint:disable:next force_cast
            self.verifier = RSAVerifier(algorithm: signatureAlgorithm, publicKey: key as! RSAVerifier.KeyType)
        case .ES256, .ES384, .ES512:
            guard type(of: key) is ECVerifier.KeyType.Type else {
                return nil
            }
            self.verifier = ECVerifier(algorithm: signatureAlgorithm, publicKey: key as! ECVerifier.KeyType)
        case .MLDSA87:
            guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, visionOS 26.0, *),
                  let publicKey = key as? MLDSA87.PublicKey else {
                return nil
            }
            self.verifier = MLDSA87Verifier(publicKey: publicKey)
        }
    }

    /// Constructs a verifier used to verify a JWS signature.
    ///
    /// - Parameters:
    ///   - customVerifier: A custom signature verification implementation.
    ///
    ///   It is the implementors responsibility to ensure compliance with the necessary specifications.
    /// - Returns: A fully initialized `Verifier`.
    public init(customVerifier verifier: VerifierProtocol) {
        self.verifier = verifier
    }

    internal func verify(header: JWSHeader, and payload: Payload, against signature: Data) throws -> Bool {
        guard let alg = header.algorithm, alg == verifier.algorithm else {
            throw JWSError.algorithmMismatch
        }

        guard let signingInput = [header, payload].asJOSESigningInput() else {
            throw JWSError.cannotComputeSigningInput
        }

        return try verifier.verify(signingInput, against: signature)
    }
}

@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, visionOS 26.0, *)
private struct MLDSA87Verifier: VerifierProtocol {
    let algorithm = SignatureAlgorithm.MLDSA87
    let publicKey: MLDSA87.PublicKey

    func verify(_ signingInput: Data, against signature: Data) throws -> Bool {
        publicKey.isValidSignature(signature, for: signingInput)
    }
}
