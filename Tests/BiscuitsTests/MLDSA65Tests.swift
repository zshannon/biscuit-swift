/*
 * Copyright (c) 2025 Contributors to the Eclipse Foundation.
 * SPDX-License-Identifier: Apache-2.0
 */
import Crypto
import XCTest

@testable import Biscuits

final class MLDSA65Tests: XCTestCase {
    func testCreateAttenuateSealAndAuthorizeMLDSA65() throws {
        let rootKey = try MLDSA65.PrivateKey()
        XCTAssertEqual(rootKey.seedRepresentation.count, 32)
        XCTAssertEqual(rootKey.publicKey.rawRepresentation.count, 1952)

        let token = try Biscuit(rootKey: rootKey, algorithm: .mlDsa65) {
            Fact("user", "alice")
            Fact("right", "file1", "read")
        }

        let attenuated = try token.attenuated(algorithm: .mlDsa65) {
            Check.checkIf {
                Predicate("operation", "read")
            }
        }
        let sealed = try attenuated.sealed()
        XCTAssertTrue(sealed.isSealed)

        let data = try sealed.serializedData()
        let verified = try Biscuit(serializedData: data, rootKey: rootKey.publicKey)
        XCTAssertEqual(verified, sealed)

        try verified.authorize {
            Fact("operation", "read")
            Policy.allowIf {
                Predicate("user", "alice")
            }
        }

        XCTAssertThrowsError(
            try verified.attenuated(algorithm: .mlDsa65) {
                Fact("extra", true)
            }
        )
    }

    #if DatalogParser
    func testThirdPartyRequestAndDatalogTrustingMLDSA65() throws {
        let hostKey = try MLDSA65.PrivateKey()
        let approverKey = try MLDSA65.PrivateKey()
        let approverHex = approverKey.publicKey.rawRepresentation.map { String(format: "%02hhx", $0) }.joined()

        let initial = try Biscuit(
            authorityBlock: """
                user("alice");
                check if approved("alice") trusting ml-dsa-65/\(approverHex);
                """,
            rootKey: hostKey,
            algorithm: .mlDsa65
        )
        let requestData = try initial.generateThirdPartyBlockRequest().serializedData()
        let thirdPartyRequest = try Biscuit.ThirdPartyBlockRequest(serializedData: requestData)
        let contents = try thirdPartyRequest.generateBlock(
            using: #"approved("alice");"#,
            privateKey: approverKey
        )
        let contentsData = try contents.serializedData()
        let decodedContents = try Biscuit.ThirdPartyBlockContents(serializedData: contentsData)
        let completed = try initial.attenuated(using: decodedContents, algorithm: .mlDsa65).sealed()

        let serialized = try completed.serializedData()
        let unverified = try UnverifiedBiscuit(serializedData: serialized)
        let verified = try unverified.verify(using: hostKey.publicKey)

        XCTAssertEqual(verified.attenuations.count, 1)
        XCTAssertEqual(verified.attenuations[0].thirdPartyKey?.algorithm, .mlDsa65)
        XCTAssertEqual(
            verified.attenuations[0].thirdPartyKey?.dataRepresentation,
            approverKey.publicKey.rawRepresentation
        )

        try verified.authorize {
            Policy.allowIf {
                Predicate("user", "alice")
            }
        }
    }
    #endif

    func testSignatureInputsEncodeMLDSA65AsAlgorithmThree() throws {
        let mlDsaKey = try Biscuit.InternalPublicKey(MLDSA65.PrivateKey().publicKey)
        let p384Key = try Biscuit.InternalPublicKey(P384.Signing.PrivateKey().publicKey)
        let payload = Data([0xAA, 0xBB])

        let v1MLDSA = SignatureV1.blockSignatureInput(
            payload: payload,
            nextKey: mlDsaKey,
            prevSig: nil,
            externalSig: nil
        )
        let v1P384 = SignatureV1.blockSignatureInput(
            payload: payload,
            nextKey: p384Key,
            prevSig: nil,
            externalSig: nil
        )
        let v1Prefix = Data("\0BLOCK\0\0VERSION\0\u{1}\0\0\0\0PAYLOAD\0".utf8) + payload
        XCTAssertEqual(
            v1MLDSA,
            v1Prefix + Data("\0ALGORITHM\0\u{3}\0\0\0\0NEXTKEY\0".utf8) + mlDsaKey.dataRepresentation
        )
        XCTAssertEqual(
            v1P384,
            v1Prefix + Data("\0ALGORITHM\0\u{2}\0\0\0\0NEXTKEY\0".utf8) + p384Key.dataRepresentation
        )

        let rootKey = Curve25519.Signing.PrivateKey()
        let mlDsaToken = try Biscuit(rootKey: rootKey, algorithm: .mlDsa65) {
            Fact("user", "alice")
        }
        let p384Token = try Biscuit(rootKey: rootKey, algorithm: .secp384r1) {
            Fact("user", "alice")
        }
        let mlDsaBlock = mlDsaToken.authority
        let p384Block = p384Token.authority
        XCTAssertEqual(mlDsaBlock.nextKey.algorithm, .mlDsa65)
        XCTAssertEqual(p384Block.nextKey.algorithm, .secp384r1)
        XCTAssertEqual(
            SignatureV0.blockSignatureInput(block: mlDsaBlock),
            mlDsaBlock.serializedDatalog + Data([3, 0, 0, 0]) + mlDsaBlock.nextKey.dataRepresentation
        )
        XCTAssertEqual(
            SignatureV0.blockSignatureInput(block: p384Block),
            p384Block.serializedDatalog + Data([2, 0, 0, 0]) + p384Block.nextKey.dataRepresentation
        )
    }

    func testRejectsWrongRootKeyOrTamperedMLDSA65Token() throws {
        let rootKey = try MLDSA65.PrivateKey()
        let wrongRootKey = try MLDSA65.PrivateKey()

        let token = try Biscuit(rootKey: rootKey, algorithm: .mlDsa65) {
            Fact("user", "alice")
        }
        let sealed = try token.sealed()
        let data = try sealed.serializedData()

        XCTAssertThrowsError(try Biscuit(serializedData: data, rootKey: wrongRootKey.publicKey)) { error in
            XCTAssertEqual(error as? Biscuit.ValidationError, .invalidSignature)
        }

        var tampered = data
        tampered[tampered.count - 5] ^= 0xff
        XCTAssertThrowsError(try Biscuit(serializedData: tampered, rootKey: rootKey.publicKey))
    }

    func testAttenuatingUnverifiedBiscuitWithMLDSA65() throws {
        let rootKey = try MLDSA65.PrivateKey()
        let token = try Biscuit(rootKey: rootKey, algorithm: .mlDsa65) {
            Fact("user", "alice")
        }
        let unverified = try UnverifiedBiscuit(serializedData: token.serializedData())
        let attenuated = try unverified.attenuated(algorithm: .mlDsa65) {
            Check.checkIf {
                Predicate("operation", "read")
            }
        }
        let reparsed = try UnverifiedBiscuit(serializedData: attenuated.serializedData())
        let verified = try reparsed.verify(using: rootKey.publicKey)
        XCTAssertEqual(verified.attenuations.count, 1)
        try verified.authorize {
            Fact("operation", "read")
            Policy.allowIf {
                Predicate("user", "alice")
            }
        }
    }

    #if DatalogParser
    func testThirdPartyKeyHexRoundTripMLDSA65() throws {
        let key = try MLDSA65.PrivateKey().publicKey
        let thirdPartyKey = Biscuit.ThirdPartyKey(key: key)
        XCTAssertEqual(thirdPartyKey.algorithm, .mlDsa65)

        let description = thirdPartyKey.description
        XCTAssertTrue(description.hasPrefix("ml-dsa-65/"))
        let hex = String(description.dropFirst("ml-dsa-65/".count))

        let fromHex = try Biscuit.ThirdPartyKey(algorithm: .mlDsa65, hexString: hex)
        XCTAssertEqual(fromHex, thirdPartyKey)
        XCTAssertEqual(fromHex.dataRepresentation, key.rawRepresentation)

        let scope = try TrustedScope("ml-dsa-65/\(hex)")
        XCTAssertEqual(scope, thirdPartyKey.trustedScope)
        XCTAssertEqual(scope.description, description)
        XCTAssertEqual(try TrustedScope(algorithm: .mlDsa65, hexString: hex), scope)
    }

    func testDeterministicCrossLanguageVector() throws {
        let hostKey = try MLDSA65.PrivateKey(
            seedRepresentation: Data(repeating: 0x11, count: 32),
            publicKey: nil
        )
        let approverKey = try MLDSA65.PrivateKey(
            seedRepresentation: Data(repeating: 0x22, count: 32),
            publicKey: nil
        )
        let approverHex = approverKey.publicKey.rawRepresentation.map { String(format: "%02hhx", $0) }.joined()

        let simple = try Biscuit(rootKey: hostKey, algorithm: .mlDsa65) {
            Fact("user", "alice")
        }.sealed()
        let simpleBase64 = try simple.base64URLEncoded()
        _ = try Biscuit(base64URLEncoded: simpleBase64, rootKey: hostKey.publicKey)

        let initial = try Biscuit(
            authorityBlock: """
                user("alice");
                check if approved("alice") trusting ml-dsa-65/\(approverHex);
                """,
            rootKey: hostKey,
            algorithm: .mlDsa65
        )
        let contents = try initial.generateThirdPartyBlockRequest().generateBlock(
            using: #"approved("alice");"#,
            privateKey: approverKey
        )
        let thirdParty = try initial.attenuated(using: contents, algorithm: .mlDsa65).sealed()
        let thirdPartyBase64 = try thirdParty.base64URLEncoded()
        let verified = try Biscuit(base64URLEncoded: thirdPartyBase64, rootKey: hostKey.publicKey)
        try verified.authorize {
            Policy.allowIf {
                Predicate("user", "alice")
            }
        }

        let hostHex = hostKey.publicKey.rawRepresentation.map { String(format: "%02hhx", $0) }.joined()
        let vector = """
            {"hostSeedHex":"\(String(repeating: "11", count: 32))","hostPubHex":"\(hostHex)",\
            "thirdPartySeedHex":"\(String(repeating: "22", count: 32))","thirdPartyPubHex":"\(approverHex)",\
            "simpleSealedBase64Url":"\(simpleBase64)","thirdPartySealedBase64Url":"\(thirdPartyBase64)"}
            """
        if let path = ProcessInfo.processInfo.environment["MLDSA65_VECTOR_OUT"] {
            try vector.write(toFile: path, atomically: true, encoding: .utf8)
        }
    }

    func testMalformedMLDSA65KeyThrowsInsteadOfCrashing() throws {
        XCTAssertThrowsError(try TrustedScope("ml-dsa-65/abc"))
        XCTAssertThrowsError(try TrustedScope("ed25519/abc"))
        XCTAssertThrowsError(try TrustedScope("secp256r1/abc"))
        XCTAssertThrowsError(try TrustedScope(algorithm: .mlDsa65, hexString: "abc"))
        XCTAssertThrowsError(try TrustedScope(algorithm: .mlDsa65, hexString: "ABCG"))
        XCTAssertThrowsError(
            try Biscuit.ThirdPartyKey(algorithm: .mlDsa65, hexString: "zz")
        )
        let rootKey = try MLDSA65.PrivateKey()
        XCTAssertThrowsError(
            try Biscuit(
                authorityBlock: "check if approved(\"alice\") trusting ml-dsa-65/abc;",
                rootKey: rootKey,
                algorithm: .mlDsa65
            )
        )
    }
    #endif
}
