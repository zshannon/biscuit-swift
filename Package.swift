// swift-tools-version: 6.2
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription
import CompilerPluginSupport

let package = Package(
    name: "biscuit-swift",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
        .tvOS(.v26),
        .watchOS(.v26),
        .visionOS(.v26),
    ],
    products: [
        .library(name: "Biscuits", targets: ["Biscuits"]),
    ],
    traits: [
        .trait(
            name: "DatalogParser",
            description: "Support constructing Datalog by parsing Strings"
        ),
        .default(enabledTraits: ["DatalogParser"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", "4.2.0" ..< "6.0.0"),
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.38.1"),
        .package(url: "https://github.com/apple/swift-docc-plugin", from: "1.5.0"),
    ],
    targets: [
        .target(
            name: "Biscuits",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ],
        ),
        .testTarget(
            name: "BiscuitsTests",
            dependencies: ["Biscuits"],
            resources: [.copy("Resources")]
        ),
    ]
)
