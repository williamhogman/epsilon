// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let xcframeworkPath = packageDir.appendingPathComponent("Frameworks/EpsilonMobileFFI.xcframework").path
let hasIOSXCFramework = FileManager.default.fileExists(atPath: xcframeworkPath)

var products: [Product] = [
    .library(name: "EpsilonShared", targets: ["EpsilonShared"]),
    .executable(name: "EpsilonMac", targets: ["EpsilonMac"]),
]

var targets: [Target] = [
    .target(
        name: "EpsilonShared",
        path: "Sources/EpsilonShared",
        swiftSettings: [
            .swiftLanguageMode(.v6),
        ]
    ),
    .executableTarget(
        name: "EpsilonMac",
        dependencies: ["EpsilonShared"],
        path: "Sources/EpsilonMac",
        swiftSettings: [
            .swiftLanguageMode(.v6),
        ]
    ),
    .testTarget(
        name: "EpsilonSharedTests",
        dependencies: ["EpsilonShared"],
        path: "Tests/EpsilonSharedTests",
        resources: [
            .copy("Fixtures"),
        ],
        swiftSettings: [
            .swiftLanguageMode(.v6),
        ]
    ),
]

if hasIOSXCFramework {
    products.append(
        .library(name: "EpsilonCompanion", targets: ["EpsilonCompanion"])
    )
    targets.append(
        .binaryTarget(
            name: "EpsilonMobileFFI",
            path: "Frameworks/EpsilonMobileFFI.xcframework"
        )
    )
    targets.append(
        .target(
            name: "EpsilonCompanion",
            dependencies: [
                "EpsilonShared",
                .target(name: "EpsilonMobileFFI", condition: .when(platforms: [.iOS])),
            ],
            path: "Sources/EpsilonCompanion",
            swiftSettings: [
                .swiftLanguageMode(.v5),
            ],
            linkerSettings: [
                .linkedFramework("Security", .when(platforms: [.iOS])),
                .linkedFramework("AVFoundation", .when(platforms: [.iOS])),
                .linkedFramework("CoreImage", .when(platforms: [.iOS])),
                .linkedFramework("PhotosUI", .when(platforms: [.iOS])),
                .linkedFramework("CoreFoundation", .when(platforms: [.iOS])),
                .linkedFramework("SystemConfiguration", .when(platforms: [.iOS])),
                .linkedFramework("CFNetwork", .when(platforms: [.iOS])),
                .linkedFramework("Network", .when(platforms: [.iOS])),
                .linkedLibrary("resolv", .when(platforms: [.iOS])),
            ]
        )
    )
}

let package = Package(
    name: "EpsilonApple",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: products,
    dependencies: [],
    targets: targets
)
