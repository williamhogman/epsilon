// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let xcframeworkPath = packageDir.appendingPathComponent("Frameworks/EpsilonMobileFFI.xcframework").path
let hasXCFramework = FileManager.default.fileExists(atPath: xcframeworkPath)

let darwinFFILinkerSettings: [LinkerSetting] = [
    .linkedFramework("Security", .when(platforms: [.macOS, .iOS])),
    .linkedFramework("CoreFoundation", .when(platforms: [.macOS, .iOS])),
    .linkedFramework("SystemConfiguration", .when(platforms: [.macOS, .iOS])),
    .linkedFramework("CFNetwork", .when(platforms: [.macOS, .iOS])),
    .linkedFramework("Network", .when(platforms: [.macOS, .iOS])),
    .linkedLibrary("resolv", .when(platforms: [.macOS, .iOS])),
]

var products: [Product] = [
    .library(name: "EpsilonShared", targets: ["EpsilonShared"]),
    .executable(name: "EpsilonMac", targets: ["EpsilonMac"]),
]

var sharedDependencies: [Target.Dependency] = []
var sharedLinkerSettings: [LinkerSetting] = []

if hasXCFramework {
    sharedDependencies.append(
        .target(name: "EpsilonMobileFFI", condition: .when(platforms: [.macOS, .iOS]))
    )
    sharedLinkerSettings.append(contentsOf: darwinFFILinkerSettings)
}

var targets: [Target] = [
    .target(
        name: "EpsilonShared",
        dependencies: sharedDependencies,
        path: "Sources/EpsilonShared",
        swiftSettings: [
            .swiftLanguageMode(.v6),
        ],
        linkerSettings: sharedLinkerSettings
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

if hasXCFramework {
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
            linkerSettings: darwinFFILinkerSettings + [
                .linkedFramework("AVFoundation", .when(platforms: [.iOS])),
                .linkedFramework("CoreImage", .when(platforms: [.iOS])),
                .linkedFramework("PhotosUI", .when(platforms: [.iOS])),
            ]
        )
    )
    targets.append(
        .testTarget(
            name: "EpsilonCompanionTests",
            dependencies: [
                "EpsilonCompanion",
                "EpsilonShared",
            ],
            path: "Tests/EpsilonCompanionTests",
            swiftSettings: [
                .swiftLanguageMode(.v5),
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
