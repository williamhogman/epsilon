// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "EpsilonCompanion",
    platforms: [
        .iOS(.v17)
    ],
    products: [
        .library(
            name: "EpsilonCompanion",
            targets: ["EpsilonCompanion"]
        )
    ],
    dependencies: [],
    targets: [
        .binaryTarget(
            name: "EpsilonMobileFFI",
            path: "Frameworks/EpsilonMobileFFI.xcframework"
        ),
        .target(
            name: "EpsilonCompanion",
            dependencies: [
                .target(name: "EpsilonMobileFFI")
            ],
            path: "Sources/EpsilonCompanion",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("CoreImage"),
                .linkedFramework("PhotosUI"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CFNetwork"),
                .linkedFramework("Network"),
                .linkedLibrary("resolv")
            ]
        )
    ]
)
