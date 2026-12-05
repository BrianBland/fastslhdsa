// swift-tools-version:6.0
// Swift binding benchmark harness (bench/bindings/README.md). Depends on the
// package at the repository root by path; bench/bindings/swift/run builds the
// native library and sets PKG_CONFIG_PATH first.
import Foundation
import PackageDescription

// A path dependency's identity is its directory name, which depends on where
// the repository was cloned.
let repositoryRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .appendingPathComponent("../../..")
    .standardizedFileURL
let repositoryIdentity = repositoryRoot.lastPathComponent.lowercased()

let package = Package(
    name: "FastSLHDSABenchHarness",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(path: "../../.."),
    ],
    targets: [
        .executableTarget(
            name: "FastSLHDSABenchHarness",
            dependencies: [.product(name: "FastSLHDSA", package: repositoryIdentity)],
            path: "Sources"
        ),
    ]
)
