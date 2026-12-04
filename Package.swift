// swift-tools-version:6.0
// Swift bindings of fastslhdsa (sources in bindings/swift). See bindings/swift/README.md.
//
// The native library is found through pkg-config (fastslhdsa.pc), which
// bindings/swift/scripts/build-native writes after building the static
// library from the Zig sources of this repository. Set PKG_CONFIG_PATH to the
// directory it prints.
//
// For Apple platforms the package can instead use a prebuilt XCFramework
// attached to a GitHub release: a release sets the two constants below (the
// asset url and its `swift package compute-checksum`). While they are empty,
// every platform uses the pkg-config path.
import PackageDescription

let xcframeworkURL = ""
let xcframeworkChecksum = ""

let useXCFramework = !xcframeworkURL.isEmpty && !xcframeworkChecksum.isEmpty
let applePlatforms: [Platform] = [.macOS, .iOS, .tvOS, .watchOS, .visionOS, .macCatalyst]
let otherPlatforms: [Platform] = [.linux, .android, .windows, .wasi]

var nativeTargets: [Target] = [
    .systemLibrary(
        name: "CFastSLHDSA",
        path: "bindings/swift/Sources/CFastSLHDSA",
        pkgConfig: "fastslhdsa"
    ),
]
var nativeDependencies: [Target.Dependency] = []
if useXCFramework {
    nativeTargets.append(.binaryTarget(name: "FastSLHDSANative", url: xcframeworkURL, checksum: xcframeworkChecksum))
    nativeDependencies.append(.target(name: "FastSLHDSANative", condition: .when(platforms: applePlatforms)))
    nativeDependencies.append(.target(name: "CFastSLHDSA", condition: .when(platforms: otherPlatforms)))
} else {
    nativeDependencies.append(.target(name: "CFastSLHDSA"))
}

let package = Package(
    name: "FastSLHDSA",
    platforms: [.macOS(.v10_15), .iOS(.v13), .tvOS(.v13), .watchOS(.v6)],
    products: [
        .library(name: "FastSLHDSA", targets: ["FastSLHDSA"]),
    ],
    targets: nativeTargets + [
        .target(
            name: "FastSLHDSA",
            dependencies: nativeDependencies,
            path: "bindings/swift/Sources/FastSLHDSA"
        ),
        .executableTarget(
            name: "FastSLHDSAExample",
            dependencies: ["FastSLHDSA"],
            path: "bindings/swift/Examples/FastSLHDSAExample"
        ),
        .executableTarget(
            name: "FastSLHDSABench",
            dependencies: ["FastSLHDSA"] + nativeDependencies,
            path: "bindings/swift/Benchmarks/FastSLHDSABench"
        ),
        .testTarget(
            name: "FastSLHDSATests",
            dependencies: ["FastSLHDSA"] + nativeDependencies,
            path: "bindings/swift/Tests/FastSLHDSATests"
        ),
    ]
)
